use super::*;

// materialize_user_stack 是 ELF 加载器 的辅助函数，负责 materialize user stack 相关的状态更新或结果计算。
pub(super) fn materialize_user_stack(
    argv: &[&[u8]],
    envp: &[&[u8]],
    auxv: &[AuxEntry],
) -> Result<(UserStackInitPages, usize, AuxVectorPlan), LoaderBlocker> {
    if argv.len() > MAX_ARG_STRINGS || envp.len() > MAX_ENV_STRINGS {
        return Err(LoaderBlocker::StackLayoutOverflow);
    }

    let stack_init_start = USER_STACK_TOP
        .checked_sub(MAX_USER_STACK_INIT_PAGES * PAGE_SIZE)
        .ok_or(LoaderBlocker::AddressOverflow)?;
    let mut stack = InitialStackBuilder::new(stack_init_start);
    let mut argv_ptrs = [0usize; MAX_ARG_STRINGS];
    let mut envp_ptrs = [0usize; MAX_ENV_STRINGS];
    let mut stack_auxv = [AuxEntry::new(AT_NULL, 0); MAX_AUX_ENTRIES];
    let mut aux_len = 0usize;

    while aux_len < auxv.len() {
        if aux_len >= stack_auxv.len() {
            return Err(LoaderBlocker::StackLayoutOverflow);
        }
        stack_auxv[aux_len] = auxv[aux_len];
        aux_len += 1;
    }

    let random_ptr = stack.push_bytes(&AUX_RANDOM_BYTES)?;
    if aux_len >= stack_auxv.len() {
        return Err(LoaderBlocker::StackLayoutOverflow);
    }
    stack_auxv[aux_len] = AuxEntry::new(AT_RANDOM, random_ptr);
    aux_len += 1;

    let mut index = 0usize;
    while index < argv.len() {
        argv_ptrs[index] = stack.push_string(argv[index])?;
        index += 1;
    }
    index = 0;
    while index < envp.len() {
        envp_ptrs[index] = stack.push_string(envp[index])?;
        index += 1;
    }
    if !argv.is_empty() {
        if aux_len >= stack_auxv.len() {
            return Err(LoaderBlocker::StackLayoutOverflow);
        }
        stack_auxv[aux_len] = AuxEntry::new(AT_EXECFN, argv_ptrs[0]);
        aux_len += 1;
    }
    let aux_plan = AuxVectorPlan::from_entries(&stack_auxv[..aux_len])?;

    stack.align_cursor_down(16);
    let word_count = 1 + argv.len() + 1 + envp.len() + 1 + 2 * (aux_len + 1);
    let word_bytes = word_count
        .checked_mul(core::mem::size_of::<usize>())
        .ok_or(LoaderBlocker::StackLayoutOverflow)?;
    let final_cursor = stack
        .cursor()
        .checked_sub(word_bytes)
        .ok_or(LoaderBlocker::StackLayoutOverflow)?;
    let final_sp = stack.absolute(final_cursor)?;
    if final_sp % 16 != 0 {
        stack.reserve(final_sp % 16)?;
    }

    stack.push_usize(0)?;
    stack.push_usize(AT_NULL)?;
    index = aux_len;
    while index > 0 {
        index -= 1;
        stack.push_usize(stack_auxv[index].value())?;
        stack.push_usize(stack_auxv[index].kind())?;
    }
    stack.push_usize(0)?;
    index = envp.len();
    while index > 0 {
        index -= 1;
        stack.push_usize(envp_ptrs[index])?;
    }
    stack.push_usize(0)?;
    index = argv.len();
    while index > 0 {
        index -= 1;
        stack.push_usize(argv_ptrs[index])?;
    }
    stack.push_usize(argv.len())?;
    let stack_pointer = stack.stack_pointer()?;
    if stack_pointer % 16 != 0 {
        return Err(LoaderBlocker::StackAlignmentInvalid);
    }

    Ok((stack.into_pages(), stack_pointer, aux_plan))
}

// InitialStackBuilder 是 ELF 加载器 的状态载体，字段组合表达需要一起维护的不变量。
struct InitialStackBuilder {
    pages: UserStackInitPages,
    stack_start: usize,
    cursor: usize,
}

// 集中实现 InitialStackBuilder 的方法，确保字段不变量只在类型内部被维护。
impl InitialStackBuilder {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    const fn new(stack_start: usize) -> Self {
        Self {
            pages: UserStackInitPages::empty(),
            stack_start,
            cursor: MAX_USER_STACK_INIT_PAGES * PAGE_SIZE,
        }
    }

    // 返回 cursor 字段或派生状态，让调用方无需直接访问内部结构。
    const fn cursor(&self) -> usize {
        self.cursor
    }

    // absolute 是 ELF 加载器 的辅助函数，负责 absolute 相关的状态更新或结果计算。
    fn absolute(&self, offset: usize) -> Result<usize, LoaderBlocker> {
        self.stack_start
            .checked_add(offset)
            .ok_or(LoaderBlocker::AddressOverflow)
    }

    // align_cursor_down 是 ELF 加载器 的辅助函数，负责 align cursor down 相关的状态更新或结果计算。
    fn align_cursor_down(&mut self, align: usize) {
        self.cursor = align_down(self.cursor, align);
    }

    // reserve 是 ELF 加载器 的辅助函数，负责 reserve 相关的状态更新或结果计算。
    fn reserve(&mut self, len: usize) -> Result<(), LoaderBlocker> {
        self.cursor = self
            .cursor
            .checked_sub(len)
            .ok_or(LoaderBlocker::StackLayoutOverflow)?;
        Ok(())
    }

    // 把 bytes 加入当前状态集合，并同步维护长度、索引或等待关系。
    fn push_bytes(&mut self, value: &[u8]) -> Result<usize, LoaderBlocker> {
        let next = self
            .cursor
            .checked_sub(value.len())
            .ok_or(LoaderBlocker::StackLayoutOverflow)?;
        let pointer = self.write_at(next, value)?;
        self.cursor = next;
        Ok(pointer)
    }

    // 把 string 加入当前状态集合，并同步维护长度、索引或等待关系。
    fn push_string(&mut self, value: &[u8]) -> Result<usize, LoaderBlocker> {
        let mut index = 0usize;
        while index < value.len() {
            if value[index] == 0 {
                return Err(LoaderBlocker::StackStringContainsNul);
            }
            index += 1;
        }
        let len = value
            .len()
            .checked_add(1)
            .ok_or(LoaderBlocker::StackLayoutOverflow)?;
        let next = self
            .cursor
            .checked_sub(len)
            .ok_or(LoaderBlocker::StackLayoutOverflow)?;
        let pointer = self.write_at(next, value)?;
        self.write_at(next + value.len(), &[0u8])?;
        self.cursor = next;
        Ok(pointer)
    }

    // 把 usize 加入当前状态集合，并同步维护长度、索引或等待关系。
    fn push_usize(&mut self, value: usize) -> Result<(), LoaderBlocker> {
        let bytes = value.to_ne_bytes();
        let next = self
            .cursor
            .checked_sub(bytes.len())
            .ok_or(LoaderBlocker::StackLayoutOverflow)?;
        self.write_at(next, &bytes)?;
        self.cursor = next;
        Ok(())
    }

    // 返回 stack pointer 字段或派生状态，让调用方无需直接访问内部结构。
    fn stack_pointer(&self) -> Result<usize, LoaderBlocker> {
        self.absolute(self.cursor)
    }

    // 把当前值转换成 into pages 视图，隐藏内部字段布局。
    fn into_pages(self) -> UserStackInitPages {
        self.pages
    }

    // 写入 at，同时集中处理短写、地址错误或输出失败。
    fn write_at(&mut self, offset: usize, value: &[u8]) -> Result<usize, LoaderBlocker> {
        let end = offset
            .checked_add(value.len())
            .ok_or(LoaderBlocker::StackLayoutOverflow)?;
        if end > MAX_USER_STACK_INIT_PAGES * PAGE_SIZE {
            return Err(LoaderBlocker::StackLayoutOverflow);
        }

        let mut copied = 0usize;
        while copied < value.len() {
            let write_offset = offset + copied;
            let page_offset = write_offset % PAGE_SIZE;
            let available = PAGE_SIZE - page_offset;
            let remaining = value.len() - copied;
            let chunk = if remaining < available {
                remaining
            } else {
                available
            };
            let region = self.page_region(write_offset)?;
            let page = self
                .pages
                .ensure_page(region)
                .map_err(LoaderBlocker::UserMemory)?;
            page.bytes_mut()[page_offset..page_offset + chunk]
                .copy_from_slice(&value[copied..copied + chunk]);
            copied += chunk;
        }

        self.absolute(offset)
    }

    // 计算或更新 page region，保持页对齐、权限位和地址边界一致。
    fn page_region(&self, offset: usize) -> Result<UserMemoryRegion, LoaderBlocker> {
        if offset >= MAX_USER_STACK_INIT_PAGES * PAGE_SIZE {
            return Err(LoaderBlocker::StackLayoutOverflow);
        }
        let page_offset = align_down(offset, PAGE_SIZE);
        let start = self
            .stack_start
            .checked_add(page_offset)
            .ok_or(LoaderBlocker::AddressOverflow)?;
        let end = start
            .checked_add(PAGE_SIZE)
            .ok_or(LoaderBlocker::AddressOverflow)?;
        UserMemoryRegion::new(start, end, MappingFlags::USER_STACK)
            .map_err(LoaderBlocker::UserMemory)
    }
}
