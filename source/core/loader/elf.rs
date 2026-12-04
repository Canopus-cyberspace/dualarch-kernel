use crate::core::mm::{
    KernelGlobalMappings, MappingFlags, UserAddressSpace, UserAddressSpaceLoadPlan,
    UserAddressSpacePlan, UserEntryAddress, UserLoadSegment, UserLoadSegmentSet, UserMemoryBlocker,
    UserMemoryRegion, UserStackInitPages, MAX_USER_STACK_INIT_PAGES, PAGE_SIZE,
};
use crate::core::task::{UserEntrySpec, UserRegisterImage};

// 引入 segments 子模块，将segments 相关逻辑从当前入口拆开。
mod segments;
// 引入 stack 子模块，将stack 相关逻辑从当前入口拆开。
mod stack;

use self::segments::{
    interpreter_from_program_headers, load_segments, load_segments_for_runtime_linker,
    user_load_segments, user_load_segments_with_source_base,
};
use self::stack::materialize_user_stack;

// ELF_MAGIC 是ELF 加载器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
// ELF_CLASS_64 是ELF 加载器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const ELF_CLASS_64: u8 = 2;
// ELF_DATA_LITTLE 是ELF 加载器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const ELF_DATA_LITTLE: u8 = 1;
// ELF_VERSION_CURRENT 是ELF 加载器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const ELF_VERSION_CURRENT: u32 = 1;
// ELF_HEADER_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const ELF_HEADER_SIZE: usize = 64;
// PROGRAM_HEADER_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const PROGRAM_HEADER_SIZE: usize = 56;
// ET_EXEC 是ELF 加载器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const ET_EXEC: u16 = 2;
// ET_DYN 是ELF 加载器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const ET_DYN: u16 = 3;
// PT_LOAD 是ELF 加载器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PT_LOAD: u32 = 1;
// PT_DYNAMIC 是ELF 加载器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PT_DYNAMIC: u32 = 2;
// PT_INTERP 是ELF 加载器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PT_INTERP: u32 = 3;
// PF_X 是ELF 加载器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PF_X: u32 = 1;
// PF_W 是ELF 加载器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PF_W: u32 = 2;
// PF_R 是ELF 加载器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PF_R: u32 = 4;
// DT_NULL 是ELF 加载器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const DT_NULL: u64 = 0;
// DT_NEEDED 是ELF 加载器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const DT_NEEDED: u64 = 1;
// DT_PLTRELSZ 是ELF 加载器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const DT_PLTRELSZ: u64 = 2;
// DT_RELA 是ELF 加载器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const DT_RELA: u64 = 7;
// DT_RELASZ 是ELF 加载器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const DT_RELASZ: u64 = 8;
// DT_REL 是ELF 加载器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const DT_REL: u64 = 17;
// DT_RELSZ 是ELF 加载器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const DT_RELSZ: u64 = 18;
// DT_TEXTREL 是ELF 加载器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const DT_TEXTREL: u64 = 22;
// DT_JMPREL 是ELF 加载器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const DT_JMPREL: u64 = 23;
// DT_RELRSZ 是ELF 加载器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const DT_RELRSZ: u64 = 35;
// USER_STACK_TOP 是ELF 加载器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const USER_STACK_TOP: usize = 1usize << 37;
// USER_STACK_PAGES 表示地址或页布局参数，底层地址计算必须和它保持一致。
const USER_STACK_PAGES: usize = 2048;
// USER_STACK_BYTE_LEN 固定长度或数量边界，相关检查统一引用这个约束。
const USER_STACK_BYTE_LEN: usize = USER_STACK_PAGES * PAGE_SIZE;
// MAX_LOAD_SEGMENTS 固定长度或数量边界，相关检查统一引用这个约束。
const MAX_LOAD_SEGMENTS: usize = 16;
// MAX_INTERPRETER_ARG_PREFIX_STRINGS 固定长度或数量边界，相关检查统一引用这个约束。
const MAX_INTERPRETER_ARG_PREFIX_STRINGS: usize = 3;
// MAX_ARG_STRINGS 固定长度或数量边界，相关检查统一引用这个约束。
const MAX_ARG_STRINGS: usize = 64 + MAX_INTERPRETER_ARG_PREFIX_STRINGS;
// MAX_ENV_STRINGS 固定长度或数量边界，相关检查统一引用这个约束。
const MAX_ENV_STRINGS: usize = 64;
// MAX_AUX_ENTRIES 固定长度或数量边界，相关检查统一引用这个约束。
const MAX_AUX_ENTRIES: usize = 24;
// AT_NULL 是 ELF auxv 键，启动用户程序时写入用户栈。
const AT_NULL: usize = 0;
// AT_PHDR 是 ELF auxv 键，启动用户程序时写入用户栈。
const AT_PHDR: usize = 3;
// AT_PHENT 是 ELF auxv 键，启动用户程序时写入用户栈。
const AT_PHENT: usize = 4;
// AT_PHNUM 是 ELF auxv 键，启动用户程序时写入用户栈。
const AT_PHNUM: usize = 5;
// AT_BASE 是 ELF auxv 键，启动用户程序时写入用户栈。
const AT_BASE: usize = 7;
// AT_ENTRY 是 ELF auxv 键，启动用户程序时写入用户栈。
const AT_ENTRY: usize = 9;
// AT_RANDOM 是 ELF auxv 键，启动用户程序时写入用户栈。
const AT_RANDOM: usize = 25;
// AT_EXECFN 是 ELF auxv 键，启动用户程序时写入用户栈。
const AT_EXECFN: usize = 31;
// AUX_RANDOM_BYTES 是ELF 加载器依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const AUX_RANDOM_BYTES: [u8; 16] = [
    0x4b, 0x23, 0x91, 0x5d, 0xa7, 0x0c, 0x6e, 0x38, 0xd2, 0x19, 0xf4, 0x80, 0x3a, 0xc5, 0x72, 0x0f,
];
// EXEC_DYNAMIC_BASE 表示地址或页布局参数，底层地址计算必须和它保持一致。
const EXEC_DYNAMIC_BASE: usize = 0x0040_0000;
// INTERPRETER_DYNAMIC_BASE 表示地址或页布局参数，底层地址计算必须和它保持一致。
const INTERPRETER_DYNAMIC_BASE: usize = 0x2000_0000;

// ExecutableAbi 是 ELF 加载器 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecutableAbi {
    elf_machine: u16,
    os_abi: Option<u8>,
}

// 集中实现 ExecutableAbi 的方法，确保字段不变量只在类型内部被维护。
impl ExecutableAbi {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(elf_machine: u16) -> Self {
        Self {
            elf_machine,
            os_abi: None,
        }
    }

    // 构造 with os abi 对应值，并在入口处建立字段之间的不变量。
    pub const fn with_os_abi(elf_machine: u16, os_abi: u8) -> Self {
        Self {
            elf_machine,
            os_abi: Some(os_abi),
        }
    }

    // 返回 elf machine 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn elf_machine(self) -> u16 {
        self.elf_machine
    }

    // 返回 os abi 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn os_abi(self) -> Option<u8> {
        self.os_abi
    }
}

// ExecutableImage 是 ELF 加载器 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecutableImage<'a> {
    bytes: &'a [u8],
}

// 集中实现 ExecutableImage<'a> 的方法，确保字段不变量只在类型内部被维护。
impl<'a> ExecutableImage<'a> {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(bytes: &'a [u8]) -> Result<Self, LoaderBlocker> {
        if bytes.is_empty() {
            Err(LoaderBlocker::LegitimatePayloadMissing)
        } else {
            Ok(Self { bytes })
        }
    }

    // 返回 bytes 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn bytes(self) -> &'a [u8] {
        self.bytes
    }
}

// ExecutableSegmentPlan 是 ELF 加载器 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecutableSegmentPlan {
    virtual_start: usize,
    virtual_end: usize,
    file_offset: usize,
    file_size: usize,
    memory_size: usize,
    permissions: MappingFlags,
}

// 集中实现 ExecutableSegmentPlan 的方法，确保字段不变量只在类型内部被维护。
impl ExecutableSegmentPlan {
    // 返回 virtual start 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn virtual_start(self) -> usize {
        self.virtual_start
    }

    // 返回 virtual end 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn virtual_end(self) -> usize {
        self.virtual_end
    }

    // 返回 file offset 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn file_offset(self) -> usize {
        self.file_offset
    }

    // 返回 file size 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn file_size(self) -> usize {
        self.file_size
    }

    // 返回 memory size 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn memory_size(self) -> usize {
        self.memory_size
    }

    // 返回 permissions 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn permissions(self) -> MappingFlags {
        self.permissions
    }

    // 返回 page start 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn page_start(self) -> usize {
        align_down(self.virtual_start, PAGE_SIZE)
    }

    // 返回 page end 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn page_end(self) -> usize {
        align_up_saturated(self.virtual_end, PAGE_SIZE)
    }

    // contains_entry 是 ELF 加载器 的辅助函数，负责 contains entry 相关的状态更新或结果计算。
    pub const fn contains_entry(self, entry: usize) -> bool {
        self.virtual_start <= entry && entry < self.virtual_end && self.permissions.is_executable()
    }
}

// ExecutableSegmentPlanSet 是 ELF 加载器 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecutableSegmentPlanSet {
    entries: [Option<ExecutableSegmentPlan>; MAX_LOAD_SEGMENTS],
    len: usize,
}

// 集中实现 ExecutableSegmentPlanSet 的方法，确保字段不变量只在类型内部被维护。
impl ExecutableSegmentPlanSet {
    // 构造 ELF 加载器 的初始空状态，后续写入会从这个稳定基线开始。
    pub const fn empty() -> Self {
        Self {
            entries: [None; MAX_LOAD_SEGMENTS],
            len: 0,
        }
    }

    // push 是 ELF 加载器 的辅助函数，负责 push 相关的状态更新或结果计算。
    pub fn push(&mut self, segment: ExecutableSegmentPlan) -> Result<(), LoaderBlocker> {
        if self.len >= MAX_LOAD_SEGMENTS {
            return Err(LoaderBlocker::TooManyLoadSegments);
        }

        let mut index = 0usize;
        while index < self.len {
            if let Some(existing) = self.entries[index] {
                if ranges_overlap(
                    existing.virtual_start(),
                    existing.virtual_end(),
                    segment.virtual_start(),
                    segment.virtual_end(),
                ) {
                    return Err(LoaderBlocker::OverlappingSegments);
                }
            }
            index += 1;
        }

        self.entries[self.len] = Some(segment);
        self.len += 1;
        Ok(())
    }

    // 返回 len 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn len(self) -> usize {
        self.len
    }

    // get 是 ELF 加载器 的辅助函数，负责 get 相关的状态更新或结果计算。
    pub const fn get(self, index: usize) -> Option<ExecutableSegmentPlan> {
        if index < self.len {
            self.entries[index]
        } else {
            None
        }
    }

    // entry_segment 是 ELF 加载器 的辅助函数，负责 entry segment 相关的状态更新或结果计算。
    pub const fn entry_segment(self, entry: usize) -> Option<ExecutableSegmentPlan> {
        let mut index = 0usize;
        while index < self.len {
            match self.entries[index] {
                Some(segment) if segment.contains_entry(entry) => return Some(segment),
                _ => {}
            }
            index += 1;
        }

        None
    }
}

// AuxEntry 是 ELF 加载器 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuxEntry {
    kind: usize,
    value: usize,
}

// 集中实现 AuxEntry 的方法，确保字段不变量只在类型内部被维护。
impl AuxEntry {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(kind: usize, value: usize) -> Self {
        Self { kind, value }
    }

    // 返回 kind 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn kind(self) -> usize {
        self.kind
    }

    // 返回 value 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn value(self) -> usize {
        self.value
    }
}

// ElfInterpreter 是 ELF 加载器 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ElfInterpreter<'a> {
    path: &'a [u8],
}

// 集中实现 ElfInterpreter<'a> 的方法，确保字段不变量只在类型内部被维护。
impl<'a> ElfInterpreter<'a> {
    // 返回 path 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn path(self) -> &'a [u8] {
        self.path
    }
}

// AuxVectorPlan 是 ELF 加载器 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuxVectorPlan {
    entries: [Option<AuxEntry>; MAX_AUX_ENTRIES],
    len: usize,
}

// 集中实现 AuxVectorPlan 的方法，确保字段不变量只在类型内部被维护。
impl AuxVectorPlan {
    // 构造 ELF 加载器 的初始空状态，后续写入会从这个稳定基线开始。
    pub const fn empty() -> Self {
        Self {
            entries: [None; MAX_AUX_ENTRIES],
            len: 0,
        }
    }

    // 构造 from entries 对应值，并在入口处建立字段之间的不变量。
    pub fn from_entries(entries: &[AuxEntry]) -> Result<Self, LoaderBlocker> {
        if entries.len() > MAX_AUX_ENTRIES {
            return Err(LoaderBlocker::StackLayoutOverflow);
        }

        let mut plan = Self::empty();
        let mut index = 0usize;
        while index < entries.len() {
            plan.entries[index] = Some(entries[index]);
            index += 1;
        }
        plan.len = entries.len();
        Ok(plan)
    }

    // 返回 len 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn len(self) -> usize {
        self.len
    }

    // get 是 ELF 加载器 的辅助函数，负责 get 相关的状态更新或结果计算。
    pub const fn get(self, index: usize) -> Option<AuxEntry> {
        if index < self.len {
            self.entries[index]
        } else {
            None
        }
    }
}

// ExecutableLoadPlan 是 ELF 加载器 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecutableLoadPlan<'a> {
    abi: ExecutableAbi,
    load: UserAddressSpaceLoadPlan<'a>,
    segments: ExecutableSegmentPlanSet,
    auxv: AuxVectorPlan,
    entry: UserEntrySpec,
}

// 集中实现 ExecutableLoadPlan<'a> 的方法，确保字段不变量只在类型内部被维护。
impl<'a> ExecutableLoadPlan<'a> {
    // 返回 abi 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn abi(self) -> ExecutableAbi {
        self.abi
    }

    // 返回 address space load 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn address_space_load(self) -> UserAddressSpaceLoadPlan<'a> {
        self.load
    }

    // 返回 segments 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn segments(self) -> ExecutableSegmentPlanSet {
        self.segments
    }

    // 返回 auxv 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn auxv(self) -> AuxVectorPlan {
        self.auxv
    }

    // 返回 entry 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn entry(self) -> UserEntrySpec {
        self.entry
    }

    // complete 是 ELF 加载器 的辅助函数，负责 complete 相关的状态更新或结果计算。
    pub fn complete(
        self,
        address_space: UserAddressSpace,
    ) -> Result<LoadedUserImage, LoaderBlocker> {
        LoadedUserImage::new(address_space, self.entry, self.segments)
    }
}

// LoadedUserImage 是 ELF 加载器 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LoadedUserImage {
    address_space: UserAddressSpace,
    entry: UserEntrySpec,
    segments: ExecutableSegmentPlanSet,
}

// 集中实现 LoadedUserImage 的方法，确保字段不变量只在类型内部被维护。
impl LoadedUserImage {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub fn new(
        address_space: UserAddressSpace,
        entry: UserEntrySpec,
        segments: ExecutableSegmentPlanSet,
    ) -> Result<Self, LoaderBlocker> {
        let layout = address_space.plan();
        if layout.entry().value() != entry.entry_pc()
            || layout.initial_stack_pointer() != entry.stack_pointer()
        {
            Err(LoaderBlocker::EntrySpecMismatch)
        } else {
            Ok(Self {
                address_space,
                entry,
                segments,
            })
        }
    }

    // 返回 address space 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn address_space(self) -> UserAddressSpace {
        self.address_space
    }

    // 返回 entry 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn entry(self) -> UserEntrySpec {
        self.entry
    }

    // 返回 segments 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn segments(self) -> ExecutableSegmentPlanSet {
        self.segments
    }
}

// ExecutableEntryPlan 给复杂类型取语义化名称，让函数签名更接近业务含义。
pub type ExecutableEntryPlan<'a> = ExecutableLoadPlan<'a>;

// prepare_executable_entry 是 ELF 加载器 的辅助函数，负责 prepare executable entry 相关的状态更新或结果计算。
pub fn prepare_executable_entry<'a>(
    source: Option<&'a [u8]>,
    kernel_globals: KernelGlobalMappings,
    abi: ExecutableAbi,
) -> Result<ExecutableLoadPlan<'a>, LoaderBlocker> {
    prepare_executable_image(source, kernel_globals, abi, &[], &[], &[])
}

// executable_interpreter 是 ELF 加载器 的辅助函数，负责 executable interpreter 相关的状态更新或结果计算。
pub fn executable_interpreter<'a>(
    source: Option<&'a [u8]>,
    abi: ExecutableAbi,
) -> Result<Option<ElfInterpreter<'a>>, LoaderBlocker> {
    let bytes = match source {
        Some(bytes) if !bytes.is_empty() => bytes,
        Some(_) | None => return Err(LoaderBlocker::LegitimatePayloadMissing),
    };
    let image = ExecutableImage::new(bytes)?;
    let header = ElfHeader::parse(image.bytes(), abi)?;
    interpreter_from_program_headers(image.bytes(), header)
}

// prepare_executable_image 是 ELF 加载器 的辅助函数，负责 prepare executable image 相关的状态更新或结果计算。
pub fn prepare_executable_image<'a>(
    source: Option<&'a [u8]>,
    kernel_globals: KernelGlobalMappings,
    abi: ExecutableAbi,
    argv: &[&[u8]],
    envp: &[&[u8]],
    auxv: &[AuxEntry],
) -> Result<ExecutableLoadPlan<'a>, LoaderBlocker> {
    let bytes = match source {
        Some(bytes) if !bytes.is_empty() => bytes,
        Some(_) | None => return Err(LoaderBlocker::LegitimatePayloadMissing),
    };
    let image = ExecutableImage::new(bytes)?;
    let header = ElfHeader::parse(image.bytes(), abi)?;
    let segments = load_segments(image.bytes(), header, kernel_globals)?;
    let entry_pc = header
        .entry
        .checked_add(executable_load_bias(header, EXEC_DYNAMIC_BASE))
        .ok_or(LoaderBlocker::AddressOverflow)?;
    let entry_segment = match segments.entry_segment(entry_pc) {
        Some(segment) => segment,
        None => return Err(LoaderBlocker::EntrySegmentMissing),
    };
    let entry = UserEntryAddress::new(entry_pc).map_err(LoaderBlocker::UserMemory)?;
    let load_auxv = executable_auxv_with_entry(header, segments, entry_pc, auxv)?;
    let (stack_page, stack_pointer, aux_plan) =
        materialize_user_stack(argv, envp, load_auxv.entries())?;
    let user_segments = user_load_segments(image.bytes(), segments)?;

    let text = UserMemoryRegion::new(
        entry_segment.page_start(),
        entry_segment.page_end(),
        MappingFlags::USER_TEXT,
    )
    .map_err(LoaderBlocker::UserMemory)?;
    let stack = UserMemoryRegion::new(
        USER_STACK_TOP - USER_STACK_BYTE_LEN,
        USER_STACK_TOP,
        MappingFlags::USER_STACK,
    )
    .map_err(LoaderBlocker::UserMemory)?;
    let address_space =
        UserAddressSpacePlan::new(kernel_globals, text, stack, entry, stack_pointer)
            .map_err(LoaderBlocker::UserMemory)?;
    let load =
        UserAddressSpaceLoadPlan::new(address_space, image.bytes(), user_segments, stack_page)
            .map_err(LoaderBlocker::UserMemory)?;
    // argc/argv/envp/auxv live on the initial stack; direct exec has no rtld_fini callback.
    let registers = UserRegisterImage::new(0, 0, 0);
    let entry = UserEntrySpec::new(entry, stack_pointer, registers);

    Ok(ExecutableLoadPlan {
        abi,
        load,
        segments,
        auxv: aux_plan,
        entry,
    })
}

// prepare_interpreted_executable_image 是 ELF 加载器 的辅助函数，负责 prepare interpreted executable image 相关的状态更新或结果计算。
pub fn prepare_interpreted_executable_image<'a>(
    source: Option<&'a [u8]>,
    executable_len: usize,
    interpreter_offset: usize,
    interpreter_len: usize,
    kernel_globals: KernelGlobalMappings,
    abi: ExecutableAbi,
    argv: &[&[u8]],
    envp: &[&[u8]],
    auxv: &[AuxEntry],
) -> Result<ExecutableLoadPlan<'a>, LoaderBlocker> {
    let bytes = match source {
        Some(bytes) if !bytes.is_empty() => bytes,
        Some(_) | None => return Err(LoaderBlocker::LegitimatePayloadMissing),
    };
    let interpreter_end = interpreter_offset
        .checked_add(interpreter_len)
        .ok_or(LoaderBlocker::MalformedExecutable)?;
    if executable_len == 0
        || interpreter_len == 0
        || executable_len > bytes.len()
        || interpreter_end > bytes.len()
        || interpreter_offset < executable_len
    {
        return Err(LoaderBlocker::MalformedExecutable);
    }

    let executable = &bytes[..executable_len];
    let interpreter = &bytes[interpreter_offset..interpreter_end];
    let executable_image = ExecutableImage::new(executable)?;
    let interpreter_image = ExecutableImage::new(interpreter)?;
    let executable_header = ElfHeader::parse(executable_image.bytes(), abi)?;
    let interpreter_header = ElfHeader::parse(interpreter_image.bytes(), abi)?;
    if interpreter_from_program_headers(interpreter_image.bytes(), interpreter_header)?.is_some() {
        return Err(LoaderBlocker::UnsupportedExecutable);
    }

    let executable_bias = executable_load_bias(executable_header, EXEC_DYNAMIC_BASE);
    let interpreter_bias = executable_load_bias(interpreter_header, INTERPRETER_DYNAMIC_BASE);
    let executable_entry = executable_header
        .entry
        .checked_add(executable_bias)
        .ok_or(LoaderBlocker::AddressOverflow)?;
    let interpreter_entry = interpreter_header
        .entry
        .checked_add(interpreter_bias)
        .ok_or(LoaderBlocker::AddressOverflow)?;

    let executable_segments = load_segments_for_runtime_linker(
        executable_image.bytes(),
        executable_header,
        kernel_globals,
        executable_bias,
    )?;
    let interpreter_segments = load_segments_for_runtime_linker(
        interpreter_image.bytes(),
        interpreter_header,
        kernel_globals,
        interpreter_bias,
    )?;
    let entry_segment = match interpreter_segments.entry_segment(interpreter_entry) {
        Some(segment) => segment,
        None => return Err(LoaderBlocker::EntrySegmentMissing),
    };

    let mut user_segments = user_load_segments_with_source_base(bytes, executable_segments, 0)?;
    append_user_segments(
        &mut user_segments,
        user_load_segments_with_source_base(bytes, interpreter_segments, interpreter_offset)?,
    )?;

    let mut load_segments = ExecutableSegmentPlanSet::empty();
    append_executable_segments(&mut load_segments, executable_segments)?;
    append_executable_segments(&mut load_segments, interpreter_segments)?;

    let mut runtime_auxv = [AuxEntry::new(AT_NULL, 0); MAX_AUX_ENTRIES];
    let mut runtime_auxc = 0usize;
    runtime_auxv[runtime_auxc] = AuxEntry::new(AT_BASE, interpreter_bias);
    runtime_auxc += 1;
    let mut caller_index = 0usize;
    while caller_index < auxv.len() {
        if runtime_auxc >= runtime_auxv.len() {
            return Err(LoaderBlocker::StackLayoutOverflow);
        }
        runtime_auxv[runtime_auxc] = auxv[caller_index];
        runtime_auxc += 1;
        caller_index += 1;
    }

    let entry = UserEntryAddress::new(interpreter_entry).map_err(LoaderBlocker::UserMemory)?;
    let load_auxv = executable_auxv_with_entry(
        executable_header,
        executable_segments,
        executable_entry,
        &runtime_auxv[..runtime_auxc],
    )?;
    let (stack_page, stack_pointer, aux_plan) =
        materialize_user_stack(argv, envp, load_auxv.entries())?;

    let text = UserMemoryRegion::new(
        entry_segment.page_start(),
        entry_segment.page_end(),
        MappingFlags::USER_TEXT,
    )
    .map_err(LoaderBlocker::UserMemory)?;
    let stack = UserMemoryRegion::new(
        USER_STACK_TOP - USER_STACK_BYTE_LEN,
        USER_STACK_TOP,
        MappingFlags::USER_STACK,
    )
    .map_err(LoaderBlocker::UserMemory)?;
    let address_space =
        UserAddressSpacePlan::new(kernel_globals, text, stack, entry, stack_pointer)
            .map_err(LoaderBlocker::UserMemory)?;
    let load = UserAddressSpaceLoadPlan::new(address_space, bytes, user_segments, stack_page)
        .map_err(LoaderBlocker::UserMemory)?;
    let registers = UserRegisterImage::new(0, 0, 0);
    let entry = UserEntrySpec::new(entry, stack_pointer, registers);

    Ok(ExecutableLoadPlan {
        abi,
        load,
        segments: load_segments,
        auxv: aux_plan,
        entry,
    })
}

// ExecutableAuxv 是 ELF 加载器 的状态载体，字段组合表达需要一起维护的不变量。
struct ExecutableAuxv {
    entries: [AuxEntry; MAX_AUX_ENTRIES],
    len: usize,
}

// 集中实现 ExecutableAuxv 的方法，确保字段不变量只在类型内部被维护。
impl ExecutableAuxv {
    // 构造 ELF 加载器 的初始空状态，后续写入会从这个稳定基线开始。
    const fn empty() -> Self {
        Self {
            entries: [AuxEntry::new(AT_NULL, 0); MAX_AUX_ENTRIES],
            len: 0,
        }
    }

    // push 是 ELF 加载器 的辅助函数，负责 push 相关的状态更新或结果计算。
    fn push(&mut self, entry: AuxEntry) -> Result<(), LoaderBlocker> {
        if self.len >= self.entries.len() {
            return Err(LoaderBlocker::StackLayoutOverflow);
        }
        self.entries[self.len] = entry;
        self.len += 1;
        Ok(())
    }

    // 返回 entries 字段或派生状态，让调用方无需直接访问内部结构。
    fn entries(&self) -> &[AuxEntry] {
        &self.entries[..self.len]
    }
}

// executable_auxv_with_entry 是 ELF 加载器 的辅助函数，负责 executable auxv with entry 相关的状态更新或结果计算。
fn executable_auxv_with_entry(
    header: ElfHeader,
    segments: ExecutableSegmentPlanSet,
    entry: usize,
    caller_auxv: &[AuxEntry],
) -> Result<ExecutableAuxv, LoaderBlocker> {
    let mut auxv = ExecutableAuxv::empty();
    if let Some(phdr) = program_header_user_address(header, segments)? {
        auxv.push(AuxEntry::new(AT_PHDR, phdr))?;
    }
    auxv.push(AuxEntry::new(AT_PHENT, header.program_header_entry_size))?;
    auxv.push(AuxEntry::new(AT_PHNUM, header.program_header_count))?;
    auxv.push(AuxEntry::new(AT_ENTRY, entry))?;

    let mut index = 0usize;
    while index < caller_auxv.len() {
        auxv.push(caller_auxv[index])?;
        index += 1;
    }
    Ok(auxv)
}

// 计算或更新 program header user address，保持页对齐、权限位和地址边界一致。
fn program_header_user_address(
    header: ElfHeader,
    segments: ExecutableSegmentPlanSet,
) -> Result<Option<usize>, LoaderBlocker> {
    let table_size = header
        .program_header_entry_size
        .checked_mul(header.program_header_count)
        .ok_or(LoaderBlocker::MalformedExecutable)?;
    let table_start = header.program_header_offset;
    let table_end = table_start
        .checked_add(table_size)
        .ok_or(LoaderBlocker::MalformedExecutable)?;

    let mut index = 0usize;
    while index < segments.len() {
        let segment = match segments.get(index) {
            Some(segment) => segment,
            None => return Err(LoaderBlocker::MalformedExecutable),
        };
        let file_start = segment.file_offset();
        let file_end = file_start
            .checked_add(segment.file_size())
            .ok_or(LoaderBlocker::MalformedExecutable)?;
        if table_start >= file_start && table_end <= file_end {
            let offset = table_start - file_start;
            return segment
                .virtual_start()
                .checked_add(offset)
                .map(Some)
                .ok_or(LoaderBlocker::AddressOverflow);
        }
        index += 1;
    }

    Ok(None)
}

// 把 executable segments 加入当前状态集合，并同步维护长度、索引或等待关系。
fn append_executable_segments(
    target: &mut ExecutableSegmentPlanSet,
    source: ExecutableSegmentPlanSet,
) -> Result<(), LoaderBlocker> {
    let mut index = 0usize;
    while index < source.len() {
        match source.get(index) {
            Some(segment) => target.push(segment)?,
            None => return Err(LoaderBlocker::MalformedExecutable),
        }
        index += 1;
    }
    Ok(())
}

// 把 user segments 加入当前状态集合，并同步维护长度、索引或等待关系。
fn append_user_segments(
    target: &mut UserLoadSegmentSet,
    source: UserLoadSegmentSet,
) -> Result<(), LoaderBlocker> {
    let mut index = 0usize;
    while index < source.len() {
        match source.get(index) {
            Some(segment) => target.push(segment).map_err(LoaderBlocker::UserMemory)?,
            None => return Err(LoaderBlocker::MalformedExecutable),
        }
        index += 1;
    }
    Ok(())
}

// executable_load_bias 是 ELF 加载器 的辅助函数，负责 executable load bias 相关的状态更新或结果计算。
const fn executable_load_bias(header: ElfHeader, dynamic_base: usize) -> usize {
    if header.kind == ET_DYN {
        dynamic_base
    } else {
        0
    }
}

// ElfHeader 是 ELF 加载器 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy)]
struct ElfHeader {
    kind: u16,
    entry: usize,
    program_header_offset: usize,
    program_header_entry_size: usize,
    program_header_count: usize,
}

// 集中实现 ElfHeader 的方法，确保字段不变量只在类型内部被维护。
impl ElfHeader {
    // parse 是 ELF 加载器 的辅助函数，负责 parse 相关的状态更新或结果计算。
    fn parse(bytes: &[u8], abi: ExecutableAbi) -> Result<Self, LoaderBlocker> {
        if bytes.len() < ELF_HEADER_SIZE || &bytes[0..4] != ELF_MAGIC {
            return Err(LoaderBlocker::MalformedExecutable);
        }
        if bytes[4] != ELF_CLASS_64 || bytes[5] != ELF_DATA_LITTLE {
            return Err(LoaderBlocker::UnsupportedExecutable);
        }
        if bytes[6] != ELF_VERSION_CURRENT as u8 {
            return Err(LoaderBlocker::UnsupportedExecutable);
        }
        if let Some(os_abi) = abi.os_abi() {
            if bytes[7] != os_abi {
                return Err(LoaderBlocker::UnsupportedExecutable);
            }
        }
        let kind = read_u16(bytes, 16)?;
        if kind != ET_EXEC && kind != ET_DYN {
            return Err(LoaderBlocker::UnsupportedExecutable);
        }
        if read_u16(bytes, 18)? != abi.elf_machine() {
            return Err(LoaderBlocker::UnsupportedExecutable);
        }
        if read_u32(bytes, 20)? != ELF_VERSION_CURRENT {
            return Err(LoaderBlocker::UnsupportedExecutable);
        }
        let entry = read_u64(bytes, 24)? as usize;
        UserEntryAddress::new(entry).map_err(LoaderBlocker::UserMemory)?;
        let program_header_offset = read_u64(bytes, 32)? as usize;
        let header_size = read_u16(bytes, 52)? as usize;
        let program_header_entry_size = read_u16(bytes, 54)? as usize;
        let program_header_count = read_u16(bytes, 56)? as usize;
        if header_size != ELF_HEADER_SIZE
            || program_header_entry_size != PROGRAM_HEADER_SIZE
            || program_header_count == 0
        {
            return Err(LoaderBlocker::MalformedExecutable);
        }

        Ok(Self {
            kind,
            entry,
            program_header_offset,
            program_header_entry_size,
            program_header_count,
        })
    }
}

// ProgramHeader 是 ELF 加载器 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy)]
struct ProgramHeader {
    kind: u32,
    flags: u32,
    file_offset: usize,
    virtual_address: usize,
    file_size: usize,
    memory_size: usize,
    align: usize,
}

// 集中实现 ProgramHeader 的方法，确保字段不变量只在类型内部被维护。
impl ProgramHeader {
    // parse 是 ELF 加载器 的辅助函数，负责 parse 相关的状态更新或结果计算。
    fn parse(bytes: &[u8], offset: usize) -> Result<Self, LoaderBlocker> {
        Ok(Self {
            kind: read_u32(bytes, offset)?,
            flags: read_u32(bytes, offset + 4)?,
            file_offset: read_u64(bytes, offset + 8)? as usize,
            virtual_address: read_u64(bytes, offset + 16)? as usize,
            file_size: read_u64(bytes, offset + 32)? as usize,
            memory_size: read_u64(bytes, offset + 40)? as usize,
            align: read_u64(bytes, offset + 48)? as usize,
        })
    }
}

// LoaderBlocker 列出ELF 加载器的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LoaderBlocker {
    AddressOverflow,
    EntrySegmentMissing,
    EntrySpecMismatch,
    KernelRangeViolation,
    LegitimatePayloadMissing,
    MalformedExecutable,
    OverlappingSegments,
    SegmentAlignmentInvalid,
    SegmentTooLarge,
    StackAlignmentInvalid,
    StackLayoutOverflow,
    StackStringContainsNul,
    TooManyLoadSegments,
    UnsupportedExecutable,
    UnsupportedSegmentPermissions,
    UserMemory(UserMemoryBlocker),
}

// 校验 segment alignment，提前拒绝越界、空指针或不受支持的组合。
fn validate_segment_alignment(program: ProgramHeader) -> Result<(), LoaderBlocker> {
    if program.align == 0 || program.align == 1 {
        return Ok(());
    }
    if !program.align.is_power_of_two() {
        return Err(LoaderBlocker::SegmentAlignmentInvalid);
    }
    if program.virtual_address % program.align != program.file_offset % program.align {
        Err(LoaderBlocker::SegmentAlignmentInvalid)
    } else {
        Ok(())
    }
}

// segment_permissions 是 ELF 加载器 的辅助函数，负责 segment permissions 相关的状态更新或结果计算。
fn segment_permissions(flags: u32) -> Result<MappingFlags, LoaderBlocker> {
    let read = flags & PF_R != 0;
    let write = flags & PF_W != 0;
    let execute = flags & PF_X != 0;
    if !read {
        return Err(LoaderBlocker::UnsupportedSegmentPermissions);
    }
    Ok(MappingFlags::user(read, write, execute))
}

// 读取 u16，并在结果进入ELF 加载器前完成边界和格式检查。
fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, LoaderBlocker> {
    let data = read_array::<2>(bytes, offset)?;
    Ok(u16::from_le_bytes(data))
}

// 读取 u32，并在结果进入ELF 加载器前完成边界和格式检查。
fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, LoaderBlocker> {
    let data = read_array::<4>(bytes, offset)?;
    Ok(u32::from_le_bytes(data))
}

// 读取 u64，并在结果进入ELF 加载器前完成边界和格式检查。
fn read_u64(bytes: &[u8], offset: usize) -> Result<u64, LoaderBlocker> {
    let data = read_array::<8>(bytes, offset)?;
    Ok(u64::from_le_bytes(data))
}

// 读取 array，并在结果进入ELF 加载器前完成边界和格式检查。
fn read_array<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], LoaderBlocker> {
    let end = offset
        .checked_add(N)
        .ok_or(LoaderBlocker::MalformedExecutable)?;
    if end > bytes.len() {
        return Err(LoaderBlocker::MalformedExecutable);
    }

    let mut data = [0u8; N];
    data.copy_from_slice(&bytes[offset..end]);
    Ok(data)
}

// align_down 是 ELF 加载器 的辅助函数，负责 align down 相关的状态更新或结果计算。
const fn align_down(value: usize, align: usize) -> usize {
    value / align * align
}

// align_up_saturated 是 ELF 加载器 的辅助函数，负责 align up saturated 相关的状态更新或结果计算。
const fn align_up_saturated(value: usize, align: usize) -> usize {
    if value % align == 0 {
        value
    } else {
        align_down(value, align) + align
    }
}

// align_up 是 ELF 加载器 的辅助函数，负责 align up 相关的状态更新或结果计算。
fn align_up(value: usize, align: usize) -> Result<usize, LoaderBlocker> {
    if value % align == 0 {
        Ok(value)
    } else {
        align_down(value, align)
            .checked_add(align)
            .ok_or(LoaderBlocker::AddressOverflow)
    }
}

// ranges_overlap 是 ELF 加载器 的辅助函数，负责 ranges overlap 相关的状态更新或结果计算。
const fn ranges_overlap(
    first_start: usize,
    first_end: usize,
    second_start: usize,
    second_end: usize,
) -> bool {
    first_start < second_end && second_start < first_end
}

// range_overlaps_kernel_globals 是 ELF 加载器 的辅助函数，负责 range overlaps kernel globals 相关的状态更新或结果计算。
const fn range_overlaps_kernel_globals(
    start: usize,
    end: usize,
    kernel_globals: KernelGlobalMappings,
) -> bool {
    let mapping = kernel_globals.image_mapping();
    let kernel_start = mapping.virt_start();
    let kernel_end = mapping.virt_start() + mapping.byte_len();

    start < kernel_end && kernel_start < end
}
