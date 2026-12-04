use super::*;

// 读取 segments，并在结果进入ELF 加载器前完成边界和格式检查。
pub(super) fn load_segments(
    bytes: &[u8],
    header: ElfHeader,
    kernel_globals: KernelGlobalMappings,
) -> Result<ExecutableSegmentPlanSet, LoaderBlocker> {
    load_segments_with_bias(
        bytes,
        header,
        kernel_globals,
        executable_load_bias(header, EXEC_DYNAMIC_BASE),
        false,
    )
}

// 读取 segments for runtime linker，并在结果进入ELF 加载器前完成边界和格式检查。
pub(super) fn load_segments_for_runtime_linker(
    bytes: &[u8],
    header: ElfHeader,
    kernel_globals: KernelGlobalMappings,
    load_bias: usize,
) -> Result<ExecutableSegmentPlanSet, LoaderBlocker> {
    load_segments_with_bias(bytes, header, kernel_globals, load_bias, true)
}

// 读取 segments with bias，并在结果进入ELF 加载器前完成边界和格式检查。
fn load_segments_with_bias(
    bytes: &[u8],
    header: ElfHeader,
    kernel_globals: KernelGlobalMappings,
    load_bias: usize,
    allow_interpreter_runtime: bool,
) -> Result<ExecutableSegmentPlanSet, LoaderBlocker> {
    let scan = scan_load_segments(bytes, header, kernel_globals, load_bias)?;
    if !allow_interpreter_runtime && scan.dynamic.requires_interpreter_runtime() {
        return Err(LoaderBlocker::UnsupportedExecutable);
    }
    if let Some(error) = scan.segment_error {
        return Err(error);
    }

    if scan.segments.len() == 0 {
        Err(LoaderBlocker::EntrySegmentMissing)
    } else {
        Ok(scan.segments)
    }
}

// LoadSegmentScan 是 ELF 加载器 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct LoadSegmentScan {
    dynamic: DynamicProfile,
    segments: ExecutableSegmentPlanSet,
    segment_error: Option<LoaderBlocker>,
}

// scan_load_segments 是 ELF 加载器 的辅助函数，负责 scan load segments 相关的状态更新或结果计算。
fn scan_load_segments(
    bytes: &[u8],
    header: ElfHeader,
    kernel_globals: KernelGlobalMappings,
    load_bias: usize,
) -> Result<LoadSegmentScan, LoaderBlocker> {
    validate_program_header_table(bytes, header)?;
    let mut dynamic = DynamicProfile::empty();
    let mut segments = ExecutableSegmentPlanSet::empty();
    let mut segment_error = None;
    let mut index = 0usize;
    while index < header.program_header_count {
        let program = program_header_at(bytes, header, index)?;
        match program.kind {
            PT_LOAD if segment_error.is_none() => {
                match segment_from_program(bytes, program, kernel_globals, load_bias)
                    .and_then(|segment| segments.push(segment))
                {
                    Ok(()) => {}
                    Err(error) => segment_error = Some(error),
                }
            }
            PT_DYNAMIC => parse_dynamic_segment(bytes, program, &mut dynamic)?,
            PT_INTERP => dynamic.interpreter = true,
            _ => {}
        }
        index += 1;
    }

    Ok(LoadSegmentScan {
        dynamic,
        segments,
        segment_error,
    })
}

// DynamicProfile 是 ELF 加载器 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct DynamicProfile {
    interpreter: bool,
    external_dependencies: bool,
    relocations: bool,
}

// 集中实现 DynamicProfile 的方法，确保字段不变量只在类型内部被维护。
impl DynamicProfile {
    // 构造 ELF 加载器 的初始空状态，后续写入会从这个稳定基线开始。
    const fn empty() -> Self {
        Self {
            interpreter: false,
            external_dependencies: false,
            relocations: false,
        }
    }

    // 返回 requires interpreter runtime 字段或派生状态，让调用方无需直接访问内部结构。
    const fn requires_interpreter_runtime(self) -> bool {
        self.interpreter && (self.external_dependencies || self.relocations)
    }
}

// 解析 dynamic segment 的原始字节或标志位，生成后续代码可直接使用的语义字段。
fn parse_dynamic_segment(
    bytes: &[u8],
    program: ProgramHeader,
    profile: &mut DynamicProfile,
) -> Result<(), LoaderBlocker> {
    let end = program
        .file_offset
        .checked_add(program.file_size)
        .ok_or(LoaderBlocker::MalformedExecutable)?;
    if end > bytes.len() || program.file_size % 16 != 0 {
        return Err(LoaderBlocker::MalformedExecutable);
    }

    let mut offset = program.file_offset;
    while offset < end {
        let tag = read_u64(bytes, offset)?;
        let value = read_u64(bytes, offset + 8)?;
        match tag {
            DT_NULL => return Ok(()),
            DT_NEEDED | DT_TEXTREL => profile.external_dependencies = true,
            DT_PLTRELSZ | DT_RELASZ | DT_RELSZ | DT_RELRSZ if value != 0 => {
                profile.relocations = true;
            }
            DT_RELA | DT_REL | DT_JMPREL if value != 0 => {}
            _ => {}
        }
        offset += 16;
    }

    Err(LoaderBlocker::MalformedExecutable)
}

// interpreter_from_program_headers 是 ELF 加载器 的辅助函数，负责 interpreter from program headers 相关的状态更新或结果计算。
pub(super) fn interpreter_from_program_headers<'a>(
    bytes: &'a [u8],
    header: ElfHeader,
) -> Result<Option<ElfInterpreter<'a>>, LoaderBlocker> {
    validate_program_header_table(bytes, header)?;

    let mut interpreter = None;
    let mut index = 0usize;
    while index < header.program_header_count {
        let program = program_header_at(bytes, header, index)?;
        if program.kind == PT_INTERP {
            if interpreter.is_some() {
                return Err(LoaderBlocker::MalformedExecutable);
            }
            interpreter = Some(interpreter_from_program(bytes, program)?);
        }
        index += 1;
    }

    Ok(interpreter)
}

// 校验 program header table，提前拒绝越界、空指针或不受支持的组合。
fn validate_program_header_table(bytes: &[u8], header: ElfHeader) -> Result<(), LoaderBlocker> {
    let table_size = header
        .program_header_entry_size
        .checked_mul(header.program_header_count)
        .ok_or(LoaderBlocker::MalformedExecutable)?;
    let table_end = header
        .program_header_offset
        .checked_add(table_size)
        .ok_or(LoaderBlocker::MalformedExecutable)?;
    if table_end > bytes.len() {
        Err(LoaderBlocker::MalformedExecutable)
    } else {
        Ok(())
    }
}

// program_header_at 是 ELF 加载器 的辅助函数，负责 program header at 相关的状态更新或结果计算。
fn program_header_at(
    bytes: &[u8],
    header: ElfHeader,
    index: usize,
) -> Result<ProgramHeader, LoaderBlocker> {
    let offset = index
        .checked_mul(header.program_header_entry_size)
        .and_then(|value| header.program_header_offset.checked_add(value))
        .ok_or(LoaderBlocker::MalformedExecutable)?;
    ProgramHeader::parse(bytes, offset)
}

// interpreter_from_program 是 ELF 加载器 的辅助函数，负责 interpreter from program 相关的状态更新或结果计算。
fn interpreter_from_program<'a>(
    bytes: &'a [u8],
    program: ProgramHeader,
) -> Result<ElfInterpreter<'a>, LoaderBlocker> {
    let end = program
        .file_offset
        .checked_add(program.file_size)
        .ok_or(LoaderBlocker::MalformedExecutable)?;
    if program.file_size < 2 || end > bytes.len() {
        return Err(LoaderBlocker::MalformedExecutable);
    }
    let raw = &bytes[program.file_offset..end];
    let mut path_len = 0usize;
    while path_len < raw.len() && raw[path_len] != 0 {
        path_len += 1;
    }
    if path_len == 0 || path_len == raw.len() {
        return Err(LoaderBlocker::MalformedExecutable);
    }

    let mut trailing = path_len + 1;
    while trailing < raw.len() {
        if raw[trailing] != 0 {
            return Err(LoaderBlocker::MalformedExecutable);
        }
        trailing += 1;
    }

    Ok(ElfInterpreter {
        path: &raw[..path_len],
    })
}

// segment_from_program 是 ELF 加载器 的辅助函数，负责 segment from program 相关的状态更新或结果计算。
fn segment_from_program(
    bytes: &[u8],
    program: ProgramHeader,
    kernel_globals: KernelGlobalMappings,
    load_bias: usize,
) -> Result<ExecutableSegmentPlan, LoaderBlocker> {
    if program.memory_size == 0 || program.file_size > program.memory_size {
        return Err(LoaderBlocker::MalformedExecutable);
    }
    let virtual_start = program
        .virtual_address
        .checked_add(load_bias)
        .ok_or(LoaderBlocker::AddressOverflow)?;
    let virtual_end = virtual_start
        .checked_add(program.memory_size)
        .ok_or(LoaderBlocker::AddressOverflow)?;
    let file_end = program
        .file_offset
        .checked_add(program.file_size)
        .ok_or(LoaderBlocker::MalformedExecutable)?;
    if file_end > bytes.len() {
        return Err(LoaderBlocker::MalformedExecutable);
    }
    validate_segment_alignment(program)?;
    let permissions = segment_permissions(program.flags)?;
    let page_start = align_down(virtual_start, PAGE_SIZE);
    let page_end = align_up(virtual_end, PAGE_SIZE)?;
    UserMemoryRegion::new(page_start, page_end, permissions).map_err(LoaderBlocker::UserMemory)?;
    if range_overlaps_kernel_globals(page_start, page_end, kernel_globals) {
        return Err(LoaderBlocker::KernelRangeViolation);
    }

    Ok(ExecutableSegmentPlan {
        virtual_start,
        virtual_end,
        file_offset: program.file_offset,
        file_size: program.file_size,
        memory_size: program.memory_size,
        permissions,
    })
}

// user_load_segments 是 ELF 加载器 的辅助函数，负责 user load segments 相关的状态更新或结果计算。
pub(super) fn user_load_segments(
    bytes: &[u8],
    segments: ExecutableSegmentPlanSet,
) -> Result<UserLoadSegmentSet, LoaderBlocker> {
    user_load_segments_with_source_base(bytes, segments, 0)
}

// user_load_segments_with_source_base 是 ELF 加载器 的辅助函数，负责 user load segments with source base 相关的状态更新或结果计算。
pub(super) fn user_load_segments_with_source_base(
    bytes: &[u8],
    segments: ExecutableSegmentPlanSet,
    source_base: usize,
) -> Result<UserLoadSegmentSet, LoaderBlocker> {
    let mut user_segments = UserLoadSegmentSet::empty();
    let mut segment_index = 0usize;
    while segment_index < segments.len() {
        let segment = match segments.get(segment_index) {
            Some(segment) => segment,
            None => return Err(LoaderBlocker::MalformedExecutable),
        };
        let user_segment = UserLoadSegment::new_with_source_base(
            segment.virtual_start(),
            source_base,
            segment.file_offset(),
            segment.file_size(),
            segment.memory_size(),
            segment.permissions(),
            bytes.len(),
        )
        .map_err(LoaderBlocker::UserMemory)?;
        user_segments
            .push(user_segment)
            .map_err(LoaderBlocker::UserMemory)?;
        segment_index += 1;
    }

    Ok(user_segments)
}
