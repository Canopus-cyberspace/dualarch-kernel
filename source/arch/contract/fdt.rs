use super::boot::{BootInitBlocker, BootInitPath};
use crate::core::mm::{BootMemoryBlocker, KernelLayout, PhysRange, PAGE_SIZE};

// FDT_MAGIC 是跨架构契约依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const FDT_MAGIC: u32 = 0xd00d_feed;
// FDT_BEGIN_NODE 是跨架构契约依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const FDT_BEGIN_NODE: u32 = 1;
// FDT_END_NODE 是跨架构契约依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const FDT_END_NODE: u32 = 2;
// FDT_PROP 是跨架构契约依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const FDT_PROP: u32 = 3;
// FDT_NOP 是跨架构契约依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const FDT_NOP: u32 = 4;
// FDT_END 是跨架构契约依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const FDT_END: u32 = 9;
// FDT_HEADER_LEN 固定长度或数量边界，相关检查统一引用这个约束。
const FDT_HEADER_LEN: usize = 40;
// MAX_FDT_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const MAX_FDT_SIZE: usize = 2 * 1024 * 1024;

// discover_memory 是 跨架构契约 的辅助函数，负责 discover memory 相关的状态更新或结果计算。
pub unsafe fn discover_memory(
    fdt: usize,
    layout: KernelLayout,
) -> Result<PhysRange, BootMemoryBlocker> {
    let header = unsafe { FdtHeader::read(fdt)? };
    let bytes = unsafe { core::slice::from_raw_parts(fdt as *const u8, header.total_size) };
    let struct_block = checked_block(bytes, header.struct_offset, header.struct_size)?;
    let strings = checked_block(bytes, header.strings_offset, header.strings_size)?;

    parse_memory_range(struct_block, strings, layout)
}

// 处理 discover boot init path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
pub unsafe fn discover_boot_init_path(fdt: usize) -> Result<BootInitPath, BootInitBlocker> {
    let header = unsafe { FdtHeader::read(fdt) }.map_err(map_boot_init_blocker)?;
    let bytes = unsafe { core::slice::from_raw_parts(fdt as *const u8, header.total_size) };
    let struct_block = checked_block(bytes, header.struct_offset, header.struct_size)
        .map_err(map_boot_init_blocker)?;
    let strings = checked_block(bytes, header.strings_offset, header.strings_size)
        .map_err(map_boot_init_blocker)?;

    parse_chosen_bootargs(struct_block, strings)
}

// 解析 memory range 的原始字节或标志位，生成后续代码可直接使用的语义字段。
fn parse_memory_range(
    struct_block: &[u8],
    strings: &[u8],
    layout: KernelLayout,
) -> Result<PhysRange, BootMemoryBlocker> {
    let mut cursor = 0usize;
    let mut depth = 0usize;
    let mut address_cells = 2usize;
    let mut size_cells = 1usize;
    let mut memory_node_depth = 0usize;
    let mut saw_memory_node = false;

    loop {
        let token = read_be32_at(struct_block, cursor)?;
        cursor += 4;

        match token {
            FDT_BEGIN_NODE => {
                let (name, next) = read_node_name(struct_block, cursor)?;
                depth = depth
                    .checked_add(1)
                    .ok_or(BootMemoryBlocker::FirmwareTableMalformed)?;
                cursor = align_cursor(next, struct_block.len())?;

                if depth == 2 && is_memory_node_name(name) {
                    saw_memory_node = true;
                    memory_node_depth = depth;
                }
            }
            FDT_END_NODE => {
                if depth == 0 {
                    return Err(BootMemoryBlocker::FirmwareTableMalformed);
                }
                if memory_node_depth == depth {
                    memory_node_depth = 0;
                }
                depth -= 1;
            }
            FDT_PROP => {
                let len = read_be32_at(struct_block, cursor)? as usize;
                let name_offset = read_be32_at(struct_block, cursor + 4)? as usize;
                let value_start = cursor + 8;
                let value_end = value_start
                    .checked_add(len)
                    .ok_or(BootMemoryBlocker::FirmwareTableMalformed)?;
                if value_end > struct_block.len() {
                    return Err(BootMemoryBlocker::FirmwareTableMalformed);
                }
                cursor = align_cursor(value_end, struct_block.len())?;

                let name = string_at(strings, name_offset)?;
                let value = &struct_block[value_start..value_end];
                if depth == 1 {
                    if name == b"#address-cells" {
                        address_cells = read_single_cell(value)?;
                    } else if name == b"#size-cells" {
                        size_cells = read_single_cell(value)?;
                    }
                } else if memory_node_depth == depth && name == b"reg" {
                    if let Some(range) =
                        usable_range_from_reg(value, address_cells, size_cells, layout)?
                    {
                        return Ok(range);
                    }
                }
            }
            FDT_NOP => {}
            FDT_END => break,
            _ => return Err(BootMemoryBlocker::FirmwareTableMalformed),
        }
    }

    if saw_memory_node {
        Err(BootMemoryBlocker::KernelImageOutsideUsableMemory)
    } else {
        Err(BootMemoryBlocker::MemoryNodeMissing)
    }
}

// 解析 chosen bootargs 的原始字节或标志位，生成后续代码可直接使用的语义字段。
fn parse_chosen_bootargs(
    struct_block: &[u8],
    strings: &[u8],
) -> Result<BootInitPath, BootInitBlocker> {
    let mut cursor = 0usize;
    let mut depth = 0usize;
    let mut chosen_depth = 0usize;

    loop {
        let token = read_be32_at(struct_block, cursor).map_err(map_boot_init_blocker)?;
        cursor += 4;

        match token {
            FDT_BEGIN_NODE => {
                let (name, next) =
                    read_node_name(struct_block, cursor).map_err(map_boot_init_blocker)?;
                depth = depth
                    .checked_add(1)
                    .ok_or(BootInitBlocker::FirmwareTableMalformed)?;
                cursor = align_cursor(next, struct_block.len()).map_err(map_boot_init_blocker)?;

                if depth == 2 && name == b"chosen" {
                    chosen_depth = depth;
                }
            }
            FDT_END_NODE => {
                if depth == 0 {
                    return Err(BootInitBlocker::FirmwareTableMalformed);
                }
                if chosen_depth == depth {
                    chosen_depth = 0;
                }
                depth -= 1;
            }
            FDT_PROP => {
                let len =
                    read_be32_at(struct_block, cursor).map_err(map_boot_init_blocker)? as usize;
                let name_offset =
                    read_be32_at(struct_block, cursor + 4).map_err(map_boot_init_blocker)? as usize;
                let value_start = cursor + 8;
                let value_end = value_start
                    .checked_add(len)
                    .ok_or(BootInitBlocker::FirmwareTableMalformed)?;
                if value_end > struct_block.len() {
                    return Err(BootInitBlocker::FirmwareTableMalformed);
                }
                cursor =
                    align_cursor(value_end, struct_block.len()).map_err(map_boot_init_blocker)?;

                let name = string_at(strings, name_offset).map_err(map_boot_init_blocker)?;
                if chosen_depth == depth && name == b"bootargs" {
                    return init_path_from_bootargs(&struct_block[value_start..value_end]);
                }
            }
            FDT_NOP => {}
            FDT_END => break,
            _ => return Err(BootInitBlocker::FirmwareTableMalformed),
        }
    }

    Err(BootInitBlocker::NoBootInitPath)
}

// usable_range_from_reg 是 跨架构契约 的辅助函数，负责 usable range from reg 相关的状态更新或结果计算。
fn usable_range_from_reg(
    reg: &[u8],
    address_cells: usize,
    size_cells: usize,
    layout: KernelLayout,
) -> Result<Option<PhysRange>, BootMemoryBlocker> {
    if address_cells == 0 || address_cells > 2 || size_cells == 0 || size_cells > 2 {
        return Err(BootMemoryBlocker::FirmwareTableMalformed);
    }

    let entry_cells = address_cells
        .checked_add(size_cells)
        .ok_or(BootMemoryBlocker::FirmwareTableMalformed)?;
    let entry_bytes = entry_cells
        .checked_mul(4)
        .ok_or(BootMemoryBlocker::FirmwareTableMalformed)?;
    if entry_bytes == 0 || reg.len() % entry_bytes != 0 {
        return Err(BootMemoryBlocker::FirmwareTableMalformed);
    }

    let mut offset = 0usize;
    while offset < reg.len() {
        let base = read_cells(reg, offset, address_cells)?;
        let size = read_cells(reg, offset + address_cells * 4, size_cells)?;
        let end = base
            .checked_add(size)
            .ok_or(BootMemoryBlocker::FirmwareTableMalformed)?;
        let image = layout.image();

        if base <= image.start() && image.end() <= end {
            let first_free = align_up(image.end(), PAGE_SIZE)?;
            let last_free = align_down(end, PAGE_SIZE);
            if first_free < last_free {
                return Ok(Some(
                    PhysRange::new(first_free, last_free)
                        .map_err(|_| BootMemoryBlocker::FirmwareTableMalformed)?,
                ));
            }
            return Err(BootMemoryBlocker::NoUsableFramesAfterKernel);
        }

        offset += entry_bytes;
    }

    Ok(None)
}

// 初始化 path from bootargs 相关硬件或运行时状态，为 跨架构契约 后续工作做准备。
fn init_path_from_bootargs(bootargs: &[u8]) -> Result<BootInitPath, BootInitBlocker> {
    let mut init_path = None;
    let mut cursor = 0usize;
    while cursor < bootargs.len() {
        while cursor < bootargs.len() && is_bootarg_separator(bootargs[cursor]) {
            cursor += 1;
        }
        let start = cursor;
        while cursor < bootargs.len() && !is_bootarg_separator(bootargs[cursor]) {
            cursor += 1;
        }
        if start < cursor && bootargs[start..cursor].starts_with(b"init=") {
            init_path = Some(BootInitPath::new(&bootargs[start + 5..cursor])?);
            break;
        }
    }

    let mut path = match init_path {
        Some(path) => path,
        None => return Err(BootInitBlocker::NoBootInitPath),
    };

    cursor = 0;
    while cursor < bootargs.len() {
        while cursor < bootargs.len() && is_bootarg_separator(bootargs[cursor]) {
            cursor += 1;
        }
        let start = cursor;
        while cursor < bootargs.len() && !is_bootarg_separator(bootargs[cursor]) {
            cursor += 1;
        }
        if start < cursor && bootargs[start..cursor].starts_with(b"init.arg=") {
            path.push_arg(&bootargs[start + 9..cursor])?;
        }
    }

    Ok(path)
}

// 读取 single cell，并在结果进入跨架构契约前完成边界和格式检查。
fn read_single_cell(value: &[u8]) -> Result<usize, BootMemoryBlocker> {
    if value.len() != 4 {
        return Err(BootMemoryBlocker::FirmwareTableMalformed);
    }

    Ok(read_be32_at(value, 0)? as usize)
}

// 读取 cells，并在结果进入跨架构契约前完成边界和格式检查。
fn read_cells(data: &[u8], offset: usize, cells: usize) -> Result<usize, BootMemoryBlocker> {
    let mut value = 0usize;
    let mut cell = 0usize;
    while cell < cells {
        let part = read_be32_at(data, offset + cell * 4)? as usize;
        value = (value << 32) | part;
        cell += 1;
    }

    Ok(value)
}

// 读取 node name，并在结果进入跨架构契约前完成边界和格式检查。
fn read_node_name(data: &[u8], start: usize) -> Result<(&[u8], usize), BootMemoryBlocker> {
    if start >= data.len() {
        return Err(BootMemoryBlocker::FirmwareTableMalformed);
    }

    let mut end = start;
    while end < data.len() && data[end] != 0 {
        end += 1;
    }

    if end == data.len() {
        return Err(BootMemoryBlocker::FirmwareTableMalformed);
    }

    Ok((&data[start..end], end + 1))
}

// string_at 是 跨架构契约 的辅助函数，负责 string at 相关的状态更新或结果计算。
fn string_at(strings: &[u8], offset: usize) -> Result<&[u8], BootMemoryBlocker> {
    if offset >= strings.len() {
        return Err(BootMemoryBlocker::FirmwareTableMalformed);
    }

    let mut end = offset;
    while end < strings.len() && strings[end] != 0 {
        end += 1;
    }

    if end == strings.len() {
        return Err(BootMemoryBlocker::FirmwareTableMalformed);
    }

    Ok(&strings[offset..end])
}

// checked_block 是 跨架构契约 的辅助函数，负责 checked block 相关的状态更新或结果计算。
fn checked_block(bytes: &[u8], offset: usize, size: usize) -> Result<&[u8], BootMemoryBlocker> {
    let end = offset
        .checked_add(size)
        .ok_or(BootMemoryBlocker::FirmwareTableMalformed)?;
    if offset > bytes.len() || end > bytes.len() {
        return Err(BootMemoryBlocker::FirmwareTableMalformed);
    }

    Ok(&bytes[offset..end])
}

// align_cursor 是 跨架构契约 的辅助函数，负责 align cursor 相关的状态更新或结果计算。
fn align_cursor(value: usize, limit: usize) -> Result<usize, BootMemoryBlocker> {
    let aligned = value
        .checked_add(3)
        .ok_or(BootMemoryBlocker::FirmwareTableMalformed)?
        & !3usize;
    if aligned > limit {
        Err(BootMemoryBlocker::FirmwareTableMalformed)
    } else {
        Ok(aligned)
    }
}

// align_down 是 跨架构契约 的辅助函数，负责 align down 相关的状态更新或结果计算。
fn align_down(value: usize, align: usize) -> usize {
    value / align * align
}

// align_up 是 跨架构契约 的辅助函数，负责 align up 相关的状态更新或结果计算。
fn align_up(value: usize, align: usize) -> Result<usize, BootMemoryBlocker> {
    if value % align == 0 {
        Ok(value)
    } else {
        align_down(value, align)
            .checked_add(align)
            .ok_or(BootMemoryBlocker::FirmwareTableMalformed)
    }
}

// 读取 be32 at，并在结果进入跨架构契约前完成边界和格式检查。
fn read_be32_at(data: &[u8], offset: usize) -> Result<u32, BootMemoryBlocker> {
    let end = offset
        .checked_add(4)
        .ok_or(BootMemoryBlocker::FirmwareTableMalformed)?;
    if end > data.len() {
        return Err(BootMemoryBlocker::FirmwareTableMalformed);
    }

    Ok(u32::from_be_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ]))
}

// 判断 is memory node name 是否成立，让调用方在产生副作用前先做条件分支。
fn is_memory_node_name(name: &[u8]) -> bool {
    matches!(name, b"memory") || name.starts_with(b"memory@")
}

// 判断 is bootarg separator 是否成立，让调用方在产生副作用前先做条件分支。
const fn is_bootarg_separator(byte: u8) -> bool {
    byte == 0 || byte == b' ' || byte == b'\t' || byte == b'\n' || byte == b'\r'
}

// 将 boot init blocker 映射为调用方需要的错误码或状态。
const fn map_boot_init_blocker(blocker: BootMemoryBlocker) -> BootInitBlocker {
    match blocker {
        BootMemoryBlocker::FirmwarePointerMissing => BootInitBlocker::NoBootInitPath,
        BootMemoryBlocker::DiscoveryRequired
        | BootMemoryBlocker::FirmwareTableMalformed
        | BootMemoryBlocker::KernelImageOutsideUsableMemory
        | BootMemoryBlocker::MemoryNodeMissing
        | BootMemoryBlocker::NoUsableFramesAfterKernel => BootInitBlocker::FirmwareTableMalformed,
    }
}

// FdtHeader 封装文件资源状态，让权限、偏移和底层对象生命周期一起维护。
struct FdtHeader {
    total_size: usize,
    struct_offset: usize,
    strings_offset: usize,
    struct_size: usize,
    strings_size: usize,
}

// 集中实现 FdtHeader 的方法，确保字段不变量只在类型内部被维护。
impl FdtHeader {
    // read 是 跨架构契约 的辅助函数，负责 read 相关的状态更新或结果计算。
    unsafe fn read(fdt: usize) -> Result<Self, BootMemoryBlocker> {
        if unsafe { read_be32_ptr(fdt, 0)? } != FDT_MAGIC {
            return Err(BootMemoryBlocker::FirmwareTableMalformed);
        }

        let total_size = unsafe { read_be32_ptr(fdt, 4)? } as usize;
        if !(FDT_HEADER_LEN..=MAX_FDT_SIZE).contains(&total_size) {
            return Err(BootMemoryBlocker::FirmwareTableMalformed);
        }

        let struct_offset = unsafe { read_be32_ptr(fdt, 8)? } as usize;
        let strings_offset = unsafe { read_be32_ptr(fdt, 12)? } as usize;
        let strings_size = unsafe { read_be32_ptr(fdt, 32)? } as usize;
        let struct_size = unsafe { read_be32_ptr(fdt, 36)? } as usize;

        Ok(Self {
            total_size,
            struct_offset,
            strings_offset,
            struct_size,
            strings_size,
        })
    }
}

// 读取 be32 ptr，并在结果进入跨架构契约前完成边界和格式检查。
unsafe fn read_be32_ptr(base: usize, offset: usize) -> Result<u32, BootMemoryBlocker> {
    let address = base
        .checked_add(offset)
        .ok_or(BootMemoryBlocker::FirmwareTableMalformed)?;
    let ptr = address as *const u8;

    Ok(u32::from_be_bytes([
        unsafe { ptr.read() },
        unsafe { ptr.add(1).read() },
        unsafe { ptr.add(2).read() },
        unsafe { ptr.add(3).read() },
    ]))
}
