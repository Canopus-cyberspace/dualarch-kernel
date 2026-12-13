use super::*;

// 引入 script 子模块，将script 相关逻辑从当前入口拆开。
mod script;

use self::script::{
    first_relative_tool_name, line_starts_with_relative_script, path_basename,
    script_has_group_markers, script_helper_invocation_summary, script_invokes_nested_script,
    script_line_count_within, script_uses_single_boot_tool, trim_script_line,
};

// BOOT_DISCOVERY_ENTRY_LIMIT 固定长度或数量边界，相关检查统一引用这个约束。
const BOOT_DISCOVERY_ENTRY_LIMIT: usize = 256;
// BOOT_DISCOVERY_SCRIPT_PREFIX 是exec 启动路径依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const BOOT_DISCOVERY_SCRIPT_PREFIX: usize = 1024;
// BOOT_DISCOVERY_NAME_MAX 固定长度或数量边界，相关检查统一引用这个约束。
const BOOT_DISCOVERY_NAME_MAX: usize = 128;
// BOOT_DISCOVERY_HELPER_LINE_MAX 固定长度或数量边界，相关检查统一引用这个约束。
const BOOT_DISCOVERY_HELPER_LINE_MAX: usize = 12;
// BOOT_DISCOVERY_HELPER_SCRIPT_LIMIT 固定长度或数量边界，相关检查统一引用这个约束。
const BOOT_DISCOVERY_HELPER_SCRIPT_LIMIT: usize = 8;
// BOOT_DISCOVERY_HELPER_SCRIPT_MAX 固定长度或数量边界，相关检查统一引用这个约束。
const BOOT_DISCOVERY_HELPER_SCRIPT_MAX: usize = 64 * 1024;
// BOOT_DISCOVERY_STATIC_EXEC_CACHE_LIMIT 固定长度或数量边界，相关检查统一引用这个约束。
const BOOT_DISCOVERY_STATIC_EXEC_CACHE_LIMIT: usize = 64;
// BOOT_DISCOVERY_SHELL_ARG 是exec 启动路径依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const BOOT_DISCOVERY_SHELL_ARG: &[u8] = b"sh";
// BOOT_DISCOVERY_COMMAND_ARG 是exec 启动路径依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const BOOT_DISCOVERY_COMMAND_ARG: &[u8] = b"-c";

// BootStaticExecutableCacheEntry 是 exec 启动路径 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy)]
struct BootStaticExecutableCacheEntry {
    path: VfsPathBuffer,
    abi: ExecutableAbi,
    result: bool,
}

// BootStaticExecutableCache 是 exec 启动路径 的状态载体，字段组合表达需要一起维护的不变量。
struct BootStaticExecutableCache {
    entries: [Option<BootStaticExecutableCacheEntry>; BOOT_DISCOVERY_STATIC_EXEC_CACHE_LIMIT],
    next: usize,
    len: usize,
}

// 集中实现 BootStaticExecutableCache 的方法，确保字段不变量只在类型内部被维护。
impl BootStaticExecutableCache {
    // 构造 exec 启动路径 的初始空状态，后续写入会从这个稳定基线开始。
    const fn empty() -> Self {
        Self {
            entries: [None; BOOT_DISCOVERY_STATIC_EXEC_CACHE_LIMIT],
            next: 0,
            len: 0,
        }
    }

    // 判断 is static boot executable 是否成立，让调用方在产生副作用前先做条件分支。
    fn is_static_boot_executable(
        &mut self,
        rootfs: &mut MountedRootfs,
        path: VfsPathBuffer,
        abi: ExecutableAbi,
    ) -> Result<bool, BootInitExecBlocker> {
        if let Some(result) = self.lookup(path, abi) {
            return Ok(result);
        }
        let result = read_static_boot_executable(rootfs, path, abi)?;
        self.insert(path, abi, result);
        Ok(result)
    }

    // lookup 是 exec 启动路径 的辅助函数，负责 lookup 相关的状态更新或结果计算。
    fn lookup(&self, path: VfsPathBuffer, abi: ExecutableAbi) -> Option<bool> {
        let mut index = 0usize;
        while index < self.len {
            if let Some(entry) = self.entries[index] {
                if entry.abi == abi && entry.path.bytes() == path.bytes() {
                    return Some(entry.result);
                }
            }
            index += 1;
        }
        None
    }

    // insert 是 exec 启动路径 的辅助函数，负责 insert 相关的状态更新或结果计算。
    fn insert(&mut self, path: VfsPathBuffer, abi: ExecutableAbi, result: bool) {
        self.entries[self.next] = Some(BootStaticExecutableCacheEntry { path, abi, result });
        self.next += 1;
        if self.next == self.entries.len() {
            self.next = 0;
        }
        if self.len < self.entries.len() {
            self.len += 1;
        }
    }
}

// BootDiscoveryCandidate 是 exec 启动路径 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy)]
struct BootDiscoveryCandidate {
    init_path: BootInitPath,
    runtime_root: VfsPathBuffer,
    nested_script: bool,
    helper_script: bool,
    batch_helper_script: bool,
    short_single_tool_script: bool,
    single_tool_script: bool,
    group_script: bool,
    command: BootDiscoveryCommandSegment,
}

// BootDiscoveryCommandSegment 是 exec 启动路径 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy)]
struct BootDiscoveryCommandSegment {
    bytes: [u8; BOOT_INIT_ARG_MAX],
    len: usize,
}

// 集中实现 BootDiscoveryCommandSegment 的方法，确保字段不变量只在类型内部被维护。
impl BootDiscoveryCommandSegment {
    // 构造 exec 启动路径 的初始空状态，后续写入会从这个稳定基线开始。
    const fn empty() -> Self {
        Self {
            bytes: [0; BOOT_INIT_ARG_MAX],
            len: 0,
        }
    }

    // 构造 from script 对应值，并在入口处建立字段之间的不变量。
    fn from_script(
        runtime_root: VfsPathBuffer,
        tool_name: &[u8],
        script_path: VfsPathBuffer,
    ) -> Result<Self, BootInitExecBlocker> {
        let mut command = Self::empty();
        command.append(b"cd ")?;
        command.append(runtime_root.bytes())?;
        command.append(b";./")?;
        command.append(tool_name)?;
        command.append(b" ")?;
        command.append(BOOT_DISCOVERY_SHELL_ARG)?;
        command.append(b" ")?;
        command.append(b"./")?;
        command.append(path_basename(script_path.bytes()))?;
        Ok(command)
    }

    // 构造 from helper script 对应值，并在入口处建立字段之间的不变量。
    fn from_helper_script(
        runtime_root: VfsPathBuffer,
        tool_name: &[u8],
        script: &[u8],
    ) -> Result<Self, BootInitExecBlocker> {
        let mut command = Self::empty();
        command.append_cd(runtime_root)?;
        let mut line_start = 0usize;
        while line_start < script.len() {
            let mut line_end = line_start;
            while line_end < script.len() && script[line_end] != b'\n' && script[line_end] != b'\r'
            {
                line_end += 1;
            }
            let line = trim_script_line(&script[line_start..line_end]);
            if !line.is_empty() && line[0] != b'#' {
                command.append(b";")?;
                if line_starts_with_relative_script(line) {
                    command.append(b"./")?;
                    command.append(tool_name)?;
                    command.append(b" ")?;
                    command.append(BOOT_DISCOVERY_SHELL_ARG)?;
                    command.append(b" ")?;
                }
                command.append(line)?;
            }
            line_start = line_end;
            while line_start < script.len()
                && (script[line_start] == b'\n' || script[line_start] == b'\r')
            {
                line_start += 1;
            }
        }
        Ok(command)
    }

    // 把 cd 加入当前状态集合，并同步维护长度、索引或等待关系。
    fn append_cd(&mut self, runtime_root: VfsPathBuffer) -> Result<(), BootInitExecBlocker> {
        self.append(b"cd ")?;
        self.append(runtime_root.bytes())
    }

    // append 是 exec 启动路径 的辅助函数，负责 append 相关的状态更新或结果计算。
    fn append(&mut self, bytes: &[u8]) -> Result<(), BootInitExecBlocker> {
        let next = self
            .len
            .checked_add(bytes.len())
            .ok_or(BootInitBlocker::InitArgTooLong)
            .map_err(record_boot_init_blocker)?;
        if next > self.bytes.len() {
            return Err(record_boot_init_blocker(BootInitBlocker::InitArgTooLong));
        }
        self.bytes[self.len..next].copy_from_slice(bytes);
        self.len = next;
        Ok(())
    }

    // 返回 bytes 字段或派生状态，让调用方无需直接访问内部结构。
    fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

// BootDiscoveryCommand 是 exec 启动路径 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy)]
struct BootDiscoveryCommand {
    first: Option<BootDiscoveryCandidate>,
    bytes: [u8; BOOT_INIT_ARG_MAX],
    len: usize,
    count: usize,
}

// 集中实现 BootDiscoveryCommand 的方法，确保字段不变量只在类型内部被维护。
impl BootDiscoveryCommand {
    // 构造 exec 启动路径 的初始空状态，后续写入会从这个稳定基线开始。
    const fn empty() -> Self {
        Self {
            first: None,
            bytes: [0; BOOT_INIT_ARG_MAX],
            len: 0,
            count: 0,
        }
    }

    // push 是 exec 启动路径 的辅助函数，负责 push 相关的状态更新或结果计算。
    fn push(&mut self, candidate: BootDiscoveryCandidate) -> Result<(), BootInitExecBlocker> {
        let separator = usize::from(self.len != 0);
        let segment = candidate.command.bytes();
        self.append_bytes(segment, separator)?;
        if self.first.is_none() {
            self.first = Some(candidate);
        }
        self.count += 1;
        Ok(())
    }

    // append 是 exec 启动路径 的辅助函数，负责 append 相关的状态更新或结果计算。
    fn append(&mut self, other: Self) -> Result<(), BootInitExecBlocker> {
        if other.count == 0 {
            return Ok(());
        }
        if self.count == 0 {
            *self = other;
            return Ok(());
        }
        self.append_bytes(&other.bytes[..other.len], 1)?;
        self.count += other.count;
        Ok(())
    }

    // 把 bytes 加入当前状态集合，并同步维护长度、索引或等待关系。
    fn append_bytes(&mut self, bytes: &[u8], separator: usize) -> Result<(), BootInitExecBlocker> {
        let next = self
            .len
            .checked_add(separator)
            .and_then(|len| len.checked_add(bytes.len()))
            .ok_or(BootInitBlocker::InitArgTooLong)
            .map_err(record_boot_init_blocker)?;
        if next > self.bytes.len() {
            return Err(record_boot_init_blocker(BootInitBlocker::InitArgTooLong));
        }
        if separator != 0 {
            self.bytes[self.len] = b';';
            self.len += 1;
        }
        self.bytes[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }

    // 返回 finish 字段或派生状态，让调用方无需直接访问内部结构。
    fn finish(self) -> Result<Option<BootDiscoveryCandidate>, BootInitExecBlocker> {
        let Some(first) = self.first else {
            return Ok(None);
        };
        if self.count == 1 {
            return Ok(Some(first));
        }

        let mut init_path =
            BootInitPath::new(first.init_path.bytes()).map_err(record_boot_init_blocker)?;
        init_path
            .push_arg(BOOT_DISCOVERY_SHELL_ARG)
            .map_err(record_boot_init_blocker)?;
        init_path
            .push_arg(BOOT_DISCOVERY_COMMAND_ARG)
            .map_err(record_boot_init_blocker)?;
        init_path
            .push_arg(&self.bytes[..self.len])
            .map_err(record_boot_init_blocker)?;
        Ok(Some(BootDiscoveryCandidate {
            init_path,
            runtime_root: VfsPathBuffer::root(),
            nested_script: true,
            helper_script: false,
            batch_helper_script: false,
            short_single_tool_script: false,
            single_tool_script: false,
            group_script: false,
            command: BootDiscoveryCommandSegment::empty(),
        }))
    }
}

// drive_boot_discovered_exec 是 exec 启动路径 的辅助函数，负责 drive boot discovered exec 相关的状态更新或结果计算。
pub fn drive_boot_discovered_exec(
    bsp: BspServices,
    memory: &mut MemoryFoundation,
) -> Result<(), BootInitExecBlocker> {
    let mut rootfs = match MountedRootfs::mount_ext4(bsp.block_provider()) {
        Ok(rootfs) => rootfs,
        Err(error) => {
            record_boot_init_exec_blocker(boot_init_rootfs_blocker_code(error));
            return Err(BootInitExecBlocker::Rootfs(error));
        }
    };
    let abi = executable_abi(bsp.snapshot().boot().architecture());
    let candidate = discover_boot_candidate(&mut rootfs, abi)?;
    drive_boot_init_exec_with_root(bsp, memory, candidate.init_path, candidate.runtime_root)
}

// discover_boot_candidate 是 exec 启动路径 的辅助函数，负责 discover boot candidate 相关的状态更新或结果计算。
fn discover_boot_candidate(
    rootfs: &mut MountedRootfs,
    abi: ExecutableAbi,
) -> Result<BootDiscoveryCandidate, BootInitExecBlocker> {
    let root = VfsPathBuffer::root();
    let mut static_cache = BootStaticExecutableCache::empty();
    let mut primary = BootDiscoveryCommand::empty();
    let mut short_secondary = BootDiscoveryCommand::empty();
    let mut helper = BootDiscoveryCommand::empty();
    let mut batch_helper = BootDiscoveryCommand::empty();
    let mut secondary = BootDiscoveryCommand::empty();
    let mut group_secondary = BootDiscoveryCommand::empty();
    let mut fallback = None;
    discover_boot_candidates_in_directory(
        rootfs,
        root,
        abi,
        &mut static_cache,
        &mut primary,
        &mut short_secondary,
        &mut helper,
        &mut batch_helper,
        &mut secondary,
        &mut group_secondary,
        &mut fallback,
    )?;

    let root_file = open_boot_directory(rootfs, root)?;
    let mut offset = 0u64;
    let mut entries = 0usize;
    while entries < BOOT_DISCOVERY_ENTRY_LIMIT {
        let Some(entry) = rootfs
            .dir_entry_at(root_file, offset)
            .map_err(BootInitExecBlocker::Rootfs)?
        else {
            break;
        };
        entries += 1;
        let next_offset = entry.next_offset();
        if next_offset == offset {
            break;
        }
        offset = next_offset;
        if !boot_directory_entry_is_usable(entry.name())
            || !matches!(entry.kind(), VfsDirEntryKind::Directory)
        {
            continue;
        }
        let directory = resolve_boot_child_path(root, entry.name())?;
        discover_boot_candidates_in_directory(
            rootfs,
            directory,
            abi,
            &mut static_cache,
            &mut primary,
            &mut short_secondary,
            &mut helper,
            &mut batch_helper,
            &mut secondary,
            &mut group_secondary,
            &mut fallback,
        )?;
    }

    let _ = primary.append(short_secondary);
    let _ = primary.append(secondary);
    let _ = primary.append(helper);
    let _ = primary.append(batch_helper);
    if let Some(chained) = primary.finish()? {
        return Ok(chained);
    }
    if let Some(chained) = group_secondary.finish()? {
        return Ok(chained);
    }

    if let Some(candidate) = fallback {
        return Ok(candidate);
    }

    // Direct QEMU boot may not supply a device tree with init=.
    // Preserve script selection, then accept a native static /init.
    let init = resolve_boot_child_path(root, b"init")?;
    if static_cache.is_static_boot_executable(rootfs, init, abi)? {
        return Ok(BootDiscoveryCandidate {
            init_path: BootInitPath::new(init.bytes()).map_err(record_boot_init_blocker)?,
            runtime_root: root,
            nested_script: false,
            helper_script: false,
            batch_helper_script: false,
            short_single_tool_script: false,
            single_tool_script: false,
            group_script: false,
            command: BootDiscoveryCommandSegment::empty(),
        });
    }
    record_boot_init_exec_blocker(8001);
    Err(BootInitExecBlocker::DiscoveredInitMissing)
}

// discover_boot_candidates_in_directory 是 exec 启动路径 的辅助函数，负责 discover boot candidates in directory 相关的状态更新或结果计算。
fn discover_boot_candidates_in_directory(
    rootfs: &mut MountedRootfs,
    directory: VfsPathBuffer,
    abi: ExecutableAbi,
    static_cache: &mut BootStaticExecutableCache,
    primary: &mut BootDiscoveryCommand,
    short_secondary: &mut BootDiscoveryCommand,
    helper: &mut BootDiscoveryCommand,
    batch_helper: &mut BootDiscoveryCommand,
    secondary: &mut BootDiscoveryCommand,
    group_secondary: &mut BootDiscoveryCommand,
    fallback: &mut Option<BootDiscoveryCandidate>,
) -> Result<(), BootInitExecBlocker> {
    let dir_file = open_boot_directory(rootfs, directory)?;
    let mut offset = 0u64;
    let mut entries = 0usize;
    while entries < BOOT_DISCOVERY_ENTRY_LIMIT {
        let Some(entry) = rootfs
            .dir_entry_at(dir_file, offset)
            .map_err(BootInitExecBlocker::Rootfs)?
        else {
            break;
        };
        entries += 1;
        let next_offset = entry.next_offset();
        if next_offset == offset {
            break;
        }
        offset = next_offset;
        if !boot_directory_entry_is_usable(entry.name())
            || !matches!(entry.kind(), VfsDirEntryKind::RegularFile)
            || !entry.name().ends_with(b".sh")
        {
            continue;
        }
        let script_path = resolve_boot_child_path(directory, entry.name())?;
        let Some(candidate) =
            boot_candidate_from_script(rootfs, directory, script_path, abi, static_cache)?
        else {
            continue;
        };
        if candidate.nested_script {
            let _ = primary.push(candidate);
        } else if candidate.batch_helper_script {
            let _ = batch_helper.push(candidate);
        } else if candidate.helper_script {
            let _ = helper.push(candidate);
        } else if candidate.short_single_tool_script {
            let _ = short_secondary.push(candidate);
        } else if candidate.single_tool_script {
            let _ = secondary.push(candidate);
        } else if candidate.group_script {
            let _ = group_secondary.push(candidate);
        } else if fallback.is_none() {
            *fallback = Some(candidate);
        }
    }
    Ok(())
}

// boot_candidate_from_script 是 exec 启动路径 的辅助函数，负责 boot candidate from script 相关的状态更新或结果计算。
fn boot_candidate_from_script(
    rootfs: &mut MountedRootfs,
    directory: VfsPathBuffer,
    script_path: VfsPathBuffer,
    abi: ExecutableAbi,
    static_cache: &mut BootStaticExecutableCache,
) -> Result<Option<BootDiscoveryCandidate>, BootInitExecBlocker> {
    let script_file = rootfs
        .open(
            script_path
                .as_path()
                .map_err(BootInitExecBlocker::VfsPath)?,
        )
        .map_err(BootInitExecBlocker::Rootfs)?;
    let identity = script_file.identity();
    if !identity.is_regular() || !identity.executable() {
        return Ok(None);
    }

    let mut prefix = [0u8; BOOT_DISCOVERY_SCRIPT_PREFIX];
    let read = rootfs
        .read_at(&script_file, 0, &mut prefix)
        .map_err(BootInitExecBlocker::Rootfs)?;
    let script = &prefix[..read.bytes()];
    let mut tool_name = [0u8; BOOT_DISCOVERY_NAME_MAX];
    let Some(tool_len) = first_relative_tool_name(script, &mut tool_name) else {
        return Ok(None);
    };
    let tool_path = resolve_boot_child_path(directory, &tool_name[..tool_len])?;
    if !static_cache.is_static_boot_executable(rootfs, tool_path, abi)? {
        return Ok(None);
    }
    let has_group_markers = script_has_group_markers(script);
    let single_tool_script = has_group_markers
        && script_uses_single_boot_tool(rootfs, directory, script, &tool_name[..tool_len])?;
    let short_single_tool_script =
        single_tool_script && script_line_count_within(script, BOOT_DISCOVERY_HELPER_LINE_MAX);
    let helper_summary = if !single_tool_script && has_group_markers {
        script_helper_invocation_summary(rootfs, directory, script, abi, static_cache)?
    } else {
        Default::default()
    };
    let helper_script = helper_summary.has_helpers;
    let batch_helper_script = helper_script && !helper_summary.all_helpers_short;
    let group_script = has_group_markers && !single_tool_script && !helper_script;
    let command = if helper_script {
        BootDiscoveryCommandSegment::from_helper_script(directory, &tool_name[..tool_len], script)?
    } else {
        BootDiscoveryCommandSegment::from_script(directory, &tool_name[..tool_len], script_path)?
    };

    let mut init_path = BootInitPath::new(tool_path.bytes()).map_err(record_boot_init_blocker)?;
    init_path
        .push_arg(BOOT_DISCOVERY_SHELL_ARG)
        .map_err(record_boot_init_blocker)?;
    let visible_script_path = boot_visible_path_for_root(script_path, directory)?;
    init_path
        .push_arg(visible_script_path.bytes())
        .map_err(record_boot_init_blocker)?;

    Ok(Some(BootDiscoveryCandidate {
        init_path,
        runtime_root: directory,
        nested_script: script_invokes_nested_script(script),
        helper_script,
        batch_helper_script,
        short_single_tool_script,
        single_tool_script,
        group_script,
        command,
    }))
}

// open_boot_directory 是 exec 启动路径 的辅助函数，负责 open boot directory 相关的状态更新或结果计算。
fn open_boot_directory(
    rootfs: &mut MountedRootfs,
    path: VfsPathBuffer,
) -> Result<crate::core::fs::OpenFileDescription, BootInitExecBlocker> {
    let file = rootfs
        .open(path.as_path().map_err(BootInitExecBlocker::VfsPath)?)
        .map_err(BootInitExecBlocker::Rootfs)?;
    if !file.identity().is_directory() {
        return Err(BootInitExecBlocker::Rootfs(VfsError::DirectoryExpected));
    }
    Ok(file)
}

// 把 boot child path 中的外部标识解析成 exec 启动路径 可以操作的内部对象。
fn resolve_boot_child_path(
    parent: VfsPathBuffer,
    name: &[u8],
) -> Result<VfsPathBuffer, BootInitExecBlocker> {
    resolve_path(
        parent.as_path().map_err(BootInitExecBlocker::VfsPath)?,
        name,
    )
    .map_err(BootInitExecBlocker::VfsPath)
}

// boot_directory_entry_is_usable 是 exec 启动路径 的辅助函数，负责 boot directory entry is usable 相关的状态更新或结果计算。
fn boot_directory_entry_is_usable(name: &[u8]) -> bool {
    !matches!(name, b"." | b"..")
}

// 处理 boot visible path for root 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
fn boot_visible_path_for_root(
    path: VfsPathBuffer,
    root: VfsPathBuffer,
) -> Result<VfsPathBuffer, BootInitExecBlocker> {
    if root.bytes() == b"/" {
        return Ok(path);
    }
    if path.bytes() == root.bytes() {
        return Ok(VfsPathBuffer::root());
    }
    if boot_path_is_under_root(path.bytes(), root.bytes()) {
        return VfsPathBuffer::from_absolute(&path.bytes()[root.bytes().len()..])
            .map_err(BootInitExecBlocker::VfsPath);
    }
    Ok(path)
}

// 处理 boot path is under root 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
fn boot_path_is_under_root(path: &[u8], root: &[u8]) -> bool {
    if root == b"/" || path == root {
        return true;
    }
    path.len() > root.len() && path.starts_with(root) && path[root.len()] == b'/'
}

// 读取 static boot executable，并在结果进入exec 启动路径前完成边界和格式检查。
fn read_static_boot_executable(
    rootfs: &mut MountedRootfs,
    path: VfsPathBuffer,
    abi: ExecutableAbi,
) -> Result<bool, BootInitExecBlocker> {
    let file = match rootfs.open(path.as_path().map_err(BootInitExecBlocker::VfsPath)?) {
        Ok(file) => file,
        Err(VfsError::PathNotFound | VfsError::NotRegularFile | VfsError::NotExecutable) => {
            return Ok(false);
        }
        Err(error) => return Err(BootInitExecBlocker::Rootfs(error)),
    };
    if !file.identity().is_regular() || !file.identity().executable() {
        return Ok(false);
    }
    let buffer = unsafe { boot_exec_buffer() };
    let read = match rootfs.read_all(&file, buffer) {
        Ok(read) => read,
        Err(VfsError::EmptyFile | VfsError::FileTooLarge | VfsError::NotRegularFile) => {
            return Ok(false);
        }
        Err(error) => return Err(BootInitExecBlocker::Rootfs(error)),
    };
    match executable_interpreter(Some(&buffer[..read.bytes()]), abi) {
        Ok(None) => Ok(true),
        Ok(Some(_)) | Err(_) => Ok(false),
    }
}
