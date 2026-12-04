use super::*;

// BootScriptBuffer 同时保存缓冲区内容和有效长度，避免容量与实际数据范围混淆。
#[repr(align(4096))]
struct BootScriptBuffer {
    bytes: [u8; BOOT_DISCOVERY_HELPER_SCRIPT_MAX],
}

// BOOT_SCRIPT_BUFFER 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
static mut BOOT_SCRIPT_BUFFER: BootScriptBuffer = BootScriptBuffer {
    bytes: [0; BOOT_DISCOVERY_HELPER_SCRIPT_MAX],
};

// ScriptHelperInvocationSummary 是 exec 启动路径 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Default)]
pub(super) struct ScriptHelperInvocationSummary {
    pub(super) has_helpers: bool,
    pub(super) all_helpers_short: bool,
}

// HelperScriptClassification 是 exec 启动路径 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy)]
struct HelperScriptClassification {
    short: bool,
}

// first_relative_tool_name 是 exec 启动路径 的辅助函数，负责 first relative tool name 相关的状态更新或结果计算。
pub(super) fn first_relative_tool_name(
    script: &[u8],
    out: &mut [u8; BOOT_DISCOVERY_NAME_MAX],
) -> Option<usize> {
    let mut cursor = 0usize;
    while let Some(token) = next_script_token(script, &mut cursor) {
        if token.len() <= 2 || !token.starts_with(b"./") {
            continue;
        }
        let name = &token[2..];
        if name.is_empty() || name.len() > out.len() || name_contains_separator(name) {
            continue;
        }
        out[..name.len()].copy_from_slice(name);
        return Some(name.len());
    }
    None
}

// script_invokes_nested_script 是 exec 启动路径 的辅助函数，负责 script invokes nested script 相关的状态更新或结果计算。
pub(super) fn script_invokes_nested_script(script: &[u8]) -> bool {
    let mut cursor = 0usize;
    let mut saw_cd = false;
    while let Some(token) = next_script_token(script, &mut cursor) {
        if trim_script_token_quotes(token) == b"cd" {
            saw_cd = true;
            continue;
        }
        if saw_cd && token_is_relative_script(token) {
            return true;
        }
        saw_cd = false;
    }
    false
}

// token_is_relative_script 是 exec 启动路径 的辅助函数，负责 token is relative script 相关的状态更新或结果计算。
fn token_is_relative_script(token: &[u8]) -> bool {
    let token = trim_script_token_quotes(token);
    token.starts_with(b"./") && token.ends_with(b".sh")
}

// script_uses_single_boot_tool 是 exec 启动路径 的辅助函数，负责 script uses single boot tool 相关的状态更新或结果计算。
pub(super) fn script_uses_single_boot_tool(
    rootfs: &mut MountedRootfs,
    directory: VfsPathBuffer,
    script: &[u8],
    tool_name: &[u8],
) -> Result<bool, BootInitExecBlocker> {
    let mut cursor = 0usize;
    let mut saw_tool = false;
    while let Some(token) = next_script_token(script, &mut cursor) {
        if token_embeds_relative_command_assignment(token) {
            return Ok(false);
        }
        let token = trim_script_token_quotes(token);
        if token.len() <= 2 || !token.starts_with(b"./") {
            continue;
        }
        let name = &token[2..];
        if name.is_empty() || name_contains_separator(name) {
            continue;
        }
        if name == tool_name {
            saw_tool = true;
            continue;
        }
        let path = resolve_boot_child_path(directory, name)?;
        let file = match rootfs.open(path.as_path().map_err(BootInitExecBlocker::VfsPath)?) {
            Ok(file) => file,
            Err(VfsError::PathNotFound) => continue,
            Err(error) => return Err(BootInitExecBlocker::Rootfs(error)),
        };
        let identity = file.identity();
        if identity.is_directory() {
            continue;
        }
        if identity.executable() {
            return Ok(false);
        }
    }
    Ok(saw_tool)
}

// script_helper_invocation_summary 是 exec 启动路径 的辅助函数，负责 script helper invocation summary 相关的状态更新或结果计算。
pub(super) fn script_helper_invocation_summary(
    rootfs: &mut MountedRootfs,
    directory: VfsPathBuffer,
    script: &[u8],
    abi: ExecutableAbi,
    static_cache: &mut BootStaticExecutableCache,
) -> Result<ScriptHelperInvocationSummary, BootInitExecBlocker> {
    let mut cursor = 0usize;
    let mut helper_paths = [VfsPathBuffer::root(); BOOT_DISCOVERY_HELPER_SCRIPT_LIMIT];
    let mut helper_count = 0usize;
    let mut summary = ScriptHelperInvocationSummary {
        has_helpers: false,
        all_helpers_short: true,
    };
    while let Some(token) = next_script_token(script, &mut cursor) {
        let token = trim_script_token_quotes(token);
        if !token_is_relative_script(token) {
            continue;
        }
        let name = &token[2..];
        if name.is_empty() || name_contains_separator(name) {
            continue;
        }
        let path = resolve_boot_child_path(directory, name)?;
        if helper_script_seen(&helper_paths[..helper_count], path) {
            continue;
        }
        if helper_count >= helper_paths.len() {
            return Ok(Default::default());
        }
        let Some(classification) =
            helper_script_path_classification(rootfs, directory, path, abi, static_cache)?
        else {
            return Ok(Default::default());
        };
        helper_paths[helper_count] = path;
        helper_count += 1;
        summary.has_helpers = true;
        summary.all_helpers_short &= classification.short;
    }
    Ok(summary)
}

// helper_script_seen 是 exec 启动路径 的辅助函数，负责 helper script seen 相关的状态更新或结果计算。
fn helper_script_seen(paths: &[VfsPathBuffer], path: VfsPathBuffer) -> bool {
    let mut index = 0usize;
    while index < paths.len() {
        if paths[index].bytes() == path.bytes() {
            return true;
        }
        index += 1;
    }
    false
}

// 处理 helper script path classification 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
fn helper_script_path_classification(
    rootfs: &mut MountedRootfs,
    directory: VfsPathBuffer,
    path: VfsPathBuffer,
    abi: ExecutableAbi,
    static_cache: &mut BootStaticExecutableCache,
) -> Result<Option<HelperScriptClassification>, BootInitExecBlocker> {
    let file = match rootfs.open(path.as_path().map_err(BootInitExecBlocker::VfsPath)?) {
        Ok(file) => file,
        Err(VfsError::PathNotFound | VfsError::NotRegularFile | VfsError::NotExecutable) => {
            return Ok(None);
        }
        Err(error) => return Err(BootInitExecBlocker::Rootfs(error)),
    };
    let identity = file.identity();
    if !identity.is_regular() || !identity.executable() {
        return Ok(None);
    }
    let buffer = unsafe { boot_script_buffer() };
    let read = match rootfs.read_all(&file, buffer) {
        Ok(read) => read,
        Err(VfsError::EmptyFile | VfsError::FileTooLarge) => return Ok(None),
        Err(error) => return Err(BootInitExecBlocker::Rootfs(error)),
    };
    if read.bytes() == 0 {
        return Ok(None);
    }
    let script = &buffer[..read.bytes()];
    if !helper_script_is_simple_launcher(rootfs, directory, script, abi, static_cache)? {
        return Ok(None);
    }
    Ok(Some(HelperScriptClassification {
        short: read.bytes() < BOOT_DISCOVERY_SCRIPT_PREFIX
            && script_line_count_within(script, BOOT_DISCOVERY_HELPER_LINE_MAX),
    }))
}

// helper_script_is_simple_launcher 是 exec 启动路径 的辅助函数，负责 helper script is simple launcher 相关的状态更新或结果计算。
fn helper_script_is_simple_launcher(
    rootfs: &mut MountedRootfs,
    directory: VfsPathBuffer,
    script: &[u8],
    abi: ExecutableAbi,
    static_cache: &mut BootStaticExecutableCache,
) -> Result<bool, BootInitExecBlocker> {
    if script_line_count_within(script, BOOT_DISCOVERY_HELPER_LINE_MAX)
        && helper_script_has_single_static_executable(rootfs, directory, script, abi, static_cache)?
    {
        return Ok(true);
    }
    helper_batch_script_uses_single_static_driver(rootfs, directory, script, abi, static_cache)
}

// helper_script_has_single_static_executable 是 exec 启动路径 的辅助函数，负责 helper script has single static executable 相关的状态更新或结果计算。
fn helper_script_has_single_static_executable(
    rootfs: &mut MountedRootfs,
    directory: VfsPathBuffer,
    script: &[u8],
    abi: ExecutableAbi,
    static_cache: &mut BootStaticExecutableCache,
) -> Result<bool, BootInitExecBlocker> {
    let mut cursor = 0usize;
    let mut executable_count = 0usize;
    while let Some(token) = next_script_token(script, &mut cursor) {
        let token = trim_script_token_quotes(token);
        if token_is_relative_script(token) {
            return Ok(false);
        }
        if token.len() <= 2 || !token.starts_with(b"./") {
            continue;
        }
        let name = &token[2..];
        if name.is_empty() || name_contains_separator(name) {
            continue;
        }
        let path = resolve_boot_child_path(directory, name)?;
        let file = match rootfs.open(path.as_path().map_err(BootInitExecBlocker::VfsPath)?) {
            Ok(file) => file,
            Err(VfsError::PathNotFound | VfsError::NotRegularFile | VfsError::NotExecutable) => {
                continue;
            }
            Err(error) => return Err(BootInitExecBlocker::Rootfs(error)),
        };
        let identity = file.identity();
        if identity.is_directory() || !identity.executable() {
            continue;
        }
        if !static_cache.is_static_boot_executable(rootfs, path, abi)? {
            return Ok(false);
        }
        executable_count += 1;
        if executable_count > 1 {
            return Ok(false);
        }
    }
    Ok(executable_count == 1)
}

// helper_batch_script_uses_single_static_driver 是 exec 启动路径 的辅助函数，负责 helper batch script uses single static driver 相关的状态更新或结果计算。
fn helper_batch_script_uses_single_static_driver(
    rootfs: &mut MountedRootfs,
    directory: VfsPathBuffer,
    script: &[u8],
    abi: ExecutableAbi,
    static_cache: &mut BootStaticExecutableCache,
) -> Result<bool, BootInitExecBlocker> {
    let mut line_start = 0usize;
    let mut driver: Option<VfsPathBuffer> = None;
    let mut command_count = 0usize;
    while line_start < script.len() {
        let mut line_end = line_start;
        while line_end < script.len() && script[line_end] != b'\n' && script[line_end] != b'\r' {
            line_end += 1;
        }
        let line = trim_script_line(&script[line_start..line_end]);
        if !line.is_empty() && line[0] != b'#' {
            if !helper_batch_line_uses_static_driver(
                rootfs,
                directory,
                line,
                abi,
                static_cache,
                &mut driver,
            )? {
                return Ok(false);
            }
            command_count += 1;
        }
        line_start = line_end;
        while line_start < script.len()
            && (script[line_start] == b'\n' || script[line_start] == b'\r')
        {
            line_start += 1;
        }
    }
    Ok(command_count != 0 && driver.is_some())
}

// helper_batch_line_uses_static_driver 是 exec 启动路径 的辅助函数，负责 helper batch line uses static driver 相关的状态更新或结果计算。
fn helper_batch_line_uses_static_driver(
    rootfs: &mut MountedRootfs,
    directory: VfsPathBuffer,
    line: &[u8],
    abi: ExecutableAbi,
    static_cache: &mut BootStaticExecutableCache,
    driver: &mut Option<VfsPathBuffer>,
) -> Result<bool, BootInitExecBlocker> {
    let mut cursor = 0usize;
    let Some(first) = next_script_token(line, &mut cursor) else {
        return Ok(false);
    };
    let first = trim_script_token_quotes(first);
    if first.len() <= 2 || !first.starts_with(b"./") || token_is_relative_script(first) {
        return Ok(false);
    }
    let name = &first[2..];
    if name.is_empty() || name_contains_separator(name) {
        return Ok(false);
    }
    let path = resolve_boot_child_path(directory, name)?;
    if let Some(existing) = driver.as_ref() {
        if existing.bytes() != path.bytes() {
            return Ok(false);
        }
        return Ok(!helper_batch_line_references_relative_script(line, cursor));
    }
    let file = match rootfs.open(path.as_path().map_err(BootInitExecBlocker::VfsPath)?) {
        Ok(file) => file,
        Err(VfsError::PathNotFound | VfsError::NotRegularFile | VfsError::NotExecutable) => {
            return Ok(false);
        }
        Err(error) => return Err(BootInitExecBlocker::Rootfs(error)),
    };
    let identity = file.identity();
    if identity.is_directory()
        || !identity.executable()
        || !static_cache.is_static_boot_executable(rootfs, path, abi)?
    {
        return Ok(false);
    }
    *driver = Some(path);
    Ok(!helper_batch_line_references_relative_script(line, cursor))
}

// helper_batch_line_references_relative_script 是 exec 启动路径 的辅助函数，负责 helper batch line references relative script 相关的状态更新或结果计算。
fn helper_batch_line_references_relative_script(line: &[u8], mut cursor: usize) -> bool {
    while let Some(token) = next_script_token(line, &mut cursor) {
        if token_is_relative_script(trim_script_token_quotes(token)) {
            return true;
        }
    }
    false
}

// script_line_count_within 是 exec 启动路径 的辅助函数，负责 script line count within 相关的状态更新或结果计算。
pub(super) fn script_line_count_within(script: &[u8], max_lines: usize) -> bool {
    let mut lines = usize::from(!script.is_empty());
    let mut index = 0usize;
    while index < script.len() {
        if script[index] == b'\n' {
            lines += 1;
            if lines > max_lines {
                return false;
            }
        }
        index += 1;
    }
    true
}

// token_embeds_relative_command_assignment 是 exec 启动路径 的辅助函数，负责 token embeds relative command assignment 相关的状态更新或结果计算。
fn token_embeds_relative_command_assignment(token: &[u8]) -> bool {
    script_contains(token, b"=\"./") || script_contains(token, b"='./")
}

// script_has_group_markers 是 exec 启动路径 的辅助函数，负责 script has group markers 相关的状态更新或结果计算。
pub(super) fn script_has_group_markers(script: &[u8]) -> bool {
    script_contains(script, b"####")
        && script_contains(script, b"START")
        && script_contains(script, b"END")
}

// script_contains 是 exec 启动路径 的辅助函数，负责 script contains 相关的状态更新或结果计算。
fn script_contains(script: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > script.len() {
        return false;
    }
    let mut index = 0usize;
    while index + needle.len() <= script.len() {
        if &script[index..index + needle.len()] == needle {
            return true;
        }
        index += 1;
    }
    false
}

// next_script_token 是 exec 启动路径 的辅助函数，负责 next script token 相关的状态更新或结果计算。
fn next_script_token<'a>(script: &'a [u8], cursor: &mut usize) -> Option<&'a [u8]> {
    while *cursor < script.len() && script_token_separator(script[*cursor]) {
        *cursor += 1;
    }
    if *cursor >= script.len() {
        return None;
    }
    let start = *cursor;
    while *cursor < script.len() && !script_token_separator(script[*cursor]) {
        *cursor += 1;
    }
    Some(&script[start..*cursor])
}

// trim_script_token_quotes 是 exec 启动路径 的辅助函数，负责 trim script token quotes 相关的状态更新或结果计算。
fn trim_script_token_quotes(mut token: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = token.split_first() {
        if first == b'\'' || first == b'"' {
            token = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = token.split_last() {
        if last == b'\'' || last == b'"' {
            token = rest;
        } else {
            break;
        }
    }
    token
}

// trim_script_line 是 exec 启动路径 的辅助函数，负责 trim script line 相关的状态更新或结果计算。
pub(super) fn trim_script_line(mut line: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = line.split_first() {
        if first == b' ' || first == b'\t' {
            line = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = line.split_last() {
        if last == b' ' || last == b'\t' {
            line = rest;
        } else {
            break;
        }
    }
    line
}

// line_starts_with_relative_script 是 exec 启动路径 的辅助函数，负责 line starts with relative script 相关的状态更新或结果计算。
pub(super) fn line_starts_with_relative_script(line: &[u8]) -> bool {
    let mut cursor = 0usize;
    next_script_token(line, &mut cursor)
        .map(token_is_relative_script)
        .unwrap_or(false)
}

// script_token_separator 是 exec 启动路径 的辅助函数，负责 script token separator 相关的状态更新或结果计算。
fn script_token_separator(byte: u8) -> bool {
    byte == b';' || byte == b' ' || byte == b'\n' || byte == b'\r' || byte == b'\t'
}

// name_contains_separator 是 exec 启动路径 的辅助函数，负责 name contains separator 相关的状态更新或结果计算。
fn name_contains_separator(name: &[u8]) -> bool {
    let mut index = 0usize;
    while index < name.len() {
        if name[index] == b'/' || name[index] == 0 {
            return true;
        }
        index += 1;
    }
    false
}

// 处理 path basename 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
pub(super) fn path_basename(path: &[u8]) -> &[u8] {
    let mut start = 0usize;
    let mut index = 0usize;
    while index < path.len() {
        if path[index] == b'/' {
            start = index + 1;
        }
        index += 1;
    }
    &path[start..]
}

// boot_script_buffer 是 exec 启动路径 的辅助函数，负责 boot script buffer 相关的状态更新或结果计算。
unsafe fn boot_script_buffer() -> &'static mut [u8] {
    let ptr = core::ptr::addr_of_mut!(BOOT_SCRIPT_BUFFER.bytes) as *mut u8;
    core::slice::from_raw_parts_mut(ptr, BOOT_DISCOVERY_HELPER_SCRIPT_MAX)
}
