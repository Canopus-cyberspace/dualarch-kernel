use super::*;

// exec_from_syscall 是 系统调用运行时 的辅助函数，负责 exec from syscall 相关的状态更新或结果计算。
pub fn exec_from_syscall(request: ExecRequest) -> Result<PendingUserEntry, isize> {
    let bsp = active_bsp()?;
    let memory = active_memory_mut()?;
    let resolved = resolve_runtime_path_from_active_cwd(
        request.dirfd(),
        request.path(),
        RuntimeFinalSymlink::Follow,
    )
    .map_err(map_runtime_errno)?;
    let (exec_path, file) = open_exec_request_file(resolved)?;
    if !file.identity().is_regular() {
        return Err(SyscallError::Invalid.errno());
    }

    let rootfs = active_rootfs_mut().map_err(map_runtime_errno)?;
    let file_buffer = syscall_exec_buffer();
    let read = rootfs
        .read_all(&file, file_buffer)
        .map_err(VfsRuntimeError::Vfs)
        .map_err(map_runtime_errno)?;
    let bytes = read.bytes();
    if let Some(script) = Shebang::parse(&file_buffer[..bytes]) {
        return exec_shebang_script(rootfs, bsp, memory, exec_path, request, script);
    }
    if !file.identity().executable() {
        return Err(SyscallError::ExecFormat.errno());
    }
    let mut argv = [&[][..]; SYSCALL_EXEC_ARG_COUNT];
    let mut argc = 0usize;
    while argc < request.arg_count() && argc < argv.len() {
        if let Some(arg) = request.arg(argc) {
            argv[argc] = arg;
        }
        argc += 1;
    }
    let mut envp = [&[][..]; SYSCALL_EXEC_ENV_COUNT];
    let envc = fill_request_envp(&request, &mut envp);

    let abi = executable_abi(bsp.snapshot().boot().architecture());
    if let Some(interpreter) = executable_interpreter(Some(&file_buffer[..bytes]), abi)
        .map_err(|_| SyscallError::ExecFormat.errno())?
    {
        return exec_interpreted_elf(
            rootfs,
            bsp,
            memory,
            exec_path,
            bytes,
            &argv[..argc],
            &envp[..envc],
            interpreter.path(),
        );
    }

    let exec_identity = single_exec_identity_snapshot();
    match load_exec_image(
        bsp,
        memory,
        &file_buffer[..bytes],
        &argv[..argc],
        &envp[..envc],
    ) {
        Ok(pending) => {
            single_restore_exec_identity(exec_identity);
            single_reset_signal_state_for_exec();
            set_active_exec_path(exec_path);
            set_active_cmdline_from_argv(&argv[..argc]);
            save_active_runtime_for_task(single_pid()).map_err(map_task_runtime_errno)?;
            wake_vfork_parent_after_exec();
            Ok(pending)
        }
        Err(errno) => Err(errno),
    }
}

// 处理 open exec request file 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn open_exec_request_file(
    path: VfsPathBuffer,
) -> Result<(VfsPathBuffer, OpenFileDescription), isize> {
    let direct_open = {
        let path = path
            .as_path()
            .map_err(VfsRuntimeError::Vfs)
            .map_err(map_runtime_errno)?;
        active_rootfs_mut()
            .map_err(map_runtime_errno)?
            .open(path)
            .map_err(VfsRuntimeError::Vfs)
    };
    match direct_open {
        Ok(file) => Ok((path, file)),
        Err(VfsRuntimeError::Vfs(VfsError::PathNotFound)) => {
            let alias = {
                let path = path
                    .as_path()
                    .map_err(VfsRuntimeError::Vfs)
                    .map_err(map_runtime_errno)?;
                active_exec_alias_for_missing_path(path).map_err(map_runtime_errno)?
            };
            match alias {
                Some((target, file, _)) => Ok((target, file)),
                None => Err(SyscallError::NoEntry.errno()),
            }
        }
        Err(error) => Err(map_runtime_errno(error)),
    }
}

// exec_interpreted_elf 是 系统调用运行时 的辅助函数，负责 exec interpreted elf 相关的状态更新或结果计算。
fn exec_interpreted_elf(
    rootfs: &mut MountedRootfs,
    bsp: BspServices,
    memory: &mut MemoryFoundation,
    executable_path: VfsPathBuffer,
    executable_len: usize,
    executable_argv: &[&[u8]],
    executable_envp: &[&[u8]],
    interpreter_path: &[u8],
) -> Result<PendingUserEntry, isize> {
    let mut interpreter_storage = [0u8; 256];
    let interpreter_len = copy_exec_component(interpreter_path, &mut interpreter_storage)?;
    let raw_interpreter_path = &interpreter_storage[..interpreter_len];
    let requested_interpreter_path =
        resolve_from_active_cwd(-100, raw_interpreter_path).map_err(map_runtime_errno)?;
    let (interpreter_path, interpreter) = open_elf_interpreter(
        rootfs,
        executable_path,
        requested_interpreter_path,
        raw_interpreter_path,
    )?;
    if !interpreter.identity().is_regular() || !interpreter.identity().executable() {
        return Err(SyscallError::ExecFormat.errno());
    }
    let interpreter_was_relocated = interpreter_path != requested_interpreter_path;

    let mut envp = [&[][..]; SYSCALL_EXEC_ENV_COUNT];
    let mut envc = 0usize;
    while envc < executable_envp.len() && envc < envp.len() {
        envp[envc] = executable_envp[envc];
        envc += 1;
    }
    let mut library_path_env = [0u8; LD_LIBRARY_PATH_ENV_BYTES];
    if interpreter_was_relocated
        && envc < envp.len()
        && !envp_contains_key(&envp[..envc], LD_LIBRARY_PATH_ENV_KEY)
    {
        let library_path_env_len =
            write_ld_library_path_env(interpreter_path, &mut library_path_env)?;
        envp[envc] = &library_path_env[..library_path_env_len];
        envc += 1;
    }

    let file_buffer = syscall_exec_buffer();
    let interpreter_offset =
        align_up_runtime(executable_len, 16).ok_or(SyscallError::NoMemory.errno())?;
    if interpreter_offset >= file_buffer.len() {
        return Err(SyscallError::NoMemory.errno());
    }
    let read = rootfs
        .read_all(&interpreter, &mut file_buffer[interpreter_offset..])
        .map_err(VfsRuntimeError::Vfs)
        .map_err(map_runtime_errno)?;
    let interpreter_len = read.bytes();
    let combined_len = interpreter_offset
        .checked_add(interpreter_len)
        .ok_or(SyscallError::NoMemory.errno())?;
    let exec_identity = single_exec_identity_snapshot();
    let pending = load_interpreted_exec_image(
        bsp,
        memory,
        &file_buffer[..combined_len],
        executable_len,
        interpreter_offset,
        interpreter_len,
        executable_argv,
        &envp[..envc],
    )?;
    single_restore_exec_identity(exec_identity);
    single_reset_signal_state_for_exec();
    set_active_exec_path(executable_path);
    set_active_cmdline_from_argv(executable_argv);
    save_active_runtime_for_task(single_pid()).map_err(map_task_runtime_errno)?;
    wake_vfork_parent_after_exec();
    Ok(pending)
}

// exec_shebang_script 是 系统调用运行时 的辅助函数，负责 exec shebang script 相关的状态更新或结果计算。
fn exec_shebang_script(
    rootfs: &mut MountedRootfs,
    bsp: BspServices,
    memory: &mut MemoryFoundation,
    script_path: VfsPathBuffer,
    request: ExecRequest,
    script: Shebang<'_>,
) -> Result<PendingUserEntry, isize> {
    let mut interpreter_storage = [0u8; 256];
    let interpreter_len = copy_exec_component(script.interpreter, &mut interpreter_storage)?;
    let interpreter_path = resolve_from_active_cwd(-100, &interpreter_storage[..interpreter_len])
        .map_err(map_runtime_errno)?;
    let mut argument_storage = [0u8; 256];
    let script_argument = match script.argument {
        Some(argument) => {
            let len = copy_exec_component(argument, &mut argument_storage)?;
            Some(&argument_storage[..len])
        }
        None => None,
    };

    let interpreter_open = rootfs.open(
        interpreter_path
            .as_path()
            .map_err(VfsRuntimeError::Vfs)
            .map_err(map_runtime_errno)?,
    );
    let mut fallback_name = [0u8; 64];
    let mut fallback_name_len = 0usize;
    let (exec_path, interpreter, use_applet_name) = match interpreter_open {
        Ok(file) => (interpreter_path, file, false),
        Err(VfsError::PathNotFound) => {
            let interpreter_name = basename(script.interpreter);
            let script_parent = VfsPathBuffer::parent_of_absolute(script_path.bytes())
                .map_err(VfsRuntimeError::Vfs)
                .map_err(map_runtime_errno)?;
            if let Some((sibling, file)) =
                open_sibling_interpreter(rootfs, script_parent, interpreter_name)?
            {
                (sibling, file, false)
            } else {
                let active = active_exec_path();
                let active_parent = VfsPathBuffer::parent_of_absolute(active.bytes())
                    .map_err(VfsRuntimeError::Vfs)
                    .map_err(map_runtime_errno)?;
                if let Some((sibling, file)) =
                    open_sibling_interpreter(rootfs, active_parent, interpreter_name)?
                {
                    (sibling, file, false)
                } else if interpreter_name == b"sh" {
                    fallback_name_len = copy_exec_component(interpreter_name, &mut fallback_name)?;
                    let file = rootfs
                        .open(
                            active
                                .as_path()
                                .map_err(VfsRuntimeError::Vfs)
                                .map_err(map_runtime_errno)?,
                        )
                        .map_err(VfsRuntimeError::Vfs)
                        .map_err(map_runtime_errno)?;
                    (active, file, true)
                } else {
                    return Err(SyscallError::NoEntry.errno());
                }
            }
        }
        Err(error) => {
            return Err(map_runtime_errno(VfsRuntimeError::Vfs(error)));
        }
    };
    if !interpreter.identity().is_regular() || !interpreter.identity().executable() {
        return Err(SyscallError::ExecFormat.errno());
    }

    let visible_exec_path = user_visible_runtime_path(exec_path).map_err(map_runtime_errno)?;
    let visible_script_path = user_visible_runtime_path(script_path).map_err(map_runtime_errno)?;
    let mut argv = [&[][..]; SYSCALL_INTERPRETER_ARG_COUNT];
    let mut argc = 0usize;
    argv[argc] = visible_exec_path.bytes();
    argc += 1;
    if use_applet_name {
        argv[argc] = &fallback_name[..fallback_name_len];
        argc += 1;
    } else if let Some(argument) = script_argument {
        argv[argc] = argument;
        argc += 1;
    }
    argv[argc] = visible_script_path.bytes();
    argc += 1;

    let mut source_arg = 1usize;
    while source_arg < request.arg_count() && argc < argv.len() {
        if let Some(arg) = request.arg(source_arg) {
            argv[argc] = arg;
            argc += 1;
        }
        source_arg += 1;
    }
    let mut envp = [&[][..]; SYSCALL_EXEC_ENV_COUNT];
    let envc = fill_request_envp(&request, &mut envp);

    let file_buffer = syscall_exec_buffer();
    let read = rootfs
        .read_all(&interpreter, file_buffer)
        .map_err(VfsRuntimeError::Vfs)
        .map_err(map_runtime_errno)?;
    let exec_identity = single_exec_identity_snapshot();
    let pending = load_exec_image(
        bsp,
        memory,
        &file_buffer[..read.bytes()],
        &argv[..argc],
        &envp[..envc],
    )?;
    single_restore_exec_identity(exec_identity);
    single_reset_signal_state_for_exec();
    set_active_exec_path(exec_path);
    set_active_cmdline_from_argv(&argv[..argc]);
    save_active_runtime_for_task(single_pid()).map_err(map_task_runtime_errno)?;
    wake_vfork_parent_after_exec();
    Ok(pending)
}

// 读取 exec image，并在结果进入系统调用运行时前完成边界和格式检查。
fn load_exec_image(
    bsp: BspServices,
    memory: &mut MemoryFoundation,
    image_bytes: &[u8],
    argv: &[&[u8]],
    envp: &[&[u8]],
) -> Result<PendingUserEntry, isize> {
    let auxv = linux_exec_auxv();
    let load = prepare_executable_image(
        Some(image_bytes),
        memory.kernel_globals(),
        executable_abi(bsp.snapshot().boot().architecture()),
        argv,
        envp,
        &auxv,
    )
    .map_err(|_| SyscallError::ExecFormat.errno())?;

    let user_mmu = bsp.prepare_user_mmu(
        memory.frames_mut(),
        load.address_space_load(),
        BoundaryMode::ApplyUnsafe,
    );
    let address_space = match user_mmu {
        UserMmuState::Applied(address_space) => address_space,
        UserMmuState::Planned(_)
        | UserMmuState::Prepared(_)
        | UserMmuState::NotReady(_)
        | UserMmuState::Unsupported(_) => return Err(SyscallError::NoMemory.errno()),
    };
    let image = load
        .complete(address_space)
        .map_err(|_| SyscallError::Invalid.errno())?;
    let mut process = Process::new(single_pid());
    let pending = process
        .commit_exec(image)
        .map_err(|_| SyscallError::Invalid.errno())?;
    update_exec_task_context(pending.address_space().hardware_root())?;
    close_exec_fds();
    single_set_rseq_registration(None);
    if !single_set_user_memory_state_from_address_space(
        process.heap_base(),
        process.program_break(),
        USER_MMAP_BASE,
        pending.address_space(),
    ) {
        return Err(SyscallError::NoMemory.errno());
    }
    Ok(pending)
}

// 读取 interpreted exec image，并在结果进入系统调用运行时前完成边界和格式检查。
fn load_interpreted_exec_image(
    bsp: BspServices,
    memory: &mut MemoryFoundation,
    image_bytes: &[u8],
    executable_len: usize,
    interpreter_offset: usize,
    interpreter_len: usize,
    argv: &[&[u8]],
    envp: &[&[u8]],
) -> Result<PendingUserEntry, isize> {
    let auxv = linux_exec_auxv();
    let load = prepare_interpreted_executable_image(
        Some(image_bytes),
        executable_len,
        interpreter_offset,
        interpreter_len,
        memory.kernel_globals(),
        executable_abi(bsp.snapshot().boot().architecture()),
        argv,
        envp,
        &auxv,
    )
    .map_err(|_| SyscallError::ExecFormat.errno())?;

    let user_mmu = bsp.prepare_user_mmu(
        memory.frames_mut(),
        load.address_space_load(),
        BoundaryMode::ApplyUnsafe,
    );
    let address_space = match user_mmu {
        UserMmuState::Applied(address_space) => address_space,
        UserMmuState::Planned(_)
        | UserMmuState::Prepared(_)
        | UserMmuState::NotReady(_)
        | UserMmuState::Unsupported(_) => return Err(SyscallError::NoMemory.errno()),
    };
    let image = load
        .complete(address_space)
        .map_err(|_| SyscallError::Invalid.errno())?;
    let mut process = Process::new(single_pid());
    let pending = process
        .commit_exec(image)
        .map_err(|_| SyscallError::Invalid.errno())?;
    update_exec_task_context(pending.address_space().hardware_root())?;
    close_exec_fds();
    single_set_rseq_registration(None);
    if !single_set_user_memory_state_from_address_space(
        process.heap_base(),
        process.program_break(),
        USER_MMAP_BASE,
        pending.address_space(),
    ) {
        return Err(SyscallError::NoMemory.errno());
    }
    Ok(pending)
}

// linux_exec_auxv 是 系统调用运行时 的辅助函数，负责 linux exec auxv 相关的状态更新或结果计算。
fn linux_exec_auxv() -> [AuxEntry; EXEC_AUXV_COUNT] {
    let credentials = credentials_for_process(single_pid().value());
    [
        AuxEntry::new(AT_PAGESZ, PAGE_SIZE),
        AuxEntry::new(AT_CLKTCK, LINUX_USER_HZ),
        AuxEntry::new(AT_UID, credentials.real_uid() as usize),
        AuxEntry::new(AT_EUID, credentials.effective_uid() as usize),
        AuxEntry::new(AT_GID, credentials.real_gid() as usize),
        AuxEntry::new(AT_EGID, credentials.effective_gid() as usize),
        AuxEntry::new(AT_SECURE, 0),
    ]
}

// open_sibling_interpreter 是 系统调用运行时 的辅助函数，负责 open sibling interpreter 相关的状态更新或结果计算。
fn open_sibling_interpreter(
    rootfs: &mut MountedRootfs,
    parent: VfsPathBuffer,
    interpreter_name: &[u8],
) -> Result<Option<(VfsPathBuffer, OpenFileDescription)>, isize> {
    let sibling = append_runtime_child_path(parent, interpreter_name).map_err(map_runtime_errno)?;
    match rootfs.open(
        sibling
            .as_path()
            .map_err(VfsRuntimeError::Vfs)
            .map_err(map_runtime_errno)?,
    ) {
        Ok(file) => Ok(Some((sibling, file))),
        Err(VfsError::PathNotFound) => Ok(None),
        Err(error) => Err(map_runtime_errno(VfsRuntimeError::Vfs(error))),
    }
}

// open_elf_interpreter 是 系统调用运行时 的辅助函数，负责 open elf interpreter 相关的状态更新或结果计算。
fn open_elf_interpreter(
    rootfs: &mut MountedRootfs,
    executable_path: VfsPathBuffer,
    interpreter_path: VfsPathBuffer,
    raw_interpreter_path: &[u8],
) -> Result<(VfsPathBuffer, OpenFileDescription), isize> {
    match open_interpreter_path(rootfs, interpreter_path) {
        Ok(file) => Ok((interpreter_path, file)),
        Err(VfsRuntimeError::Vfs(VfsError::PathNotFound)) => {
            match open_relocated_absolute_interpreter(
                rootfs,
                executable_path,
                raw_interpreter_path,
            )? {
                Some(interpreter) => Ok(interpreter),
                None => Err(SyscallError::NoEntry.errno()),
            }
        }
        Err(error) => Err(map_runtime_errno(error)),
    }
}

// open_relocated_absolute_interpreter 是 系统调用运行时 的辅助函数，负责 open relocated absolute interpreter 相关的状态更新或结果计算。
fn open_relocated_absolute_interpreter(
    rootfs: &mut MountedRootfs,
    executable_path: VfsPathBuffer,
    raw_interpreter_path: &[u8],
) -> Result<Option<(VfsPathBuffer, OpenFileDescription)>, isize> {
    if raw_interpreter_path.first() != Some(&b'/') {
        return Ok(None);
    }
    let relocated_tail = strip_runtime_leading_separators(raw_interpreter_path);
    if relocated_tail.is_empty() {
        return Ok(None);
    }
    let executable_parent = VfsPathBuffer::parent_of_absolute(executable_path.bytes())
        .map_err(VfsRuntimeError::Vfs)
        .map_err(map_runtime_errno)?;
    let relocated_path =
        append_runtime_child_path(executable_parent, relocated_tail).map_err(map_runtime_errno)?;
    match open_interpreter_path(rootfs, relocated_path) {
        Ok(file) => Ok(Some((relocated_path, file))),
        Err(VfsRuntimeError::Vfs(VfsError::PathNotFound)) => {
            match open_loader_libc_fallback(rootfs, relocated_path, raw_interpreter_path)? {
                Some(interpreter) => Ok(Some(interpreter)),
                None => {
                    open_sibling_loader_directory(rootfs, executable_parent, raw_interpreter_path)
                }
            }
        }
        Err(error) => Err(map_runtime_errno(error)),
    }
}

// RUNTIME_INTERPRETER_DIR_SCAN_LIMIT 固定长度或数量边界，相关检查统一引用这个约束。
const RUNTIME_INTERPRETER_DIR_SCAN_LIMIT: usize = 256;

// open_sibling_loader_directory 是 系统调用运行时 的辅助函数，负责 open sibling loader directory 相关的状态更新或结果计算。
fn open_sibling_loader_directory(
    rootfs: &mut MountedRootfs,
    executable_parent: VfsPathBuffer,
    raw_interpreter_path: &[u8],
) -> Result<Option<(VfsPathBuffer, OpenFileDescription)>, isize> {
    let interpreter_name = basename(raw_interpreter_path);
    if interpreter_name.is_empty() {
        return Ok(None);
    }
    let parent = rootfs
        .open(
            executable_parent
                .as_path()
                .map_err(VfsRuntimeError::Vfs)
                .map_err(map_runtime_errno)?,
        )
        .map_err(VfsRuntimeError::Vfs)
        .map_err(map_runtime_errno)?;
    let mut offset = 0u64;
    let mut scanned = 0usize;
    while scanned < RUNTIME_INTERPRETER_DIR_SCAN_LIMIT {
        let entry = match rootfs.dir_entry_at(parent, offset) {
            Ok(Some(entry)) => entry,
            Ok(None) => return Ok(None),
            Err(VfsError::DirectoryExpected | VfsError::PathNotFound) => return Ok(None),
            Err(error) => return Err(map_runtime_errno(VfsRuntimeError::Vfs(error))),
        };
        scanned += 1;
        let next_offset = entry.next_offset();
        if entry.kind() == crate::core::fs::VfsDirEntryKind::Directory
            && !runtime_directory_entry_is_self_reference(entry.name())
        {
            if let Some(interpreter) = open_loader_beneath_sibling_entry(
                rootfs,
                executable_parent,
                entry.name(),
                interpreter_name,
                raw_interpreter_path,
            )? {
                return Ok(Some(interpreter));
            }
        }
        if next_offset <= offset {
            return Ok(None);
        }
        offset = next_offset;
    }
    Ok(None)
}

// open_loader_beneath_sibling_entry 是 系统调用运行时 的辅助函数，负责 open loader beneath sibling entry 相关的状态更新或结果计算。
fn open_loader_beneath_sibling_entry(
    rootfs: &mut MountedRootfs,
    executable_parent: VfsPathBuffer,
    entry_name: &[u8],
    interpreter_name: &[u8],
    raw_interpreter_path: &[u8],
) -> Result<Option<(VfsPathBuffer, OpenFileDescription)>, isize> {
    let directory =
        append_runtime_child_path(executable_parent, entry_name).map_err(map_runtime_errno)?;
    let candidate =
        append_runtime_child_path(directory, interpreter_name).map_err(map_runtime_errno)?;
    match open_interpreter_path(rootfs, candidate) {
        Ok(file) if file.identity().is_regular() && file.identity().executable() => {
            Ok(Some((candidate, file)))
        }
        Ok(_) | Err(VfsRuntimeError::Vfs(VfsError::PathNotFound | VfsError::DirectoryExpected)) => {
            if loader_soname_can_use_libc_fallback(interpreter_name) {
                open_loader_libc_fallback(rootfs, candidate, raw_interpreter_path)
            } else {
                Ok(None)
            }
        }
        Err(error) => Err(map_runtime_errno(error)),
    }
}

// runtime_directory_entry_is_self_reference 是 系统调用运行时 的辅助函数，负责 runtime directory entry is self reference 相关的状态更新或结果计算。
fn runtime_directory_entry_is_self_reference(name: &[u8]) -> bool {
    name == b"." || name == b".."
}

// open_loader_libc_fallback 是 系统调用运行时 的辅助函数，负责 open loader libc fallback 相关的状态更新或结果计算。
fn open_loader_libc_fallback(
    rootfs: &mut MountedRootfs,
    relocated_path: VfsPathBuffer,
    raw_interpreter_path: &[u8],
) -> Result<Option<(VfsPathBuffer, OpenFileDescription)>, isize> {
    let interpreter_name = basename(raw_interpreter_path);
    if !loader_soname_can_use_libc_fallback(interpreter_name) {
        return Ok(None);
    }
    let interpreter_parent = VfsPathBuffer::parent_of_absolute(relocated_path.bytes())
        .map_err(VfsRuntimeError::Vfs)
        .map_err(map_runtime_errno)?;
    let libc_path =
        append_runtime_child_path(interpreter_parent, b"libc.so").map_err(map_runtime_errno)?;
    match open_interpreter_path(rootfs, libc_path) {
        Ok(file) if file.identity().is_regular() && file.identity().executable() => {
            Ok(Some((relocated_path, file)))
        }
        Ok(_) | Err(VfsRuntimeError::Vfs(VfsError::PathNotFound)) => Ok(None),
        Err(error) => Err(map_runtime_errno(error)),
    }
}

// 处理 open interpreter path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
fn open_interpreter_path(
    rootfs: &mut MountedRootfs,
    path: VfsPathBuffer,
) -> Result<OpenFileDescription, VfsRuntimeError> {
    rootfs
        .open(path.as_path().map_err(VfsRuntimeError::Vfs)?)
        .map_err(VfsRuntimeError::Vfs)
}

// LD_LIBRARY_PATH_ENV_KEY 是系统调用运行时依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const LD_LIBRARY_PATH_ENV_KEY: &[u8] = b"LD_LIBRARY_PATH";
// LD_LIBRARY_PATH_ENV_PREFIX 是系统调用运行时依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const LD_LIBRARY_PATH_ENV_PREFIX: &[u8] = b"LD_LIBRARY_PATH=";
// LD_LIBRARY_PATH_ENV_BYTES 是系统调用运行时依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const LD_LIBRARY_PATH_ENV_BYTES: usize = VFS_PATH_MAX + 16;

// 写入 ld library path env，同时集中处理短写、地址错误或输出失败。
fn write_ld_library_path_env(
    interpreter_path: VfsPathBuffer,
    out: &mut [u8],
) -> Result<usize, isize> {
    let library_path = VfsPathBuffer::parent_of_absolute(interpreter_path.bytes())
        .map_err(VfsRuntimeError::Vfs)
        .map_err(map_runtime_errno)?;
    let visible_library_path =
        user_visible_runtime_path(library_path).map_err(map_runtime_errno)?;
    let total_len = LD_LIBRARY_PATH_ENV_PREFIX
        .len()
        .checked_add(visible_library_path.bytes().len())
        .ok_or(SyscallError::ExecFormat.errno())?;
    if total_len > out.len() {
        return Err(SyscallError::ExecFormat.errno());
    }
    out[..LD_LIBRARY_PATH_ENV_PREFIX.len()].copy_from_slice(LD_LIBRARY_PATH_ENV_PREFIX);
    out[LD_LIBRARY_PATH_ENV_PREFIX.len()..total_len].copy_from_slice(visible_library_path.bytes());
    Ok(total_len)
}

// envp_contains_key 是 系统调用运行时 的辅助函数，负责 envp contains key 相关的状态更新或结果计算。
fn envp_contains_key(envp: &[&[u8]], key: &[u8]) -> bool {
    let mut index = 0usize;
    while index < envp.len() {
        if env_entry_has_key(envp[index], key) {
            return true;
        }
        index += 1;
    }
    false
}

// env_entry_has_key 是 系统调用运行时 的辅助函数，负责 env entry has key 相关的状态更新或结果计算。
fn env_entry_has_key(entry: &[u8], key: &[u8]) -> bool {
    entry.len() > key.len() && &entry[..key.len()] == key && entry[key.len()] == b'='
}

// loader_soname_can_use_libc_fallback 是 系统调用运行时 的辅助函数，负责 loader soname can use libc fallback 相关的状态更新或结果计算。
fn loader_soname_can_use_libc_fallback(name: &[u8]) -> bool {
    name.starts_with(b"ld-") && bytes_contains(name, b".so")
}

// bytes_contains 是 系统调用运行时 的辅助函数，负责 bytes contains 相关的状态更新或结果计算。
fn bytes_contains(bytes: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > bytes.len() {
        return false;
    }
    let mut index = 0usize;
    while index + needle.len() <= bytes.len() {
        if &bytes[index..index + needle.len()] == needle {
            return true;
        }
        index += 1;
    }
    false
}

// align_up_runtime 是 系统调用运行时 的辅助函数，负责 align up runtime 相关的状态更新或结果计算。
fn align_up_runtime(value: usize, align: usize) -> Option<usize> {
    if align == 0 {
        return None;
    }
    let remainder = value % align;
    if remainder == 0 {
        Some(value)
    } else {
        value.checked_add(align - remainder)
    }
}

// fill_request_envp 是 系统调用运行时 的辅助函数，负责 fill request envp 相关的状态更新或结果计算。
fn fill_request_envp<'a>(request: &'a ExecRequest, envp: &mut [&'a [u8]]) -> usize {
    let mut envc = 0usize;
    while envc < request.env_count() && envc < envp.len() {
        if let Some(env) = request.env(envc) {
            envp[envc] = env;
        }
        envc += 1;
    }
    envc
}

// 处理 close exec fds 的文件资源，统一 fd 所有权、权限检查和错误返回。
fn close_exec_fds() {
    let _ = active_fd_table_mut().close_marked_on_exec_with_record_locks(
        active_open_file_table_mut(),
        single_pid().value(),
        wake_record_lock_waiters_for_key,
        close_final_runtime_description,
    );
}

// wake_vfork_parent_after_exec 是 系统调用运行时 的辅助函数，负责 wake vfork parent after exec 相关的状态更新或结果计算。
fn wake_vfork_parent_after_exec() {
    if let Some(parent_pid) = single_parent_pid() {
        let _ = scheduler::wake_vfork_exec_waiters(parent_pid, single_pid());
    }
}

// close_final_runtime_description 是 系统调用运行时 的辅助函数，负责 close final runtime description 相关的状态更新或结果计算。
pub(super) fn close_final_runtime_description(description: OpenFileDescription) {
    let flock_key = FileFlockWaitKey::from_identity(description.identity());
    notify_inotify_description(
        description,
        if description.writable() {
            IN_CLOSE_WRITE
        } else {
            IN_CLOSE_NOWRITE
        },
        if description.writable() {
            IN_CLOSE_WRITE
        } else {
            IN_CLOSE_NOWRITE
        },
        0,
    );

    if let Some(pipe_id) = description.pipe_id() {
        if description.readable() {
            let _ = active_pipe_table_mut().close_reader(pipe_id);
            let _ = scheduler::wake_pipe_writable_waiters(pipe_id);
        }
        if description.writable() {
            let _ = active_pipe_table_mut().close_writer(pipe_id);
            let _ = scheduler::wake_pipe_readable_waiters(pipe_id);
        }
    }

    if let Some(eventfd_id) = description.eventfd_id() {
        let _ = active_eventfd_table_mut().release(eventfd_id);
        let _ = scheduler::wake_eventfd_readable_waiters(eventfd_id);
        let _ = scheduler::wake_eventfd_writable_waiters(eventfd_id);
    }

    if let Some(timerfd_id) = description.timerfd_id() {
        let _ = active_timerfd_table_mut().release(timerfd_id);
        let _ = scheduler::wake_timerfd_readable_waiters(timerfd_id);
    }

    if let Some(epoll_id) = description.epoll_id() {
        let _ = active_epoll_table_mut().release(epoll_id);
    }

    if let Some(signalfd_id) = description.signalfd_id() {
        let _ = active_signalfd_table_mut().release(signalfd_id);
    }

    if let Some(inotify_id) = description.inotify_id() {
        let _ = active_inotify_table_mut().release(inotify_id);
        let _ = scheduler::wake_inotify_readable_waiters(inotify_id);
    }

    if let Some(queue_id) = description.message_queue_id() {
        let _ = active_message_queue_table_mut().release_open(queue_id);
    }

    if let Some(socket_id) = description.socket_id() {
        let peer_socket = active_socket_table()
            .peer_socket_id(description)
            .ok()
            .flatten();
        let _ = active_socket_table_mut().release(socket_id);
        let _ = scheduler::wake_socket_readable_waiters(socket_id);
        let _ = scheduler::wake_socket_writable_waiters(socket_id);
        if let Some(peer_socket) = peer_socket {
            let _ = scheduler::wake_socket_readable_waiters(peer_socket);
            let _ = scheduler::wake_socket_writable_waiters(peer_socket);
        }
    }

    if !active_open_file_table().contains_inode(description.identity().inode()) {
        active_file_page_cache_mut().invalidate_inode(description.identity().inode());
        active_overlay_mut().release_unlinked(description);
    }
    let _ = scheduler::wake_flock_waiters(flock_key.inode(), flock_key.kind());
}

// update_exec_task_context 是 系统调用运行时 的辅助函数，负责 update exec task context 相关的状态更新或结果计算。
fn update_exec_task_context(address_space_root: PageTableRoot) -> Result<(), isize> {
    crate::core::scheduler::update_task_address_space_root(single_pid(), address_space_root)
        .map(|_| ())
        .map_err(map_exec_context_error)
}

// 将 exec context error 映射为调用方需要的错误码或状态。
const fn map_exec_context_error(error: SchedulerError) -> isize {
    match error {
        SchedulerError::InvalidPid
        | SchedulerError::NotRegistered
        | SchedulerError::TaskContextMissing => SyscallError::NoProcess.errno(),
        SchedulerError::AddressSpaceRootInvalid
        | SchedulerError::KernelStackMissing
        | SchedulerError::KernelStackUnaligned
        | SchedulerError::SavedStackPointerSlotMissing
        | SchedulerError::SavedStackPointerSlotUnaligned => SyscallError::Invalid.errno(),
        SchedulerError::QueueFull => SyscallError::NoMemory.errno(),
        SchedulerError::DeadlineOverflow
        | SchedulerError::InvalidDeadline
        | SchedulerError::NotRunning
        | SchedulerError::SameKernelStack
        | SchedulerError::SameSavedStackPointerSlot
        | SchedulerError::SameTask
        | SchedulerError::TaskExists
        | SchedulerError::TaskNotPrepared
        | SchedulerError::TaskPrepared
        | SchedulerError::TaskSleeping
        | SchedulerError::TaskWaiting => SyscallError::NotSupported.errno(),
    }
}

// 将 task runtime errno 映射为调用方需要的错误码或状态。
const fn map_task_runtime_errno(error: TaskRuntimeError) -> isize {
    match error {
        TaskRuntimeError::FileDescriptor(FdError::BadFileDescriptor) => {
            SyscallError::BadFileDescriptor.errno()
        }
        TaskRuntimeError::FileDescriptor(FdError::TableFull) => {
            SyscallError::TooManyOpenFiles.errno()
        }
        TaskRuntimeError::FileDescriptor(_) => SyscallError::Invalid.errno(),
        TaskRuntimeError::InvalidPid | TaskRuntimeError::NotRegistered => {
            SyscallError::NoProcess.errno()
        }
        TaskRuntimeError::SlotFull => SyscallError::NoMemory.errno(),
    }
}

// Shebang 是 系统调用运行时 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy)]
struct Shebang<'a> {
    interpreter: &'a [u8],
    argument: Option<&'a [u8]>,
}

// 集中实现 Shebang<'a> 的方法，确保字段不变量只在类型内部被维护。
impl<'a> Shebang<'a> {
    // parse 是 系统调用运行时 的辅助函数，负责 parse 相关的状态更新或结果计算。
    fn parse(bytes: &'a [u8]) -> Option<Self> {
        if bytes.len() < 3 || bytes[0] != b'#' || bytes[1] != b'!' {
            return None;
        }
        let mut cursor = 2usize;
        while cursor < bytes.len() && is_shebang_space(bytes[cursor]) {
            cursor += 1;
        }
        let start = cursor;
        while cursor < bytes.len()
            && !is_shebang_space(bytes[cursor])
            && !is_line_end(bytes[cursor])
        {
            cursor += 1;
        }
        if start == cursor {
            return None;
        }
        let interpreter = &bytes[start..cursor];
        while cursor < bytes.len() && is_shebang_space(bytes[cursor]) {
            cursor += 1;
        }
        let arg_start = cursor;
        while cursor < bytes.len() && !is_line_end(bytes[cursor]) {
            cursor += 1;
        }
        let argument = if arg_start == cursor {
            None
        } else {
            Some(&bytes[arg_start..cursor])
        };
        Some(Self {
            interpreter,
            argument,
        })
    }
}

// 判断 is shebang space 是否成立，让调用方在产生副作用前先做条件分支。
const fn is_shebang_space(byte: u8) -> bool {
    byte == b' ' || byte == b'\t'
}

// 判断 is line end 是否成立，让调用方在产生副作用前先做条件分支。
const fn is_line_end(byte: u8) -> bool {
    byte == b'\n' || byte == b'\r' || byte == 0
}

// basename 是 系统调用运行时 的辅助函数，负责 basename 相关的状态更新或结果计算。
fn basename(path: &[u8]) -> &[u8] {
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

// 在用户空间和内核缓冲之间复制 exec component，所有访问都经过地址边界校验。
fn copy_exec_component(source: &[u8], out: &mut [u8]) -> Result<usize, isize> {
    if source.is_empty() || source.len() > out.len() {
        return Err(SyscallError::ExecFormat.errno());
    }
    out[..source.len()].copy_from_slice(source);
    Ok(source.len())
}
