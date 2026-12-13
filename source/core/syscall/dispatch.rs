use super::*;

// dispatch 是 系统调用兼容层 的辅助函数，负责 dispatch 相关的状态更新或结果计算。
pub fn dispatch(frame: SyscallFrame, process: &mut Process) -> SyscallOutcome {
    let memory = NoUserMemory;
    dispatch_with_memory(frame, process, &memory)
}

// 根据调用号、事件类型或资源状态分派 with memory。
pub fn dispatch_with_memory<
    R: UserMemoryReader + UserMemoryWriter + UserMemoryMapper + ProcessMemoryAccess,
>(
    frame: SyscallFrame,
    process: &mut Process,
    memory: &R,
) -> SyscallOutcome {
    let vfs = NoSyscallVfs;
    dispatch_with_runtime(frame, process, memory, &vfs)
}

// 根据调用号、事件类型或资源状态分派 with runtime。
pub fn dispatch_with_runtime<
    R: UserMemoryReader + UserMemoryWriter + UserMemoryMapper + ProcessMemoryAccess,
    V: SyscallVfs,
>(
    frame: SyscallFrame,
    process: &mut Process,
    memory: &R,
    vfs: &V,
) -> SyscallOutcome {
    let trace = record_syscall(frame);
    let outcome = match frame.number() {
        SYS_IO_SETUP => SyscallOutcome::Return(sys_io_setup(frame, memory)),
        SYS_IO_DESTROY => SyscallOutcome::Return(sys_io_destroy(frame)),
        SYS_IO_SUBMIT => SyscallOutcome::Return(sys_io_submit(
            frame,
            memory,
            vfs,
            process_file_size_limit(process),
        )),
        SYS_IO_CANCEL => SyscallOutcome::Return(sys_io_cancel(frame, memory)),
        SYS_IO_GETEVENTS => SyscallOutcome::Return(sys_io_getevents(frame, memory)),
        SYS_IO_PGETEVENTS => SyscallOutcome::Return(sys_io_pgetevents(frame, memory)),
        SYS_SETXATTR => SyscallOutcome::Return(sys_setxattr(frame, memory, vfs, true)),
        SYS_LSETXATTR => SyscallOutcome::Return(sys_setxattr(frame, memory, vfs, false)),
        SYS_FSETXATTR => SyscallOutcome::Return(sys_fsetxattr(frame, memory, vfs)),
        SYS_GETXATTR => SyscallOutcome::Return(sys_getxattr(frame, memory, vfs, true)),
        SYS_LGETXATTR => SyscallOutcome::Return(sys_getxattr(frame, memory, vfs, false)),
        SYS_FGETXATTR => SyscallOutcome::Return(sys_fgetxattr(frame, memory, vfs)),
        SYS_LISTXATTR => SyscallOutcome::Return(sys_listxattr(frame, memory, vfs, true)),
        SYS_LLISTXATTR => SyscallOutcome::Return(sys_listxattr(frame, memory, vfs, false)),
        SYS_FLISTXATTR => SyscallOutcome::Return(sys_flistxattr(frame, memory, vfs)),
        SYS_REMOVEXATTR => SyscallOutcome::Return(sys_removexattr(frame, memory, vfs, true)),
        SYS_LREMOVEXATTR => SyscallOutcome::Return(sys_removexattr(frame, memory, vfs, false)),
        SYS_FREMOVEXATTR => SyscallOutcome::Return(sys_fremovexattr(frame, memory, vfs)),
        SYS_EVENTFD2 => {
            SyscallOutcome::Return(sys_eventfd2(frame, vfs, process_open_file_limit(process)))
        }
        SYS_EPOLL_CREATE1 => SyscallOutcome::Return(sys_epoll_create1(
            frame,
            vfs,
            process_open_file_limit(process),
        )),
        SYS_EPOLL_CTL => SyscallOutcome::Return(sys_epoll_ctl(frame, memory, vfs)),
        SYS_EPOLL_PWAIT => {
            sys_epoll_pwait(frame, memory, vfs, process.pid(), process.signal_mask())
        }
        SYS_SIGNALFD4 => SyscallOutcome::Return(sys_signalfd4(
            frame,
            memory,
            vfs,
            process_open_file_limit(process),
        )),
        SYS_GETPID => SyscallOutcome::Return(process.pid().value() as isize),
        SYS_GETPPID => SyscallOutcome::Return(sys_getppid(process)),
        SYS_GETTID => SyscallOutcome::Return(process.pid().value() as isize),
        SYS_SETPGID => SyscallOutcome::Return(sys_setpgid(frame, process.pid())),
        SYS_GETPGID => SyscallOutcome::Return(sys_getpgid(frame, process.pid())),
        SYS_GETSID => SyscallOutcome::Return(sys_getsid(frame, process.pid())),
        SYS_SETSID => SyscallOutcome::Return(sys_setsid(process.pid())),
        SYS_UMASK => SyscallOutcome::Return(sys_umask(frame)),
        SYS_SETPRIORITY => SyscallOutcome::Return(sys_setpriority(frame, process.pid())),
        SYS_GETPRIORITY => SyscallOutcome::Return(sys_getpriority(frame, process.pid())),
        SYS_GETGROUPS => SyscallOutcome::Return(sys_getgroups(frame, memory)),
        SYS_SETGROUPS => SyscallOutcome::Return(sys_setgroups(frame, memory, process.pid())),
        SYS_SETHOSTNAME => SyscallOutcome::Return(sys_sethostname(frame, memory)),
        SYS_SETDOMAINNAME => SyscallOutcome::Return(sys_setdomainname(frame, memory)),
        SYS_GETRLIMIT => SyscallOutcome::Return(sys_getrlimit_process(frame, memory, process)),
        SYS_SETRLIMIT => SyscallOutcome::Return(sys_setrlimit_process(frame, memory, process)),
        SYS_GETRUSAGE => SyscallOutcome::Return(sys_getrusage(frame, memory, process.pid())),
        SYS_SYSINFO => SyscallOutcome::Return(sys_sysinfo(frame, memory)),
        SYS_PRCTL => SyscallOutcome::Return(sys_prctl_process(frame, memory, process)),
        SYS_PERSONALITY => SyscallOutcome::Return(sys_personality_process(frame, process)),
        SYS_MQ_OPEN => SyscallOutcome::Return(sys_mq_open(
            frame,
            memory,
            vfs,
            process.pid(),
            process_open_file_limit(process),
        )),
        SYS_MQ_UNLINK => SyscallOutcome::Return(sys_mq_unlink(frame, memory, vfs)),
        SYS_MQ_TIMEDSEND => sys_mq_timedsend(frame, memory, vfs, process.pid()),
        SYS_MQ_TIMEDRECEIVE => sys_mq_timedreceive(frame, memory, vfs, process.pid()),
        SYS_MQ_NOTIFY => SyscallOutcome::Return(sys_mq_notify(frame, memory, vfs, process.pid())),
        SYS_MQ_GETSETATTR => SyscallOutcome::Return(sys_mq_getsetattr(frame, memory, vfs)),
        SYS_MSGGET => SyscallOutcome::Return(sys_msgget(frame)),
        SYS_MSGCTL => SyscallOutcome::Return(sys_msgctl(frame, memory)),
        SYS_MSGSND => sys_msgsnd(frame, memory, process.pid()),
        SYS_MSGRCV => sys_msgrcv(frame, memory, process.pid()),
        SYS_SEMGET => SyscallOutcome::Return(sys_semget(frame, process.pid())),
        SYS_SEMCTL => SyscallOutcome::Return(sys_semctl(frame, memory, process.pid())),
        SYS_SEMTIMEDOP => sys_semtimedop(frame, memory, process.pid()),
        SYS_SEMOP => sys_semop(frame, memory, process.pid()),
        SYS_SOCKET => {
            SyscallOutcome::Return(sys_socket(frame, vfs, process_open_file_limit(process)))
        }
        SYS_SOCKETPAIR => SyscallOutcome::Return(sys_socketpair(
            frame,
            memory,
            vfs,
            process_open_file_limit(process),
        )),
        SYS_BIND => SyscallOutcome::Return(sys_bind(frame, memory, vfs)),
        SYS_LISTEN => SyscallOutcome::Return(sys_listen(frame, vfs)),
        SYS_ACCEPT => sys_accept(
            frame,
            memory,
            vfs,
            0,
            process_open_file_limit(process),
            process.pid(),
        ),
        SYS_ACCEPT4 => sys_accept(
            frame,
            memory,
            vfs,
            frame.arg(3),
            process_open_file_limit(process),
            process.pid(),
        ),
        SYS_CONNECT => SyscallOutcome::Return(sys_connect(frame, memory, vfs)),
        SYS_GETSOCKNAME => SyscallOutcome::Return(sys_getsockname(frame, memory, vfs)),
        SYS_GETPEERNAME => SyscallOutcome::Return(sys_getpeername(frame, memory, vfs)),
        SYS_SENDTO => sys_sendto(frame, memory, vfs, process.pid()),
        SYS_RECVFROM => sys_recvfrom(frame, memory, vfs, process.pid()),
        SYS_SETSOCKOPT => SyscallOutcome::Return(sys_setsockopt(frame, memory, vfs)),
        SYS_GETSOCKOPT => SyscallOutcome::Return(sys_getsockopt(frame, memory, vfs)),
        SYS_SHUTDOWN => SyscallOutcome::Return(sys_shutdown(frame, vfs)),
        SYS_SENDMSG => sys_sendmsg(frame, memory, vfs, process.pid()),
        SYS_RECVMSG => sys_recvmsg(frame, memory, vfs, process.pid()),
        SYS_RECVMMSG => sys_recvmmsg(frame, memory, vfs, process.pid()),
        SYS_SENDMMSG => sys_sendmmsg(frame, memory, vfs, process.pid()),
        SYS_GETUID => SyscallOutcome::Return(sys_getuid(process.pid())),
        SYS_GETEUID => SyscallOutcome::Return(sys_geteuid(process.pid())),
        SYS_GETGID => SyscallOutcome::Return(sys_getgid(process.pid())),
        SYS_GETEGID => SyscallOutcome::Return(sys_getegid(process.pid())),
        SYS_SETREGID => SyscallOutcome::Return(sys_setregid(frame, process.pid())),
        SYS_SETGID => SyscallOutcome::Return(sys_setgid(frame, process.pid())),
        SYS_SETREUID => SyscallOutcome::Return(sys_setreuid(frame, process.pid())),
        SYS_SETUID => SyscallOutcome::Return(sys_setuid(frame, process.pid())),
        SYS_SETRESUID => SyscallOutcome::Return(sys_setresuid(frame, process.pid())),
        SYS_GETRESUID => SyscallOutcome::Return(sys_getresuid(frame, memory, process.pid())),
        SYS_SETRESGID => SyscallOutcome::Return(sys_setresgid(frame, process.pid())),
        SYS_GETRESGID => SyscallOutcome::Return(sys_getresgid(frame, memory, process.pid())),
        SYS_SETFSUID => SyscallOutcome::Return(sys_setfsuid(frame, process.pid())),
        SYS_SETFSGID => SyscallOutcome::Return(sys_setfsgid(frame, process.pid())),
        SYS_SET_TID_ADDRESS => {
            process.set_tid_address(frame.arg(0));
            SyscallOutcome::Return(process.pid().value() as isize)
        }
        SYS_SET_ROBUST_LIST => SyscallOutcome::Return(sys_set_robust_list_process(frame, process)),
        SYS_GET_ROBUST_LIST => {
            SyscallOutcome::Return(sys_get_robust_list_process(frame, memory, process))
        }
        SYS_RSEQ => SyscallOutcome::Return(sys_rseq_process(frame, memory, process)),
        SYS_FUTEX => sys_futex(frame, memory, process.pid()),
        SYS_DUP => SyscallOutcome::Return(sys_dup(frame, vfs, process_open_file_limit(process))),
        SYS_DUP3 => SyscallOutcome::Return(sys_dup3(frame, vfs, process_open_file_limit(process))),
        SYS_FCNTL => sys_fcntl(
            frame,
            memory,
            vfs,
            process_open_file_limit(process),
            process.pid(),
        ),
        SYS_INOTIFY_INIT1 => SyscallOutcome::Return(sys_inotify_init1(
            frame,
            vfs,
            process_open_file_limit(process),
        )),
        SYS_PIDFD_OPEN => {
            SyscallOutcome::Return(sys_pidfd_open(frame, vfs, process_open_file_limit(process)))
        }
        SYS_INOTIFY_ADD_WATCH => SyscallOutcome::Return(sys_inotify_add_watch(frame, memory, vfs)),
        SYS_INOTIFY_RM_WATCH => SyscallOutcome::Return(sys_inotify_rm_watch(frame, vfs)),
        SYS_IOCTL => SyscallOutcome::Return(sys_ioctl(frame, memory, vfs)),
        SYS_IOPRIO_SET => SyscallOutcome::Return(sys_ioprio_set(frame, process.pid())),
        SYS_IOPRIO_GET => SyscallOutcome::Return(sys_ioprio_get(frame, process.pid())),
        SYS_FLOCK => sys_flock(frame, vfs, process.pid()),
        SYS_ADD_KEY => SyscallOutcome::Return(sys_add_key(frame, memory)),
        SYS_REQUEST_KEY => SyscallOutcome::Return(sys_request_key(frame, memory)),
        SYS_KEYCTL => SyscallOutcome::Return(sys_keyctl(frame, memory)),
        SYS_CAPGET => SyscallOutcome::Return(sys_capget(frame, memory, process.pid())),
        SYS_CAPSET => SyscallOutcome::Return(sys_capset(frame, memory, process.pid())),
        SYS_EXIT | SYS_EXIT_GROUP => {
            record_exit_code(frame.arg(0));
            cleanup_process_exit_futexes(memory, process);
            let state = process.exit(ExitCode::new(frame.arg(0) as i32));
            SyscallOutcome::Exit(state)
        }
        SYS_WAITID => sys_waitid(frame, memory, vfs, process.pid()),
        SYS_WRITE => sys_write(
            frame,
            memory,
            vfs,
            process.pid(),
            process_file_size_limit(process),
            Some(process),
        ),
        SYS_READV => sys_readv(frame, memory, vfs, process.pid()),
        SYS_WRITEV => sys_writev(
            frame,
            memory,
            vfs,
            process.pid(),
            process_file_size_limit(process),
            Some(process),
        ),
        SYS_PREAD64 => SyscallOutcome::Return(sys_pread64(frame, memory, vfs)),
        SYS_PWRITE64 => SyscallOutcome::Return(sys_pwrite64(
            frame,
            memory,
            vfs,
            process_file_size_limit(process),
        )),
        SYS_PREADV => SyscallOutcome::Return(sys_preadv(frame, memory, vfs, frame.arg(3), 0)),
        SYS_PREADV2 => SyscallOutcome::Return(sys_preadv2(frame, memory, vfs)),
        SYS_PWRITEV => SyscallOutcome::Return(sys_pwritev(
            frame,
            memory,
            vfs,
            frame.arg(3),
            0,
            process_file_size_limit(process),
        )),
        SYS_PWRITEV2 => SyscallOutcome::Return(sys_pwritev2(
            frame,
            memory,
            vfs,
            process_file_size_limit(process),
        )),
        SYS_SENDFILE => sys_sendfile(
            frame,
            memory,
            vfs,
            process_file_size_limit(process),
            Some(process),
        ),
        SYS_VMSPLICE => sys_vmsplice(frame, memory, vfs, process.pid(), Some(process)),
        SYS_SPLICE => sys_splice(
            frame,
            memory,
            vfs,
            process.pid(),
            process_file_size_limit(process),
            Some(process),
        ),
        SYS_TEE => sys_tee(frame, memory, vfs, process.pid(), Some(process)),
        SYS_READ => sys_read(frame, memory, vfs, process.pid()),
        SYS_OPENAT => SyscallOutcome::Return(sys_openat(
            frame,
            memory,
            vfs,
            process_open_file_limit(process),
        )),
        SYS_OPENAT2 => SyscallOutcome::Return(sys_openat2(
            frame,
            memory,
            vfs,
            process_open_file_limit(process),
        )),
        SYS_CHDIR => SyscallOutcome::Return(sys_chdir(frame, memory, vfs)),
        SYS_FCHDIR => SyscallOutcome::Return(sys_fchdir(frame, vfs)),
        SYS_CHROOT => SyscallOutcome::Return(sys_chroot(frame, memory, vfs, process.pid())),
        SYS_FCHMOD => SyscallOutcome::Return(sys_fchmod(frame, vfs, process.pid())),
        SYS_FCHMODAT => SyscallOutcome::Return(sys_fchmodat(frame, memory, vfs, process.pid())),
        SYS_FCHMODAT2 => SyscallOutcome::Return(sys_fchmodat2(frame, memory, vfs, process.pid())),
        SYS_FCHOWNAT => SyscallOutcome::Return(sys_fchownat(frame, memory, vfs, process.pid())),
        SYS_FCHOWN => SyscallOutcome::Return(sys_fchown(frame, vfs, process.pid())),
        SYS_MKDIRAT => SyscallOutcome::Return(sys_mkdirat(frame, memory, vfs)),
        SYS_UNLINKAT => SyscallOutcome::Return(sys_unlinkat(frame, memory, vfs)),
        SYS_SYMLINKAT => SyscallOutcome::Return(sys_symlinkat(frame, memory, vfs)),
        SYS_LINKAT => SyscallOutcome::Return(sys_linkat(frame, memory, vfs)),
        SYS_RENAMEAT => SyscallOutcome::Return(sys_renameat(frame, memory, vfs, 0)),
        SYS_UMOUNT2 => SyscallOutcome::Return(sys_umount2(frame, memory, vfs)),
        SYS_MOUNT => SyscallOutcome::Return(sys_mount(frame, memory, vfs)),
        SYS_STATFS => SyscallOutcome::Return(sys_statfs(frame, memory, vfs)),
        SYS_FSTATFS => SyscallOutcome::Return(sys_fstatfs(frame, memory, vfs)),
        SYS_TRUNCATE => SyscallOutcome::Return(sys_truncate(
            frame,
            memory,
            vfs,
            process_file_size_limit(process),
        )),
        SYS_FTRUNCATE => {
            SyscallOutcome::Return(sys_ftruncate(frame, vfs, process_file_size_limit(process)))
        }
        SYS_FALLOCATE => {
            SyscallOutcome::Return(sys_fallocate(frame, vfs, process_file_size_limit(process)))
        }
        SYS_MKNODAT => SyscallOutcome::Return(sys_mknodat(frame, memory, vfs)),
        SYS_FACCESSAT => SyscallOutcome::Return(sys_faccessat(frame, memory, vfs, process.pid())),
        SYS_FACCESSAT2 => SyscallOutcome::Return(sys_faccessat2(frame, memory, vfs, process.pid())),
        SYS_PIPE2 => SyscallOutcome::Return(sys_pipe2(
            frame,
            memory,
            vfs,
            process_open_file_limit(process),
        )),
        SYS_GETDENTS64 => SyscallOutcome::Return(sys_getdents64(frame, memory, vfs)),
        SYS_CLOSE => SyscallOutcome::Return(sys_close(frame, vfs)),
        SYS_CLOSE_RANGE => SyscallOutcome::Return(sys_close_range(frame, vfs)),
        SYS_FSTAT => SyscallOutcome::Return(sys_fstat(frame, memory, vfs)),
        SYS_SYNC => SyscallOutcome::Return(sys_sync(vfs)),
        SYS_FSYNC | SYS_FDATASYNC => SyscallOutcome::Return(sys_fsync(frame, vfs)),
        SYS_SYNC_FILE_RANGE => SyscallOutcome::Return(sys_sync_file_range(frame, vfs)),
        SYS_TIMERFD_CREATE => SyscallOutcome::Return(sys_timerfd_create(
            frame,
            vfs,
            process_open_file_limit(process),
        )),
        SYS_TIMERFD_SETTIME => SyscallOutcome::Return(sys_timerfd_settime(frame, memory, vfs)),
        SYS_TIMERFD_GETTIME => SyscallOutcome::Return(sys_timerfd_gettime(frame, memory, vfs)),
        SYS_READLINKAT => SyscallOutcome::Return(sys_readlinkat(frame, memory, vfs)),
        SYS_UTIMENSAT => SyscallOutcome::Return(sys_utimensat(frame, memory, vfs)),
        SYS_LSEEK => SyscallOutcome::Return(sys_lseek(frame, vfs)),
        SYS_PSELECT6 => sys_pselect6(frame, memory, vfs, process.pid(), process.signal_mask()),
        SYS_PPOLL => sys_ppoll(frame, memory, vfs, process.pid(), process.signal_mask()),
        SYS_EPOLL_PWAIT2 => {
            sys_epoll_pwait2(frame, memory, vfs, process.pid(), process.signal_mask())
        }
        SYS_BRK => SyscallOutcome::Return(sys_brk(
            frame,
            memory,
            process_address_space_limit(process),
            process_data_size_limit(process),
        )),
        SYS_MMAP => SyscallOutcome::Return(sys_mmap(
            frame,
            memory,
            vfs,
            process_address_space_limit(process),
        )),
        SYS_MUNMAP => SyscallOutcome::Return(sys_munmap(frame, memory, vfs)),
        SYS_MREMAP => SyscallOutcome::Return(sys_mremap(
            frame,
            memory,
            process_address_space_limit(process),
        )),
        SYS_MPROTECT => SyscallOutcome::Return(sys_mprotect(frame, memory)),
        SYS_MSYNC => SyscallOutcome::Return(sys_msync(frame, memory, vfs)),
        SYS_READAHEAD => SyscallOutcome::Return(sys_readahead(frame, vfs)),
        SYS_MLOCK => SyscallOutcome::Return(sys_mlock(frame, process_memory_lock_limit(process))),
        SYS_MLOCK2 => SyscallOutcome::Return(sys_mlock2(frame, process_memory_lock_limit(process))),
        SYS_MUNLOCK => SyscallOutcome::Return(sys_munlock(frame)),
        SYS_MLOCKALL => {
            SyscallOutcome::Return(sys_mlockall(frame, process_memory_lock_limit(process)))
        }
        SYS_MUNLOCKALL => SyscallOutcome::Return(0),
        SYS_MINCORE => SyscallOutcome::Return(sys_mincore(frame, memory)),
        SYS_MADVISE => SyscallOutcome::Return(sys_madvise(frame, memory)),
        SYS_MBIND => SyscallOutcome::Return(sys_mbind(frame, memory)),
        SYS_GET_MEMPOLICY => {
            SyscallOutcome::Return(sys_get_mempolicy_process(frame, memory, process))
        }
        SYS_SET_MEMPOLICY => {
            SyscallOutcome::Return(sys_set_mempolicy_process(frame, memory, process))
        }
        SYS_MIGRATE_PAGES => {
            SyscallOutcome::Return(sys_migrate_pages(frame, memory, process.pid()))
        }
        SYS_MOVE_PAGES => SyscallOutcome::Return(sys_move_pages(frame, memory, process.pid())),
        SYS_PROCESS_VM_READV => {
            SyscallOutcome::Return(sys_process_vm_readv(frame, memory, process.pid()))
        }
        SYS_PROCESS_VM_WRITEV => {
            SyscallOutcome::Return(sys_process_vm_writev(frame, memory, process.pid()))
        }
        SYS_KCMP => SyscallOutcome::Return(sys_kcmp(frame, vfs, process.pid())),
        SYS_FADVISE64 => SyscallOutcome::Return(sys_fadvise64(frame, vfs)),
        SYS_CLONE => sys_clone(frame, process_process_count_limit(process)),
        SYS_CLONE3 => sys_clone3(
            frame,
            memory,
            vfs,
            process_process_count_limit(process),
            process_open_file_limit(process),
        ),
        SYS_EXECVE => sys_execve(frame, memory),
        SYS_EXECVEAT => sys_execveat(frame, memory),
        SYS_WAIT4 => sys_wait4(frame, memory, process.pid()),
        SYS_PRLIMIT64 => SyscallOutcome::Return(sys_prlimit64_process(frame, memory, process)),
        SYS_NAME_TO_HANDLE_AT => SyscallOutcome::Return(sys_name_to_handle_at(frame, memory, vfs)),
        SYS_OPEN_BY_HANDLE_AT => SyscallOutcome::Return(sys_open_by_handle_at(
            frame,
            memory,
            vfs,
            process.pid(),
            process_open_file_limit(process),
        )),
        SYS_SYNCFS => SyscallOutcome::Return(sys_syncfs(frame, vfs)),
        SYS_CLOCK_GETTIME => {
            SyscallOutcome::Return(sys_clock_gettime(frame, memory, process.pid()))
        }
        SYS_CLOCK_GETRES => SyscallOutcome::Return(sys_clock_getres(frame, memory)),
        SYS_CLOCK_NANOSLEEP => sys_clock_nanosleep(frame, memory, process.pid()),
        SYS_ADJTIMEX => SyscallOutcome::Return(sys_adjtimex(frame, memory, process.pid())),
        SYS_CLOCK_ADJTIME => {
            SyscallOutcome::Return(sys_clock_adjtime(frame, memory, process.pid()))
        }
        SYS_SYSLOG => SyscallOutcome::Return(sys_syslog(frame, memory, process.pid().value())),
        SYS_GETRANDOM => SyscallOutcome::Return(sys_getrandom(frame, memory)),
        SYS_MEMFD_CREATE => SyscallOutcome::Return(sys_memfd_create(
            frame,
            memory,
            vfs,
            process_open_file_limit(process),
        )),
        SYS_MEMBARRIER => SyscallOutcome::Return(sys_membarrier(frame)),
        SYS_COPY_FILE_RANGE => SyscallOutcome::Return(sys_copy_file_range(
            frame,
            memory,
            vfs,
            process_file_size_limit(process),
        )),
        SYS_PIDFD_SEND_SIGNAL => sys_pidfd_send_signal(frame, memory, vfs, process.pid()),
        SYS_PIDFD_GETFD => SyscallOutcome::Return(sys_pidfd_getfd(
            frame,
            vfs,
            process.pid(),
            process_open_file_limit(process),
        )),
        SYS_KILL => sys_kill_process(frame, memory, process),
        SYS_TKILL => sys_tkill_process(frame, memory, process),
        SYS_TGKILL => sys_tgkill_process(frame, memory, process),
        SYS_GETTIMEOFDAY => SyscallOutcome::Return(sys_gettimeofday(frame, memory)),
        SYS_SET_TIMEOFDAY => SyscallOutcome::Return(sys_settimeofday(frame, memory, process.pid())),
        SYS_TIMES => SyscallOutcome::Return(sys_times(frame, memory, process.pid())),
        SYS_NANOSLEEP => sys_nanosleep(frame, memory, process.pid()),
        SYS_GETITIMER => SyscallOutcome::Return(sys_getitimer(frame, memory, process.pid())),
        SYS_SETITIMER => SyscallOutcome::Return(sys_setitimer(frame, memory, process.pid())),
        SYS_SCHED_SETPARAM => {
            SyscallOutcome::Return(sys_sched_setparam(frame, memory, process.pid()))
        }
        SYS_SCHED_SETSCHEDULER => {
            SyscallOutcome::Return(sys_sched_setscheduler(frame, memory, process.pid()))
        }
        SYS_SCHED_GETSCHEDULER => {
            SyscallOutcome::Return(sys_sched_getscheduler(frame, process.pid()))
        }
        SYS_SCHED_GETPARAM => {
            SyscallOutcome::Return(sys_sched_getparam(frame, memory, process.pid()))
        }
        SYS_SCHED_SETAFFINITY => {
            SyscallOutcome::Return(sys_sched_setaffinity(frame, memory, process.pid()))
        }
        SYS_SCHED_GETAFFINITY => {
            SyscallOutcome::Return(sys_sched_getaffinity(frame, memory, process.pid()))
        }
        SYS_SCHED_YIELD => sys_sched_yield(process.pid()),
        SYS_SCHED_GET_PRIORITY_MAX => {
            SyscallOutcome::Return(sys_sched_get_priority_limit(frame, true))
        }
        SYS_SCHED_GET_PRIORITY_MIN => {
            SyscallOutcome::Return(sys_sched_get_priority_limit(frame, false))
        }
        SYS_SCHED_RR_GET_INTERVAL => {
            SyscallOutcome::Return(sys_sched_rr_get_interval(frame, memory, process.pid()))
        }
        SYS_SCHED_SETATTR => {
            SyscallOutcome::Return(sys_sched_setattr(frame, memory, process.pid()))
        }
        SYS_SCHED_GETATTR => {
            SyscallOutcome::Return(sys_sched_getattr(frame, memory, process.pid()))
        }
        SYS_GETCPU => SyscallOutcome::Return(sys_getcpu(frame, memory)),
        SYS_UNAME => SyscallOutcome::Return(sys_uname(frame, memory)),
        SYS_GETCWD => SyscallOutcome::Return(sys_getcwd(frame, memory, vfs)),
        SYS_SIGALTSTACK => SyscallOutcome::Return(sys_sigaltstack_process(frame, memory, process)),
        SYS_RT_SIGSUSPEND => sys_rt_sigsuspend_process(frame, memory, process),
        SYS_RT_SIGACTION => {
            SyscallOutcome::Return(sys_rt_sigaction_process(frame, memory, process))
        }
        SYS_RT_SIGPROCMASK => {
            SyscallOutcome::Return(sys_rt_sigprocmask_process(frame, memory, process))
        }
        SYS_RT_SIGPENDING => {
            SyscallOutcome::Return(sys_rt_sigpending_process(frame, memory, process))
        }
        SYS_RT_SIGTIMEDWAIT => sys_rt_sigtimedwait_process(frame, memory, process),
        SYS_RT_SIGRETURN => SyscallOutcome::SignalReturn,
        SYS_NEWFSTATAT => SyscallOutcome::Return(sys_newfstatat(frame, memory, vfs)),
        SYS_STATX => SyscallOutcome::Return(sys_statx(frame, memory, vfs)),
        SYS_RENAMEAT2 => SyscallOutcome::Return(sys_renameat(frame, memory, vfs, frame.arg(4))),
        SYS_SET_MEMPOLICY_HOME_NODE => SyscallOutcome::Return(sys_set_mempolicy_home_node(frame)),
        _ => SyscallOutcome::Return(SyscallError::Unsupported.errno()),
    };
    let outcome = activate_temporary_signal_mask(outcome, process);
    record_syscall_outcome(trace, &outcome);
    outcome
}

// 根据调用号、事件类型或资源状态分派 single。
pub fn dispatch_single(frame: SyscallFrame) -> SyscallOutcome {
    let memory = NoUserMemory;
    dispatch_single_with_memory(frame, &memory)
}

// 根据调用号、事件类型或资源状态分派 single with memory。
pub fn dispatch_single_with_memory<
    R: UserMemoryReader + UserMemoryWriter + UserMemoryMapper + ProcessMemoryAccess,
>(
    frame: SyscallFrame,
    memory: &R,
) -> SyscallOutcome {
    let vfs = NoSyscallVfs;
    dispatch_single_with_runtime(frame, memory, &vfs)
}

// 根据调用号、事件类型或资源状态分派 single with runtime。
pub fn dispatch_single_with_runtime<
    R: UserMemoryReader + UserMemoryWriter + UserMemoryMapper + ProcessMemoryAccess,
    V: SyscallVfs,
>(
    frame: SyscallFrame,
    memory: &R,
    vfs: &V,
) -> SyscallOutcome {
    let trace = record_syscall(frame);
    let outcome = match frame.number() {
        SYS_IO_SETUP => SyscallOutcome::Return(sys_io_setup(frame, memory)),
        SYS_IO_DESTROY => SyscallOutcome::Return(sys_io_destroy(frame)),
        SYS_IO_SUBMIT => {
            SyscallOutcome::Return(sys_io_submit(frame, memory, vfs, single_file_size_limit()))
        }
        SYS_IO_CANCEL => SyscallOutcome::Return(sys_io_cancel(frame, memory)),
        SYS_IO_GETEVENTS => SyscallOutcome::Return(sys_io_getevents(frame, memory)),
        SYS_IO_PGETEVENTS => SyscallOutcome::Return(sys_io_pgetevents(frame, memory)),
        SYS_SETXATTR => SyscallOutcome::Return(sys_setxattr(frame, memory, vfs, true)),
        SYS_LSETXATTR => SyscallOutcome::Return(sys_setxattr(frame, memory, vfs, false)),
        SYS_FSETXATTR => SyscallOutcome::Return(sys_fsetxattr(frame, memory, vfs)),
        SYS_GETXATTR => SyscallOutcome::Return(sys_getxattr(frame, memory, vfs, true)),
        SYS_LGETXATTR => SyscallOutcome::Return(sys_getxattr(frame, memory, vfs, false)),
        SYS_FGETXATTR => SyscallOutcome::Return(sys_fgetxattr(frame, memory, vfs)),
        SYS_LISTXATTR => SyscallOutcome::Return(sys_listxattr(frame, memory, vfs, true)),
        SYS_LLISTXATTR => SyscallOutcome::Return(sys_listxattr(frame, memory, vfs, false)),
        SYS_FLISTXATTR => SyscallOutcome::Return(sys_flistxattr(frame, memory, vfs)),
        SYS_REMOVEXATTR => SyscallOutcome::Return(sys_removexattr(frame, memory, vfs, true)),
        SYS_LREMOVEXATTR => SyscallOutcome::Return(sys_removexattr(frame, memory, vfs, false)),
        SYS_FREMOVEXATTR => SyscallOutcome::Return(sys_fremovexattr(frame, memory, vfs)),
        SYS_EVENTFD2 => SyscallOutcome::Return(sys_eventfd2(frame, vfs, single_open_file_limit())),
        SYS_EPOLL_CREATE1 => {
            SyscallOutcome::Return(sys_epoll_create1(frame, vfs, single_open_file_limit()))
        }
        SYS_EPOLL_CTL => SyscallOutcome::Return(sys_epoll_ctl(frame, memory, vfs)),
        SYS_EPOLL_PWAIT => sys_epoll_pwait(frame, memory, vfs, single_pid(), single_signal_mask()),
        SYS_SIGNALFD4 => {
            SyscallOutcome::Return(sys_signalfd4(frame, memory, vfs, single_open_file_limit()))
        }
        SYS_GETPID => SyscallOutcome::Return(sys_single_getpid()),
        SYS_GETPPID => SyscallOutcome::Return(sys_single_getppid()),
        SYS_GETTID => SyscallOutcome::Return(single_pid().value() as isize),
        SYS_SETPGID => SyscallOutcome::Return(sys_setpgid(frame, single_pid())),
        SYS_GETPGID => SyscallOutcome::Return(sys_getpgid(frame, single_pid())),
        SYS_GETSID => SyscallOutcome::Return(sys_getsid(frame, single_pid())),
        SYS_SETSID => SyscallOutcome::Return(sys_setsid(single_pid())),
        SYS_UMASK => SyscallOutcome::Return(sys_umask(frame)),
        SYS_SETPRIORITY => SyscallOutcome::Return(sys_setpriority(frame, single_pid())),
        SYS_GETPRIORITY => SyscallOutcome::Return(sys_getpriority(frame, single_pid())),
        SYS_GETGROUPS => SyscallOutcome::Return(sys_getgroups(frame, memory)),
        SYS_SETGROUPS => SyscallOutcome::Return(sys_setgroups(frame, memory, single_pid())),
        SYS_SETHOSTNAME => SyscallOutcome::Return(sys_sethostname(frame, memory)),
        SYS_SETDOMAINNAME => SyscallOutcome::Return(sys_setdomainname(frame, memory)),
        SYS_GETRLIMIT => SyscallOutcome::Return(sys_getrlimit_single(frame, memory)),
        SYS_SETRLIMIT => SyscallOutcome::Return(sys_setrlimit_single(frame, memory)),
        SYS_GETRUSAGE => SyscallOutcome::Return(sys_getrusage(frame, memory, single_pid())),
        SYS_SYSINFO => SyscallOutcome::Return(sys_sysinfo(frame, memory)),
        SYS_PRCTL => SyscallOutcome::Return(sys_prctl_single(frame, memory)),
        SYS_PERSONALITY => SyscallOutcome::Return(sys_personality_single(frame)),
        SYS_MQ_OPEN => SyscallOutcome::Return(sys_mq_open(
            frame,
            memory,
            vfs,
            single_pid(),
            single_open_file_limit(),
        )),
        SYS_MQ_UNLINK => SyscallOutcome::Return(sys_mq_unlink(frame, memory, vfs)),
        SYS_MQ_TIMEDSEND => sys_mq_timedsend(frame, memory, vfs, single_pid()),
        SYS_MQ_TIMEDRECEIVE => sys_mq_timedreceive(frame, memory, vfs, single_pid()),
        SYS_MQ_NOTIFY => SyscallOutcome::Return(sys_mq_notify(frame, memory, vfs, single_pid())),
        SYS_MQ_GETSETATTR => SyscallOutcome::Return(sys_mq_getsetattr(frame, memory, vfs)),
        SYS_MSGGET => SyscallOutcome::Return(sys_msgget(frame)),
        SYS_MSGCTL => SyscallOutcome::Return(sys_msgctl(frame, memory)),
        SYS_MSGSND => sys_msgsnd(frame, memory, single_pid()),
        SYS_MSGRCV => sys_msgrcv(frame, memory, single_pid()),
        SYS_SEMGET => SyscallOutcome::Return(sys_semget(frame, single_pid())),
        SYS_SEMCTL => SyscallOutcome::Return(sys_semctl(frame, memory, single_pid())),
        SYS_SEMTIMEDOP => sys_semtimedop(frame, memory, single_pid()),
        SYS_SEMOP => sys_semop(frame, memory, single_pid()),
        SYS_SOCKET => SyscallOutcome::Return(sys_socket(frame, vfs, single_open_file_limit())),
        SYS_SOCKETPAIR => {
            SyscallOutcome::Return(sys_socketpair(frame, memory, vfs, single_open_file_limit()))
        }
        SYS_BIND => SyscallOutcome::Return(sys_bind(frame, memory, vfs)),
        SYS_LISTEN => SyscallOutcome::Return(sys_listen(frame, vfs)),
        SYS_ACCEPT => sys_accept(
            frame,
            memory,
            vfs,
            0,
            single_open_file_limit(),
            single_pid(),
        ),
        SYS_ACCEPT4 => sys_accept(
            frame,
            memory,
            vfs,
            frame.arg(3),
            single_open_file_limit(),
            single_pid(),
        ),
        SYS_CONNECT => SyscallOutcome::Return(sys_connect(frame, memory, vfs)),
        SYS_GETSOCKNAME => SyscallOutcome::Return(sys_getsockname(frame, memory, vfs)),
        SYS_GETPEERNAME => SyscallOutcome::Return(sys_getpeername(frame, memory, vfs)),
        SYS_SENDTO => sys_sendto(frame, memory, vfs, single_pid()),
        SYS_RECVFROM => sys_recvfrom(frame, memory, vfs, single_pid()),
        SYS_SETSOCKOPT => SyscallOutcome::Return(sys_setsockopt(frame, memory, vfs)),
        SYS_GETSOCKOPT => SyscallOutcome::Return(sys_getsockopt(frame, memory, vfs)),
        SYS_SHUTDOWN => SyscallOutcome::Return(sys_shutdown(frame, vfs)),
        SYS_SENDMSG => sys_sendmsg(frame, memory, vfs, single_pid()),
        SYS_RECVMSG => sys_recvmsg(frame, memory, vfs, single_pid()),
        SYS_RECVMMSG => sys_recvmmsg(frame, memory, vfs, single_pid()),
        SYS_SENDMMSG => sys_sendmmsg(frame, memory, vfs, single_pid()),
        SYS_GETUID => SyscallOutcome::Return(sys_getuid(single_pid())),
        SYS_GETEUID => SyscallOutcome::Return(sys_geteuid(single_pid())),
        SYS_GETGID => SyscallOutcome::Return(sys_getgid(single_pid())),
        SYS_GETEGID => SyscallOutcome::Return(sys_getegid(single_pid())),
        SYS_SETREGID => SyscallOutcome::Return(sys_setregid(frame, single_pid())),
        SYS_SETGID => SyscallOutcome::Return(sys_setgid(frame, single_pid())),
        SYS_SETREUID => SyscallOutcome::Return(sys_setreuid(frame, single_pid())),
        SYS_SETUID => SyscallOutcome::Return(sys_setuid(frame, single_pid())),
        SYS_SETRESUID => SyscallOutcome::Return(sys_setresuid(frame, single_pid())),
        SYS_GETRESUID => SyscallOutcome::Return(sys_getresuid(frame, memory, single_pid())),
        SYS_SETRESGID => SyscallOutcome::Return(sys_setresgid(frame, single_pid())),
        SYS_GETRESGID => SyscallOutcome::Return(sys_getresgid(frame, memory, single_pid())),
        SYS_SETFSUID => SyscallOutcome::Return(sys_setfsuid(frame, single_pid())),
        SYS_SETFSGID => SyscallOutcome::Return(sys_setfsgid(frame, single_pid())),
        SYS_SET_TID_ADDRESS => {
            single_set_tid_address(frame.arg(0));
            SyscallOutcome::Return(single_pid().value() as isize)
        }
        SYS_SET_ROBUST_LIST => SyscallOutcome::Return(sys_set_robust_list_single(frame)),
        SYS_GET_ROBUST_LIST => SyscallOutcome::Return(sys_get_robust_list_single(frame, memory)),
        SYS_RSEQ => SyscallOutcome::Return(sys_rseq_single(frame, memory)),
        SYS_FUTEX => sys_futex(frame, memory, single_pid()),
        SYS_DUP => SyscallOutcome::Return(sys_dup(frame, vfs, single_open_file_limit())),
        SYS_DUP3 => SyscallOutcome::Return(sys_dup3(frame, vfs, single_open_file_limit())),
        SYS_FCNTL => sys_fcntl(frame, memory, vfs, single_open_file_limit(), single_pid()),
        SYS_INOTIFY_INIT1 => {
            SyscallOutcome::Return(sys_inotify_init1(frame, vfs, single_open_file_limit()))
        }
        SYS_PIDFD_OPEN => {
            SyscallOutcome::Return(sys_pidfd_open(frame, vfs, single_open_file_limit()))
        }
        SYS_INOTIFY_ADD_WATCH => SyscallOutcome::Return(sys_inotify_add_watch(frame, memory, vfs)),
        SYS_INOTIFY_RM_WATCH => SyscallOutcome::Return(sys_inotify_rm_watch(frame, vfs)),
        SYS_IOCTL => SyscallOutcome::Return(sys_ioctl(frame, memory, vfs)),
        SYS_IOPRIO_SET => SyscallOutcome::Return(sys_ioprio_set(frame, single_pid())),
        SYS_IOPRIO_GET => SyscallOutcome::Return(sys_ioprio_get(frame, single_pid())),
        SYS_FLOCK => sys_flock(frame, vfs, single_pid()),
        SYS_ADD_KEY => SyscallOutcome::Return(sys_add_key(frame, memory)),
        SYS_REQUEST_KEY => SyscallOutcome::Return(sys_request_key(frame, memory)),
        SYS_KEYCTL => SyscallOutcome::Return(sys_keyctl(frame, memory)),
        SYS_CAPGET => SyscallOutcome::Return(sys_capget(frame, memory, single_pid())),
        SYS_CAPSET => SyscallOutcome::Return(sys_capset(frame, memory, single_pid())),
        SYS_EXIT => {
            record_exit_code(frame.arg(0));
            cleanup_single_exit_futexes(memory);
            let state = ExitState::new(single_pid(), ExitCode::new(frame.arg(0) as i32));
            single_record_exit(state);
            SyscallOutcome::Exit(state)
        }
        SYS_EXIT_GROUP => {
            record_exit_code(frame.arg(0));
            cleanup_single_exit_futexes(memory);
            let state = ExitState::new(single_pid(), ExitCode::new(frame.arg(0) as i32));
            single_record_exit_group(state);
            SyscallOutcome::Exit(state)
        }
        SYS_WAITID => sys_waitid(frame, memory, vfs, single_pid()),
        SYS_WRITE => sys_write(
            frame,
            memory,
            vfs,
            single_pid(),
            single_file_size_limit(),
            None,
        ),
        SYS_READV => sys_readv(frame, memory, vfs, single_pid()),
        SYS_WRITEV => sys_writev(
            frame,
            memory,
            vfs,
            single_pid(),
            single_file_size_limit(),
            None,
        ),
        SYS_PREAD64 => SyscallOutcome::Return(sys_pread64(frame, memory, vfs)),
        SYS_PWRITE64 => {
            SyscallOutcome::Return(sys_pwrite64(frame, memory, vfs, single_file_size_limit()))
        }
        SYS_PREADV => SyscallOutcome::Return(sys_preadv(frame, memory, vfs, frame.arg(3), 0)),
        SYS_PREADV2 => SyscallOutcome::Return(sys_preadv2(frame, memory, vfs)),
        SYS_PWRITEV => SyscallOutcome::Return(sys_pwritev(
            frame,
            memory,
            vfs,
            frame.arg(3),
            0,
            single_file_size_limit(),
        )),
        SYS_PWRITEV2 => {
            SyscallOutcome::Return(sys_pwritev2(frame, memory, vfs, single_file_size_limit()))
        }
        SYS_SENDFILE => sys_sendfile(frame, memory, vfs, single_file_size_limit(), None),
        SYS_VMSPLICE => sys_vmsplice(frame, memory, vfs, single_pid(), None),
        SYS_SPLICE => sys_splice(
            frame,
            memory,
            vfs,
            single_pid(),
            single_file_size_limit(),
            None,
        ),
        SYS_TEE => sys_tee(frame, memory, vfs, single_pid(), None),
        SYS_READ => sys_read(frame, memory, vfs, single_pid()),
        SYS_OPENAT => {
            SyscallOutcome::Return(sys_openat(frame, memory, vfs, single_open_file_limit()))
        }
        SYS_OPENAT2 => {
            SyscallOutcome::Return(sys_openat2(frame, memory, vfs, single_open_file_limit()))
        }
        SYS_CHDIR => SyscallOutcome::Return(sys_chdir(frame, memory, vfs)),
        SYS_FCHDIR => SyscallOutcome::Return(sys_fchdir(frame, vfs)),
        SYS_CHROOT => SyscallOutcome::Return(sys_chroot(frame, memory, vfs, single_pid())),
        SYS_FCHMOD => SyscallOutcome::Return(sys_fchmod(frame, vfs, single_pid())),
        SYS_FCHMODAT => SyscallOutcome::Return(sys_fchmodat(frame, memory, vfs, single_pid())),
        SYS_FCHMODAT2 => SyscallOutcome::Return(sys_fchmodat2(frame, memory, vfs, single_pid())),
        SYS_FCHOWNAT => SyscallOutcome::Return(sys_fchownat(frame, memory, vfs, single_pid())),
        SYS_FCHOWN => SyscallOutcome::Return(sys_fchown(frame, vfs, single_pid())),
        SYS_MKDIRAT => SyscallOutcome::Return(sys_mkdirat(frame, memory, vfs)),
        SYS_UNLINKAT => SyscallOutcome::Return(sys_unlinkat(frame, memory, vfs)),
        SYS_SYMLINKAT => SyscallOutcome::Return(sys_symlinkat(frame, memory, vfs)),
        SYS_LINKAT => SyscallOutcome::Return(sys_linkat(frame, memory, vfs)),
        SYS_RENAMEAT => SyscallOutcome::Return(sys_renameat(frame, memory, vfs, 0)),
        SYS_UMOUNT2 => SyscallOutcome::Return(sys_umount2(frame, memory, vfs)),
        SYS_MOUNT => SyscallOutcome::Return(sys_mount(frame, memory, vfs)),
        SYS_STATFS => SyscallOutcome::Return(sys_statfs(frame, memory, vfs)),
        SYS_FSTATFS => SyscallOutcome::Return(sys_fstatfs(frame, memory, vfs)),
        SYS_TRUNCATE => {
            SyscallOutcome::Return(sys_truncate(frame, memory, vfs, single_file_size_limit()))
        }
        SYS_FTRUNCATE => {
            SyscallOutcome::Return(sys_ftruncate(frame, vfs, single_file_size_limit()))
        }
        SYS_FALLOCATE => {
            SyscallOutcome::Return(sys_fallocate(frame, vfs, single_file_size_limit()))
        }
        SYS_MKNODAT => SyscallOutcome::Return(sys_mknodat(frame, memory, vfs)),
        SYS_FACCESSAT => SyscallOutcome::Return(sys_faccessat(frame, memory, vfs, single_pid())),
        SYS_FACCESSAT2 => SyscallOutcome::Return(sys_faccessat2(frame, memory, vfs, single_pid())),
        SYS_PIPE2 => {
            SyscallOutcome::Return(sys_pipe2(frame, memory, vfs, single_open_file_limit()))
        }
        SYS_GETDENTS64 => SyscallOutcome::Return(sys_getdents64(frame, memory, vfs)),
        SYS_CLOSE => SyscallOutcome::Return(sys_close(frame, vfs)),
        SYS_CLOSE_RANGE => SyscallOutcome::Return(sys_close_range(frame, vfs)),
        SYS_FSTAT => SyscallOutcome::Return(sys_fstat(frame, memory, vfs)),
        SYS_SYNC => SyscallOutcome::Return(sys_sync(vfs)),
        SYS_FSYNC | SYS_FDATASYNC => SyscallOutcome::Return(sys_fsync(frame, vfs)),
        SYS_SYNC_FILE_RANGE => SyscallOutcome::Return(sys_sync_file_range(frame, vfs)),
        SYS_TIMERFD_CREATE => {
            SyscallOutcome::Return(sys_timerfd_create(frame, vfs, single_open_file_limit()))
        }
        SYS_TIMERFD_SETTIME => SyscallOutcome::Return(sys_timerfd_settime(frame, memory, vfs)),
        SYS_TIMERFD_GETTIME => SyscallOutcome::Return(sys_timerfd_gettime(frame, memory, vfs)),
        SYS_READLINKAT => SyscallOutcome::Return(sys_readlinkat(frame, memory, vfs)),
        SYS_UTIMENSAT => SyscallOutcome::Return(sys_utimensat(frame, memory, vfs)),
        SYS_LSEEK => SyscallOutcome::Return(sys_lseek(frame, vfs)),
        SYS_PSELECT6 => sys_pselect6(frame, memory, vfs, single_pid(), single_signal_mask()),
        SYS_PPOLL => sys_ppoll(frame, memory, vfs, single_pid(), single_signal_mask()),
        SYS_EPOLL_PWAIT2 => {
            sys_epoll_pwait2(frame, memory, vfs, single_pid(), single_signal_mask())
        }
        SYS_BRK => SyscallOutcome::Return(sys_brk(
            frame,
            memory,
            single_address_space_limit(),
            single_data_size_limit(),
        )),
        SYS_MMAP => {
            SyscallOutcome::Return(sys_mmap(frame, memory, vfs, single_address_space_limit()))
        }
        SYS_MUNMAP => SyscallOutcome::Return(sys_munmap(frame, memory, vfs)),
        SYS_MREMAP => {
            SyscallOutcome::Return(sys_mremap(frame, memory, single_address_space_limit()))
        }
        SYS_MPROTECT => SyscallOutcome::Return(sys_mprotect(frame, memory)),
        SYS_MSYNC => SyscallOutcome::Return(sys_msync(frame, memory, vfs)),
        SYS_READAHEAD => SyscallOutcome::Return(sys_readahead(frame, vfs)),
        SYS_MLOCK => SyscallOutcome::Return(sys_mlock(frame, single_memory_lock_limit())),
        SYS_MLOCK2 => SyscallOutcome::Return(sys_mlock2(frame, single_memory_lock_limit())),
        SYS_MUNLOCK => SyscallOutcome::Return(sys_munlock(frame)),
        SYS_MLOCKALL => SyscallOutcome::Return(sys_mlockall(frame, single_memory_lock_limit())),
        SYS_MUNLOCKALL => SyscallOutcome::Return(0),
        SYS_MINCORE => SyscallOutcome::Return(sys_mincore(frame, memory)),
        SYS_MADVISE => SyscallOutcome::Return(sys_madvise(frame, memory)),
        SYS_MBIND => SyscallOutcome::Return(sys_mbind(frame, memory)),
        SYS_GET_MEMPOLICY => SyscallOutcome::Return(sys_get_mempolicy_single(frame, memory)),
        SYS_SET_MEMPOLICY => SyscallOutcome::Return(sys_set_mempolicy_single(frame, memory)),
        SYS_MIGRATE_PAGES => SyscallOutcome::Return(sys_migrate_pages(frame, memory, single_pid())),
        SYS_MOVE_PAGES => SyscallOutcome::Return(sys_move_pages(frame, memory, single_pid())),
        SYS_PROCESS_VM_READV => {
            SyscallOutcome::Return(sys_process_vm_readv(frame, memory, single_pid()))
        }
        SYS_PROCESS_VM_WRITEV => {
            SyscallOutcome::Return(sys_process_vm_writev(frame, memory, single_pid()))
        }
        SYS_KCMP => SyscallOutcome::Return(sys_kcmp(frame, vfs, single_pid())),
        SYS_FADVISE64 => SyscallOutcome::Return(sys_fadvise64(frame, vfs)),
        SYS_CLONE => sys_clone(frame, single_process_count_limit()),
        SYS_CLONE3 => sys_clone3(
            frame,
            memory,
            vfs,
            single_process_count_limit(),
            single_open_file_limit(),
        ),
        SYS_EXECVE => sys_execve(frame, memory),
        SYS_EXECVEAT => sys_execveat(frame, memory),
        SYS_WAIT4 => sys_wait4(frame, memory, single_pid()),
        SYS_PRLIMIT64 => SyscallOutcome::Return(sys_prlimit64_single(frame, memory, single_pid())),
        SYS_NAME_TO_HANDLE_AT => SyscallOutcome::Return(sys_name_to_handle_at(frame, memory, vfs)),
        SYS_OPEN_BY_HANDLE_AT => SyscallOutcome::Return(sys_open_by_handle_at(
            frame,
            memory,
            vfs,
            single_pid(),
            single_open_file_limit(),
        )),
        SYS_SYNCFS => SyscallOutcome::Return(sys_syncfs(frame, vfs)),
        SYS_CLOCK_GETTIME => SyscallOutcome::Return(sys_clock_gettime(frame, memory, single_pid())),
        SYS_CLOCK_GETRES => SyscallOutcome::Return(sys_clock_getres(frame, memory)),
        SYS_CLOCK_NANOSLEEP => sys_clock_nanosleep(frame, memory, single_pid()),
        SYS_ADJTIMEX => SyscallOutcome::Return(sys_adjtimex(frame, memory, single_pid())),
        SYS_CLOCK_ADJTIME => SyscallOutcome::Return(sys_clock_adjtime(frame, memory, single_pid())),
        SYS_SYSLOG => SyscallOutcome::Return(sys_syslog(frame, memory, single_pid().value())),
        SYS_GETRANDOM => SyscallOutcome::Return(sys_getrandom(frame, memory)),
        SYS_MEMFD_CREATE => SyscallOutcome::Return(sys_memfd_create(
            frame,
            memory,
            vfs,
            single_open_file_limit(),
        )),
        SYS_MEMBARRIER => SyscallOutcome::Return(sys_membarrier(frame)),
        SYS_COPY_FILE_RANGE => SyscallOutcome::Return(sys_copy_file_range(
            frame,
            memory,
            vfs,
            single_file_size_limit(),
        )),
        SYS_PIDFD_SEND_SIGNAL => sys_pidfd_send_signal(frame, memory, vfs, single_pid()),
        SYS_PIDFD_GETFD => SyscallOutcome::Return(sys_pidfd_getfd(
            frame,
            vfs,
            single_pid(),
            single_open_file_limit(),
        )),
        SYS_KILL => sys_kill_single(frame, memory),
        SYS_TKILL => sys_tkill_single(frame, memory),
        SYS_TGKILL => sys_tgkill_single(frame, memory),
        SYS_GETTIMEOFDAY => SyscallOutcome::Return(sys_gettimeofday(frame, memory)),
        SYS_SET_TIMEOFDAY => SyscallOutcome::Return(sys_settimeofday(frame, memory, single_pid())),
        SYS_TIMES => SyscallOutcome::Return(sys_times(frame, memory, single_pid())),
        SYS_NANOSLEEP => sys_nanosleep(frame, memory, single_pid()),
        SYS_GETITIMER => SyscallOutcome::Return(sys_getitimer(frame, memory, single_pid())),
        SYS_SETITIMER => SyscallOutcome::Return(sys_setitimer(frame, memory, single_pid())),
        SYS_SCHED_SETPARAM => {
            SyscallOutcome::Return(sys_sched_setparam(frame, memory, single_pid()))
        }
        SYS_SCHED_SETSCHEDULER => {
            SyscallOutcome::Return(sys_sched_setscheduler(frame, memory, single_pid()))
        }
        SYS_SCHED_GETSCHEDULER => {
            SyscallOutcome::Return(sys_sched_getscheduler(frame, single_pid()))
        }
        SYS_SCHED_GETPARAM => {
            SyscallOutcome::Return(sys_sched_getparam(frame, memory, single_pid()))
        }
        SYS_SCHED_SETAFFINITY => {
            SyscallOutcome::Return(sys_sched_setaffinity(frame, memory, single_pid()))
        }
        SYS_SCHED_GETAFFINITY => {
            SyscallOutcome::Return(sys_sched_getaffinity(frame, memory, single_pid()))
        }
        SYS_SCHED_YIELD => sys_sched_yield(single_pid()),
        SYS_SCHED_GET_PRIORITY_MAX => {
            SyscallOutcome::Return(sys_sched_get_priority_limit(frame, true))
        }
        SYS_SCHED_GET_PRIORITY_MIN => {
            SyscallOutcome::Return(sys_sched_get_priority_limit(frame, false))
        }
        SYS_SCHED_RR_GET_INTERVAL => {
            SyscallOutcome::Return(sys_sched_rr_get_interval(frame, memory, single_pid()))
        }
        SYS_SCHED_SETATTR => SyscallOutcome::Return(sys_sched_setattr(frame, memory, single_pid())),
        SYS_SCHED_GETATTR => SyscallOutcome::Return(sys_sched_getattr(frame, memory, single_pid())),
        SYS_GETCPU => SyscallOutcome::Return(sys_getcpu(frame, memory)),
        SYS_UNAME => SyscallOutcome::Return(sys_uname(frame, memory)),
        SYS_GETCWD => SyscallOutcome::Return(sys_getcwd(frame, memory, vfs)),
        SYS_SIGALTSTACK => SyscallOutcome::Return(sys_sigaltstack_single(frame, memory)),
        SYS_RT_SIGSUSPEND => sys_rt_sigsuspend_single(frame, memory),
        SYS_RT_SIGACTION => SyscallOutcome::Return(sys_rt_sigaction_single(frame, memory)),
        SYS_RT_SIGPROCMASK => SyscallOutcome::Return(sys_rt_sigprocmask_single(frame, memory)),
        SYS_RT_SIGPENDING => SyscallOutcome::Return(sys_rt_sigpending_single(frame, memory)),
        SYS_RT_SIGTIMEDWAIT => sys_rt_sigtimedwait_single(frame, memory),
        SYS_RT_SIGRETURN => SyscallOutcome::SignalReturn,
        SYS_NEWFSTATAT => SyscallOutcome::Return(sys_newfstatat(frame, memory, vfs)),
        SYS_STATX => SyscallOutcome::Return(sys_statx(frame, memory, vfs)),
        SYS_RENAMEAT2 => SyscallOutcome::Return(sys_renameat(frame, memory, vfs, frame.arg(4))),
        SYS_SET_MEMPOLICY_HOME_NODE => SyscallOutcome::Return(sys_set_mempolicy_home_node(frame)),
        _ => SyscallOutcome::Return(SyscallError::Unsupported.errno()),
    };
    let outcome = activate_temporary_signal_mask(outcome, &mut SingleSignalState);
    record_syscall_outcome(trace, &outcome);
    outcome
}
