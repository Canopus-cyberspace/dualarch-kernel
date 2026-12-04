//! Kernel orchestration for file-backed exec.

use core::sync::atomic::{AtomicUsize, Ordering};

use crate::arch::contract::boot::BOOT_INIT_ARG_MAX;
use crate::arch::contract::{
    Architecture, BootInitBlocker, BootInitPath, BoundaryMode, BspServices, UserEntryState,
    UserEntryTrapStackRequest, UserEntryTrapStackState, UserEntryUnsupported, UserMmuBlocker,
    UserMmuState, UserMmuUnsupported, BOOT_INIT_ARG_COUNT,
};
use crate::core::block::BlockIoError;
use crate::core::fs::{
    resolve_path, FileIdentity, MountedRootfs, VfsDirEntryKind, VfsError, VfsPath, VfsPathBuffer,
};
use crate::core::loader::{
    executable_interpreter, prepare_executable_image, AuxEntry, ExecutableAbi, LoaderBlocker,
};
use crate::core::mm::{MemoryFoundation, PAGE_SIZE};
use crate::core::scheduler as core_scheduler;
use crate::core::task::{
    credentials_for_process, single_enter_pid, single_pid, single_set_rseq_registration,
    single_set_user_memory_state_from_address_space, ExecCommitBlocker, PendingUserEntry, Process,
};
use crate::core::time::current_monotonic_micros;
use crate::kernel::exec_buffer::exec_scratch_buffer;
use crate::kernel::scheduler::UserTaskContextState;

// EXEC_STAGE 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
#[no_mangle]
static EXEC_STAGE: AtomicUsize = AtomicUsize::new(0);

// BOOT_INIT_EXEC_BLOCKER 保存跨调用共享的状态，访问时必须保持初始化顺序和并发语义清晰。
#[no_mangle]
static BOOT_INIT_EXEC_BLOCKER: AtomicUsize = AtomicUsize::new(0);

// 引入 discovery 子模块，将可执行文件发现逻辑从当前入口拆开。
mod discovery;

pub use discovery::drive_boot_discovered_exec;

// EM_RISCV 是 ELF e_machine 架构编号，用来拒绝不匹配当前目标的可执行文件。
const EM_RISCV: u16 = 243;
// EM_LOONGARCH 是 ELF e_machine 架构编号，用来拒绝不匹配当前目标的可执行文件。
const EM_LOONGARCH: u16 = 258;
// 启动环境变量数量，构造用户栈时用它计算 envp 空间。
const BOOT_INIT_ENV_COUNT: usize = 3;
// 启动进程默认 PATH 环境变量，让简化用户态可以在当前目录查找命令。
const BOOT_ENV_PATH: &[u8] = b"PATH=.";
// 启动进程默认工作目录环境变量，与根目录 cwd 保持一致。
const BOOT_ENV_PWD: &[u8] = b"PWD=/";
// 启动进程默认 shell 环境变量，供用户程序查询运行环境。
const BOOT_ENV_SHELL: &[u8] = b"SHELL=sh";
// 用户 mmap 区域起点，避开程序段、堆和用户栈的常用地址范围。
const USER_MMAP_BASE: usize = 0x1_0000_0000;
// AT_PAGESZ 是 ELF auxv 键，启动用户程序时写入用户栈。
const AT_PAGESZ: usize = 6;
// AT_UID 是 ELF auxv 键，启动用户程序时写入用户栈。
const AT_UID: usize = 11;
// AT_EUID 是 ELF auxv 键，启动用户程序时写入用户栈。
const AT_EUID: usize = 12;
// AT_GID 是 ELF auxv 键，启动用户程序时写入用户栈。
const AT_GID: usize = 13;
// AT_EGID 是 ELF auxv 键，启动用户程序时写入用户栈。
const AT_EGID: usize = 14;
// AT_CLKTCK 是 ELF auxv 键，启动用户程序时写入用户栈。
const AT_CLKTCK: usize = 17;
// AT_SECURE 是 ELF auxv 键，启动用户程序时写入用户栈。
const AT_SECURE: usize = 23;
// Linux 用户态时间 tick 频率，times 等接口按这个约定换算。
const LINUX_USER_HZ: usize = 100;
// 写入用户栈的 auxv 项数量，用来预先计算栈布局。
const EXEC_AUXV_COUNT: usize = 7;

// FileBackedExec 封装文件资源状态，让权限、偏移和底层对象生命周期一起维护。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileBackedExec {
    file: FileIdentity,
    bytes_read: usize,
    pending: PendingUserEntry,
}

// 集中实现 FileBackedExec 的方法，确保字段不变量只在类型内部被维护。
impl FileBackedExec {
    // 返回 file 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn file(self) -> FileIdentity {
        self.file
    }

    // 返回 bytes read 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn bytes_read(self) -> usize {
        self.bytes_read
    }

    // 返回 pending 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn pending(self) -> PendingUserEntry {
        self.pending
    }
}

// FileExecBlocker 列出exec 启动路径的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileExecBlocker {
    ExecCommit(ExecCommitBlocker),
    Loader(LoaderBlocker),
    Scheduler(core_scheduler::SchedulerError),
    TaskContext(UserTaskContextState),
    UserMmu(UserMmuBlocker),
    UserMmuNotApplied,
    UserMmuUnsupported(UserMmuUnsupported),
    UserMemoryState,
    Vfs(VfsError),
}

// BootInitExecBlocker 列出exec 启动路径的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootInitExecBlocker {
    BootInit(BootInitBlocker),
    DiscoveredInitMissing,
    FileExec(FileExecBlocker),
    PendingEntryMissing,
    Rootfs(VfsError),
    UserEntryReturned {
        file_exec: FileBackedExec,
        state: UserEntryState,
    },
    VfsPath(VfsError),
}

// 提交基于文件的 exec：读取可执行内容、准备用户入口，并把待运行状态交给调度路径。
pub fn commit_file_backed_exec(
    bsp: BspServices,
    memory: &mut MemoryFoundation,
    process: &mut Process,
    rootfs: &mut MountedRootfs,
    path: VfsPath<'_>,
    abi: ExecutableAbi,
    file_buffer: &mut [u8],
    argv: &[&[u8]],
    envp: &[&[u8]],
) -> Result<FileBackedExec, FileExecBlocker> {
    EXEC_STAGE.store(1, Ordering::Relaxed);
    let file = rootfs.open(path).map_err(FileExecBlocker::Vfs)?;
    EXEC_STAGE.store(2, Ordering::Relaxed);
    if !file.identity().is_regular() {
        return Err(FileExecBlocker::Vfs(VfsError::NotRegularFile));
    }
    if !file.identity().executable() {
        return Err(FileExecBlocker::Vfs(VfsError::NotExecutable));
    }
    let read = rootfs
        .read_all(&file, file_buffer)
        .map_err(FileExecBlocker::Vfs)?;
    let bytes = read.bytes();
    EXEC_STAGE.store(3, Ordering::Relaxed);
    let auxv = linux_exec_auxv_for_process(process);
    let load = prepare_executable_image(
        Some(&file_buffer[..bytes]),
        memory.kernel_globals(),
        abi,
        argv,
        envp,
        &auxv,
    )
    .map_err(FileExecBlocker::Loader)?;
    EXEC_STAGE.store(4, Ordering::Relaxed);

    let user_mmu = bsp.prepare_user_mmu(
        memory.frames_mut(),
        load.address_space_load(),
        BoundaryMode::ApplyUnsafe,
    );
    let address_space = match user_mmu {
        UserMmuState::Applied(address_space) => address_space,
        UserMmuState::Planned(_) | UserMmuState::Prepared(_) => {
            return Err(FileExecBlocker::UserMmuNotApplied);
        }
        UserMmuState::NotReady(blocker) => return Err(FileExecBlocker::UserMmu(blocker)),
        UserMmuState::Unsupported(blocker) => {
            return Err(FileExecBlocker::UserMmuUnsupported(blocker));
        }
    };

    EXEC_STAGE.store(5, Ordering::Relaxed);
    let image = load
        .complete(address_space)
        .map_err(FileExecBlocker::Loader)?;
    let pending = process
        .commit_exec(image)
        .map_err(FileExecBlocker::ExecCommit)?;
    ensure_boot_task_registered(process.pid())?;
    match crate::kernel::scheduler::prepare_pending_user_task_context(
        bsp,
        process.pid(),
        pending,
        BoundaryMode::ApplyUnsafe,
    ) {
        UserTaskContextState::Registered(_) => {}
        state => return Err(FileExecBlocker::TaskContext(state)),
    }
    single_set_rseq_registration(None);
    if !single_set_user_memory_state_from_address_space(
        process.heap_base(),
        process.program_break(),
        USER_MMAP_BASE,
        pending.address_space(),
    ) {
        return Err(FileExecBlocker::UserMemoryState);
    }
    EXEC_STAGE.store(6, Ordering::Relaxed);
    Ok(FileBackedExec {
        file: file.identity(),
        bytes_read: bytes,
        pending,
    })
}

// 确认 boot task registered 的前置条件已经满足，失败时保持现有状态不变。
fn ensure_boot_task_registered(pid: crate::core::task::Pid) -> Result<(), FileExecBlocker> {
    match core_scheduler::task_state(pid) {
        Ok(_) => Ok(()),
        Err(core_scheduler::SchedulerError::NotRegistered) => {
            core_scheduler::ensure_task_registered(pid, current_monotonic_micros())
                .map(|_| ())
                .map_err(FileExecBlocker::Scheduler)
        }
        Err(error) => Err(FileExecBlocker::Scheduler(error)),
    }
}

// linux_exec_auxv_for_process 是 exec 启动路径 的辅助函数，负责 linux exec auxv for process 相关的状态更新或结果计算。
fn linux_exec_auxv_for_process(process: &Process) -> [AuxEntry; EXEC_AUXV_COUNT] {
    let credentials = credentials_for_process((*process).pid().value());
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

// drive_boot_init_exec 是 exec 启动路径 的辅助函数，负责 drive boot init exec 相关的状态更新或结果计算。
pub fn drive_boot_init_exec(
    bsp: BspServices,
    memory: &mut MemoryFoundation,
    init_path: BootInitPath,
) -> Result<(), BootInitExecBlocker> {
    drive_boot_init_exec_with_root(bsp, memory, init_path, VfsPathBuffer::root())
}

// drive_boot_init_exec_with_root 是 exec 启动路径 的辅助函数，负责 drive boot init exec with root 相关的状态更新或结果计算。
fn drive_boot_init_exec_with_root(
    bsp: BspServices,
    memory: &mut MemoryFoundation,
    init_path: BootInitPath,
    runtime_root: VfsPathBuffer,
) -> Result<(), BootInitExecBlocker> {
    let mut rootfs = match MountedRootfs::mount_ext4(bsp.block_provider()) {
        Ok(rootfs) => rootfs,
        Err(error) => {
            record_boot_init_exec_blocker(boot_init_rootfs_blocker_code(error));
            return Err(BootInitExecBlocker::Rootfs(error));
        }
    };
    let path = match VfsPath::new(init_path.bytes()) {
        Ok(path) => path,
        Err(error) => {
            record_boot_init_exec_blocker(boot_init_vfs_path_blocker_code(error));
            return Err(BootInitExecBlocker::VfsPath(error));
        }
    };
    let mut process = Process::new(single_pid());
    let abi = executable_abi(bsp.snapshot().boot().architecture());
    let file_buffer = unsafe { boot_exec_buffer() };
    let (argv_storage, argv_len) = boot_argv(&init_path);
    let (envp_storage, envp_len) = boot_envp();
    let initial_cwd = boot_initial_cwd_for_root(&init_path, runtime_root);
    let file_exec = commit_file_backed_exec(
        bsp,
        memory,
        &mut process,
        &mut rootfs,
        path,
        abi,
        file_buffer,
        &argv_storage[..argv_len],
        &envp_storage[..envp_len],
    )
    .map_err(|blocker| {
        record_boot_init_exec_blocker(file_exec_blocker_code(blocker));
        BootInitExecBlocker::FileExec(blocker)
    })?;
    let pending = process
        .take_pending_entry()
        .map_err(|_| BootInitExecBlocker::PendingEntryMissing)?;
    EXEC_STAGE.store(7, Ordering::Relaxed);
    let initial_exec_path =
        VfsPathBuffer::from_absolute(init_path.bytes()).map_err(BootInitExecBlocker::VfsPath)?;
    crate::kernel::syscall_runtime::install_rootfs_with_root(
        bsp,
        memory,
        &mut rootfs,
        runtime_root,
        initial_cwd,
        initial_exec_path,
    );
    single_enter_pid(process.pid());
    let state = enter_initial_user_with_task_stack(bsp, process.pid(), pending);
    crate::kernel::syscall_runtime::clear_rootfs();
    Err(BootInitExecBlocker::UserEntryReturned { file_exec, state })
}

// enter_initial_user_with_task_stack 是 exec 启动路径 的辅助函数，负责 enter initial user with task stack 相关的状态更新或结果计算。
fn enter_initial_user_with_task_stack(
    bsp: BspServices,
    pid: crate::core::task::Pid,
    pending: PendingUserEntry,
) -> UserEntryState {
    let stack = match crate::kernel::scheduler::kernel_task_stack(pid) {
        Ok(stack) => stack,
        Err(_) => {
            return UserEntryState::Unsupported(UserEntryUnsupported::HardwareExecutionNotVerified);
        }
    };
    let request = match UserEntryTrapStackRequest::new(pending, stack.stack_end()) {
        Ok(request) => request,
        Err(_) => {
            return UserEntryState::Unsupported(UserEntryUnsupported::HardwareExecutionNotVerified);
        }
    };
    match bsp.enter_user_with_trap_stack(request, BoundaryMode::ApplyUnsafe) {
        UserEntryTrapStackState::Planned(request) => UserEntryState::Planned(request.pending()),
        UserEntryTrapStackState::Prepared(request) => UserEntryState::Prepared(request.pending()),
        UserEntryTrapStackState::Unsupported(unsupported) => {
            UserEntryState::Unsupported(unsupported)
        }
    }
}

// record_boot_init_blocker 是 exec 启动路径 的辅助函数，负责 record boot init blocker 相关的状态更新或结果计算。
fn record_boot_init_blocker(error: BootInitBlocker) -> BootInitExecBlocker {
    record_boot_init_exec_blocker(8000 + boot_init_blocker_code(error));
    BootInitExecBlocker::BootInit(error)
}

// record_boot_init_exec_blocker 是 exec 启动路径 的辅助函数，负责 record boot init exec blocker 相关的状态更新或结果计算。
fn record_boot_init_exec_blocker(code: usize) {
    BOOT_INIT_EXEC_BLOCKER.store(code, Ordering::Relaxed);
}

// 把 boot init rootfs blocker code 压缩成稳定错误编码，供日志、状态寄存器或 errno 路径使用。
const fn boot_init_rootfs_blocker_code(error: VfsError) -> usize {
    1000 + vfs_error_code(error)
}

// 把 boot init vfs path blocker code 压缩成稳定错误编码，供日志、状态寄存器或 errno 路径使用。
const fn boot_init_vfs_path_blocker_code(error: VfsError) -> usize {
    2000 + vfs_error_code(error)
}

// 把 boot init blocker code 压缩成稳定错误编码，供日志、状态寄存器或 errno 路径使用。
const fn boot_init_blocker_code(error: BootInitBlocker) -> usize {
    match error {
        BootInitBlocker::FirmwareTableMalformed => 1,
        BootInitBlocker::InitArgTooLong => 2,
        BootInitBlocker::InitPathNotAbsolute => 3,
        BootInitBlocker::InitPathTooLong => 4,
        BootInitBlocker::NoBootInitPath => 5,
        BootInitBlocker::TooManyInitArgs => 6,
        BootInitBlocker::UnsupportedBootInput => 7,
        BootInitBlocker::VfsPathMissing => 8,
    }
}

// 把 file exec blocker code 压缩成稳定错误编码，供日志、状态寄存器或 errno 路径使用。
const fn file_exec_blocker_code(blocker: FileExecBlocker) -> usize {
    match blocker {
        FileExecBlocker::Vfs(error) => 3000 + vfs_error_code(error),
        FileExecBlocker::Loader(_) => 4000,
        FileExecBlocker::UserMmu(_) => 5000,
        FileExecBlocker::UserMmuNotApplied => 5001,
        FileExecBlocker::UserMmuUnsupported(_) => 5002,
        FileExecBlocker::UserMemoryState => 5003,
        FileExecBlocker::ExecCommit(_) => 6000,
        FileExecBlocker::Scheduler(_) => 6500,
        FileExecBlocker::TaskContext(_) => 7000,
    }
}

// 把 vfs error code 压缩成稳定错误编码，供日志、状态寄存器或 errno 路径使用。
const fn vfs_error_code(error: VfsError) -> usize {
    match error {
        VfsError::AlreadyExists => 12,
        VfsError::Block(error) => 100 + block_error_code(error),
        VfsError::CrossDevice => 19,
        VfsError::DirectoryExpected => 1,
        VfsError::DirectoryNotEmpty => 18,
        VfsError::EmptyFile => 2,
        VfsError::FileTooLarge => 3,
        VfsError::InvalidPath => 4,
        VfsError::MetadataCorrupt => 5,
        VfsError::NoData => 20,
        VfsError::NoSpace => 13,
        VfsError::NotExecutable => 6,
        VfsError::NotRegularFile => 7,
        VfsError::OperationNotPermitted => 17,
        VfsError::PathNotFound => 8,
        VfsError::PermissionDenied => 14,
        VfsError::ReadOnlyFilesystem => 16,
        VfsError::Range => 21,
        VfsError::RootfsSourceMissing => 9,
        VfsError::TooManySymlinks => 15,
        VfsError::UnsupportedPath => 10,
        VfsError::UnsupportedRootfs => 11,
    }
}

// 把 block error code 压缩成稳定错误编码，供日志、状态寄存器或 errno 路径使用。
const fn block_error_code(error: BlockIoError) -> usize {
    match error {
        BlockIoError::CompletionTimeout => 1,
        BlockIoError::DeviceKindMismatch => 2,
        BlockIoError::DeviceStatusNonZero => 3,
        BlockIoError::FeatureNegotiationFailed => 4,
        BlockIoError::ProviderMissing => 5,
        BlockIoError::QueueUnavailable => 6,
        BlockIoError::RequestOverflow => 7,
        BlockIoError::SectorOutOfRange => 8,
        BlockIoError::UnsupportedSectorSize => 9,
        BlockIoError::UnsupportedTransport => 10,
    }
}

// boot_argv 是 exec 启动路径 的辅助函数，负责 boot argv 相关的状态更新或结果计算。
fn boot_argv(init_path: &BootInitPath) -> ([&[u8]; BOOT_INIT_ARG_COUNT + 1], usize) {
    let empty: &[u8] = &[];
    let mut argv = [empty; BOOT_INIT_ARG_COUNT + 1];
    argv[0] = init_path.bytes();
    let mut len = 1usize;
    let mut index = 0usize;
    while index < init_path.arg_count() {
        if let Some(arg) = init_path.arg(index) {
            argv[len] = arg;
            len += 1;
        }
        index += 1;
    }

    (argv, len)
}

// boot_envp 是 exec 启动路径 的辅助函数，负责 boot envp 相关的状态更新或结果计算。
fn boot_envp() -> ([&'static [u8]; BOOT_INIT_ENV_COUNT], usize) {
    (
        [BOOT_ENV_PATH, BOOT_ENV_PWD, BOOT_ENV_SHELL],
        BOOT_INIT_ENV_COUNT,
    )
}

// 处理 boot initial cwd 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
fn boot_initial_cwd(init_path: &BootInitPath) -> VfsPathBuffer {
    let mut index = 0usize;
    while index < init_path.arg_count() {
        if let Some(arg) = init_path.arg(index) {
            if !arg.is_empty() && arg[0] == b'/' {
                if let Ok(parent) = VfsPathBuffer::parent_of_absolute(arg) {
                    return parent;
                }
            }
        }
        index += 1;
    }

    VfsPathBuffer::root()
}

// 处理 boot initial cwd for root 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
fn boot_initial_cwd_for_root(
    init_path: &BootInitPath,
    runtime_root: VfsPathBuffer,
) -> VfsPathBuffer {
    if runtime_root.bytes() == b"/" {
        boot_initial_cwd(init_path)
    } else {
        runtime_root
    }
}

// executable_abi 是 exec 启动路径 的辅助函数，负责 executable abi 相关的状态更新或结果计算。
pub(crate) fn executable_abi(architecture: Architecture) -> ExecutableAbi {
    match architecture {
        Architecture::Riscv64 => ExecutableAbi::new(EM_RISCV),
        Architecture::LoongArch64 => ExecutableAbi::new(EM_LOONGARCH),
    }
}

// boot_exec_buffer 是 exec 启动路径 的辅助函数，负责 boot exec buffer 相关的状态更新或结果计算。
unsafe fn boot_exec_buffer() -> &'static mut [u8] {
    unsafe { exec_scratch_buffer() }
}
