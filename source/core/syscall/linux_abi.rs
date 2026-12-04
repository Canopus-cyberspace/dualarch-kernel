use super::PAGE_SIZE;

// SYSCALL_PATH_MAX 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const SYSCALL_PATH_MAX: usize = 256;
// LINUX_DIRENT64_HEADER_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const LINUX_DIRENT64_HEADER_SIZE: usize = 19;
// LINUX_DIRENT64_MAX_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const LINUX_DIRENT64_MAX_SIZE: usize = 280;
// LINUX_DIRENT64_ALIGN 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const LINUX_DIRENT64_ALIGN: usize = 8;
// LINUX_STATFS_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const LINUX_STATFS_SIZE: usize = 120;
// LINUX_STATX_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const LINUX_STATX_SIZE: usize = 256;
// LINUX_OPEN_HOW_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const LINUX_OPEN_HOW_SIZE: usize = 24;
// LINUX_OPEN_HOW_MAX_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const LINUX_OPEN_HOW_MAX_SIZE: usize = 64;
// LINUX_OPEN_HOW_FLAGS_OFFSET 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const LINUX_OPEN_HOW_FLAGS_OFFSET: usize = 0;
// LINUX_OPEN_HOW_MODE_OFFSET 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const LINUX_OPEN_HOW_MODE_OFFSET: usize = 8;
// LINUX_OPEN_HOW_RESOLVE_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
pub(super) const LINUX_OPEN_HOW_RESOLVE_OFFSET: usize = 16;
// OPEN_RESOLVE_NO_XDEV 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const OPEN_RESOLVE_NO_XDEV: usize = 0x01;
// OPEN_RESOLVE_NO_MAGICLINKS 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const OPEN_RESOLVE_NO_MAGICLINKS: usize = 0x02;
// OPEN_RESOLVE_NO_SYMLINKS 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const OPEN_RESOLVE_NO_SYMLINKS: usize = 0x04;
// OPEN_RESOLVE_BENEATH 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const OPEN_RESOLVE_BENEATH: usize = 0x08;
// OPEN_RESOLVE_IN_ROOT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const OPEN_RESOLVE_IN_ROOT: usize = 0x10;
// OPEN_RESOLVE_CACHED 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const OPEN_RESOLVE_CACHED: usize = 0x20;
// OPEN_RESOLVE_SUPPORTED_MASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const OPEN_RESOLVE_SUPPORTED_MASK: usize = OPEN_RESOLVE_NO_XDEV
    | OPEN_RESOLVE_NO_MAGICLINKS
    | OPEN_RESOLVE_NO_SYMLINKS
    | OPEN_RESOLVE_BENEATH
    | OPEN_RESOLVE_IN_ROOT;
// OPEN_RESOLVE_KNOWN_MASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const OPEN_RESOLVE_KNOWN_MASK: usize = OPEN_RESOLVE_SUPPORTED_MASK | OPEN_RESOLVE_CACHED;
// LINUX_FILE_HANDLE_HEADER_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const LINUX_FILE_HANDLE_HEADER_SIZE: usize = 8;
// LINUX_FILE_HANDLE_REQUIRED_BYTES 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const LINUX_FILE_HANDLE_REQUIRED_BYTES: usize = 16;
// LINUX_FILE_HANDLE_MAX_BYTES 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const LINUX_FILE_HANDLE_MAX_BYTES: usize = 128;
// LINUX_FILE_HANDLE_TYPE_SOURCE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const LINUX_FILE_HANDLE_TYPE_SOURCE: i32 = 1;
// LINUX_FILE_HANDLE_MAGIC 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const LINUX_FILE_HANDLE_MAGIC: u32 = 0x554b_4844;
// MFD_CLOEXEC 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MFD_CLOEXEC: usize = 0x0001;
// MFD_ALLOW_SEALING 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MFD_ALLOW_SEALING: usize = 0x0002;
// MFD_HUGETLB 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MFD_HUGETLB: usize = 0x0004;
// MFD_NOEXEC_SEAL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MFD_NOEXEC_SEAL: usize = 0x0008;
// MFD_EXEC 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MFD_EXEC: usize = 0x0010;
// MFD_HUGE_SHIFT 表示地址或页布局参数，底层地址计算必须和它保持一致。
pub(super) const MFD_HUGE_SHIFT: usize = 26;
// MFD_HUGE_MASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const MFD_HUGE_MASK: usize = 0x3f << MFD_HUGE_SHIFT;
// MFD_SUPPORTED_MASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const MFD_SUPPORTED_MASK: usize =
    MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL | MFD_EXEC;
// MFD_KNOWN_MASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const MFD_KNOWN_MASK: usize = MFD_SUPPORTED_MASK | MFD_HUGETLB | MFD_HUGE_MASK;
// MEMFD_NAME_MAX 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const MEMFD_NAME_MAX: usize = 249;
// LINUX_CAPABILITY_VERSION_1 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const LINUX_CAPABILITY_VERSION_1: u32 = 0x1998_0330;
// LINUX_CAPABILITY_VERSION_2 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const LINUX_CAPABILITY_VERSION_2: u32 = 0x2007_1026;
// LINUX_CAPABILITY_VERSION_3 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
// LINUX_CAPABILITY_U32S_1 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const LINUX_CAPABILITY_U32S_1: usize = 1;
// LINUX_CAPABILITY_U32S_2 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const LINUX_CAPABILITY_U32S_2: usize = 2;
// LINUX_CAPABILITY_U32S_3 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const LINUX_CAPABILITY_U32S_3: usize = 2;
// LINUX_CAPABILITY_HEADER_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const LINUX_CAPABILITY_HEADER_SIZE: usize = 8;
// LINUX_CAPABILITY_DATA_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const LINUX_CAPABILITY_DATA_SIZE: usize = 12;
// XATTR_NAME_MAX 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const XATTR_NAME_MAX: usize = 255;
// XATTR_SIZE_MAX 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const XATTR_SIZE_MAX: usize = 64 * 1024;
// XATTR_CREATE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const XATTR_CREATE: usize = 1;
// XATTR_REPLACE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const XATTR_REPLACE: usize = 2;
// PR_SET_PDEATHSIG 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const PR_SET_PDEATHSIG: usize = 1;
// PR_GET_PDEATHSIG 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const PR_GET_PDEATHSIG: usize = 2;
// PR_GET_DUMPABLE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const PR_GET_DUMPABLE: usize = 3;
// PR_SET_DUMPABLE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const PR_SET_DUMPABLE: usize = 4;
// PR_SET_NAME 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const PR_SET_NAME: usize = 15;
// PR_GET_NAME 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const PR_GET_NAME: usize = 16;
// PR_SET_TIMERSLACK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const PR_SET_TIMERSLACK: usize = 29;
// PR_GET_TIMERSLACK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const PR_GET_TIMERSLACK: usize = 30;
// PR_SET_NO_NEW_PRIVS 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const PR_SET_NO_NEW_PRIVS: usize = 38;
// PR_GET_NO_NEW_PRIVS 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const PR_GET_NO_NEW_PRIVS: usize = 39;
// PERSONALITY_QUERY 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const PERSONALITY_QUERY: usize = u32::MAX as usize;
// PERSONALITY_PER_MASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const PERSONALITY_PER_MASK: usize = 0x00ff;
// PERSONALITY_MAX_DOMAIN 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const PERSONALITY_MAX_DOMAIN: usize = 0x0010;
// PERSONALITY_FLAG_UNAME26 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const PERSONALITY_FLAG_UNAME26: usize = 0x0020_0000;
// PERSONALITY_FLAG_ADDR_NO_RANDOMIZE 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const PERSONALITY_FLAG_ADDR_NO_RANDOMIZE: usize = 0x0040_0000;
// PERSONALITY_FLAG_FDPIC_FUNCPTRS 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const PERSONALITY_FLAG_FDPIC_FUNCPTRS: usize = 0x0080_0000;
// PERSONALITY_FLAG_MMAP_PAGE_ZERO 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const PERSONALITY_FLAG_MMAP_PAGE_ZERO: usize = 0x0100_0000;
// PERSONALITY_FLAG_ADDR_COMPAT_LAYOUT 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const PERSONALITY_FLAG_ADDR_COMPAT_LAYOUT: usize = 0x0200_0000;
// PERSONALITY_FLAG_READ_IMPLIES_EXEC 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const PERSONALITY_FLAG_READ_IMPLIES_EXEC: usize = 0x0400_0000;
// PERSONALITY_FLAG_ADDR_LIMIT_32BIT 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const PERSONALITY_FLAG_ADDR_LIMIT_32BIT: usize = 0x0800_0000;
// PERSONALITY_FLAG_SHORT_INODE 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const PERSONALITY_FLAG_SHORT_INODE: usize = 0x1000_0000;
// PERSONALITY_FLAG_WHOLE_SECONDS 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const PERSONALITY_FLAG_WHOLE_SECONDS: usize = 0x2000_0000;
// PERSONALITY_FLAG_STICKY_TIMEOUTS 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const PERSONALITY_FLAG_STICKY_TIMEOUTS: usize = 0x4000_0000;
// PERSONALITY_FLAG_ADDR_LIMIT_3GB 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const PERSONALITY_FLAG_ADDR_LIMIT_3GB: usize = 0x8000_0000;
// PERSONALITY_SUPPORTED_FLAGS 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const PERSONALITY_SUPPORTED_FLAGS: usize = PERSONALITY_FLAG_UNAME26
    | PERSONALITY_FLAG_ADDR_NO_RANDOMIZE
    | PERSONALITY_FLAG_FDPIC_FUNCPTRS
    | PERSONALITY_FLAG_MMAP_PAGE_ZERO
    | PERSONALITY_FLAG_ADDR_COMPAT_LAYOUT
    | PERSONALITY_FLAG_READ_IMPLIES_EXEC
    | PERSONALITY_FLAG_ADDR_LIMIT_32BIT
    | PERSONALITY_FLAG_SHORT_INODE
    | PERSONALITY_FLAG_WHOLE_SECONDS
    | PERSONALITY_FLAG_STICKY_TIMEOUTS
    | PERSONALITY_FLAG_ADDR_LIMIT_3GB;
// STATX_BASIC_STATS 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const STATX_BASIC_STATS: u32 = 0x07ff;
// WRITE_CHUNK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const WRITE_CHUNK: usize = 256;
// READ_CHUNK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const READ_CHUNK: usize = 256;
// EXEC_ARG_COUNT 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const EXEC_ARG_COUNT: usize = 64;
// EXEC_ENV_COUNT 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const EXEC_ENV_COUNT: usize = 64;
// EXEC_ARG_MAX 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const EXEC_ARG_MAX: usize = 512;
// IOVEC_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const IOVEC_SIZE: usize = 16;
// IOV_MAX 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const IOV_MAX: usize = 1024;
// POLLFD_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const POLLFD_SIZE: usize = 8;
// POLLFD_MAX 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const POLLFD_MAX: usize = 16;
// PSELECT_FD_MAX 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const PSELECT_FD_MAX: usize = 1024;
// FD_SET_WORD_BYTES 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const FD_SET_WORD_BYTES: usize = core::mem::size_of::<usize>();
// FD_SET_WORD_BITS 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const FD_SET_WORD_BITS: usize = FD_SET_WORD_BYTES * 8;
// CPU_AFFINITY_MASK_BYTES 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const CPU_AFFINITY_MASK_BYTES: usize = core::mem::size_of::<usize>();
// SINGLE_CPU_AFFINITY_MASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const SINGLE_CPU_AFFINITY_MASK: usize = 1;
// 标准输出 fd 编号，用户输出适配层用它识别普通输出。
pub(super) const STDOUT_FD: usize = 1;
// 标准错误 fd 编号，用户输出适配层用它识别错误输出。
pub(super) const STDERR_FD: usize = 2;
// AT_FDCWD 是 ELF auxv 键，启动用户程序时写入用户栈。
pub(super) const AT_FDCWD: isize = -100;
// AT_SYMLINK_NOFOLLOW 是 ELF auxv 键，启动用户程序时写入用户栈。
pub(super) const AT_SYMLINK_NOFOLLOW: usize = 0x100;
// AT_EACCESS 是 ELF auxv 键，启动用户程序时写入用户栈。
pub(super) const AT_EACCESS: usize = 0x200;
// AT_SYMLINK_FOLLOW 是 ELF auxv 键，启动用户程序时写入用户栈。
pub(super) const AT_SYMLINK_FOLLOW: usize = 0x400;
// AT_NO_AUTOMOUNT 是 ELF auxv 键，启动用户程序时写入用户栈。
pub(super) const AT_NO_AUTOMOUNT: usize = 0x800;
// AT_EMPTY_PATH 是 ELF auxv 键，启动用户程序时写入用户栈。
pub(super) const AT_EMPTY_PATH: usize = 0x1000;
// AT_STATX_FORCE_SYNC 是 ELF auxv 键，启动用户程序时写入用户栈。
pub(super) const AT_STATX_FORCE_SYNC: usize = 0x2000;
// AT_STATX_DONT_SYNC 是 ELF auxv 键，启动用户程序时写入用户栈。
pub(super) const AT_STATX_DONT_SYNC: usize = 0x4000;
// AT_STATX_SYNC_TYPE 是 ELF auxv 键，启动用户程序时写入用户栈。
pub(super) const AT_STATX_SYNC_TYPE: usize = AT_STATX_FORCE_SYNC | AT_STATX_DONT_SYNC;
// AT_REMOVEDIR 是 ELF auxv 键，启动用户程序时写入用户栈。
pub(super) const AT_REMOVEDIR: usize = 0x200;
// STATX_RESERVED 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const STATX_RESERVED: u32 = 0x8000_0000;
// UTIME_NOW 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const UTIME_NOW: i64 = 1_073_741_823;
// UTIME_OMIT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const UTIME_OMIT: i64 = 1_073_741_822;
// ROBUST_LIST_HEAD_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const ROBUST_LIST_HEAD_SIZE: usize = 24;
// RSEQ_FLAG_UNREGISTER 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const RSEQ_FLAG_UNREGISTER: usize = 1;
// RSEQ_SUPPORTED_FLAGS 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const RSEQ_SUPPORTED_FLAGS: usize = RSEQ_FLAG_UNREGISTER;
// LINUX_RSEQ_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const LINUX_RSEQ_SIZE: usize = 32;
// LINUX_RSEQ_ALIGN 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const LINUX_RSEQ_ALIGN: usize = 32;
// LINUX_RSEQ_CPU_ID_START_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
pub(super) const LINUX_RSEQ_CPU_ID_START_OFFSET: usize = 0;
// LINUX_RSEQ_CPU_ID_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
pub(super) const LINUX_RSEQ_CPU_ID_OFFSET: usize = 4;
// LINUX_RSEQ_NODE_ID_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
pub(super) const LINUX_RSEQ_NODE_ID_OFFSET: usize = 20;
// LINUX_RSEQ_MM_CID_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
pub(super) const LINUX_RSEQ_MM_CID_OFFSET: usize = 24;
// LINUX_RSEQ_CPU_ID_UNINITIALIZED 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const LINUX_RSEQ_CPU_ID_UNINITIALIZED: u32 = u32::MAX;
// LINUX_RT_SIGSET_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const LINUX_RT_SIGSET_SIZE: usize = core::mem::size_of::<usize>();
// LINUX_SIGACTION_NO_RESTORER_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const LINUX_SIGACTION_NO_RESTORER_SIZE: usize = 24;
// LINUX_SIGACTION_RESTORER_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const LINUX_SIGACTION_RESTORER_SIZE: usize = 32;
// LINUX_SIGACTION_HANDLER_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
pub(super) const LINUX_SIGACTION_HANDLER_OFFSET: usize = 0;
// LINUX_SIGACTION_FLAGS_OFFSET 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const LINUX_SIGACTION_FLAGS_OFFSET: usize = 8;
// LINUX_SIGACTION_RESTORER_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
pub(super) const LINUX_SIGACTION_RESTORER_OFFSET: usize = 16;
// LINUX_SIGACTION_NO_RESTORER_MASK_OFFSET 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const LINUX_SIGACTION_NO_RESTORER_MASK_OFFSET: usize = 16;
// LINUX_SIGACTION_RESTORER_MASK_OFFSET 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const LINUX_SIGACTION_RESTORER_MASK_OFFSET: usize = 24;
// SA_RESTORER 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const SA_RESTORER: usize = 0x0400_0000;
// LINUX_STACK_T_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const LINUX_STACK_T_SIZE: usize = 24;
// LINUX_STACK_SP_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
pub(super) const LINUX_STACK_SP_OFFSET: usize = 0;
// LINUX_STACK_FLAGS_OFFSET 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const LINUX_STACK_FLAGS_OFFSET: usize = 8;
// LINUX_STACK_SIZE_OFFSET 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const LINUX_STACK_SIZE_OFFSET: usize = 16;
// F_DUPFD 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const F_DUPFD: usize = 0;
// F_GETFD 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const F_GETFD: usize = 1;
// F_SETFD 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const F_SETFD: usize = 2;
// F_GETFL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const F_GETFL: usize = 3;
// F_SETFL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const F_SETFL: usize = 4;
// F_GETLK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const F_GETLK: usize = 5;
// F_SETLK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const F_SETLK: usize = 6;
// F_SETLKW 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const F_SETLKW: usize = 7;
// F_DUPFD_CLOEXEC 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const F_DUPFD_CLOEXEC: usize = 0x406;
// F_ADD_SEALS 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const F_ADD_SEALS: usize = 0x409;
// F_GET_SEALS 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const F_GET_SEALS: usize = 0x40a;
// F_SEAL_SEAL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const F_SEAL_SEAL: u32 = 0x0001;
// F_SEAL_SHRINK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const F_SEAL_SHRINK: u32 = 0x0002;
// F_SEAL_GROW 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const F_SEAL_GROW: u32 = 0x0004;
// F_SEAL_WRITE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const F_SEAL_WRITE: u32 = 0x0008;
// F_SEAL_FUTURE_WRITE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const F_SEAL_FUTURE_WRITE: u32 = 0x0010;
// F_SEAL_EXEC 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const F_SEAL_EXEC: u32 = 0x0020;
// F_SEAL_SUPPORTED_MASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const F_SEAL_SUPPORTED_MASK: u32 =
    F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_FUTURE_WRITE | F_SEAL_EXEC;
// FD_CLOEXEC 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const FD_CLOEXEC: usize = 1;
// LINUX_FLOCK_STRUCT_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const LINUX_FLOCK_STRUCT_SIZE: usize = 32;
// LINUX_FLOCK_TYPE_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
pub(super) const LINUX_FLOCK_TYPE_OFFSET: usize = 0;
// LINUX_FLOCK_WHENCE_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
pub(super) const LINUX_FLOCK_WHENCE_OFFSET: usize = 2;
// LINUX_FLOCK_START_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
pub(super) const LINUX_FLOCK_START_OFFSET: usize = 8;
// LINUX_FLOCK_LEN_OFFSET 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const LINUX_FLOCK_LEN_OFFSET: usize = 16;
// LINUX_FLOCK_PID_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
pub(super) const LINUX_FLOCK_PID_OFFSET: usize = 24;
// F_RDLCK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const F_RDLCK: i16 = 0;
// F_WRLCK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const F_WRLCK: i16 = 1;
// F_UNLCK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const F_UNLCK: i16 = 2;
// EPOLL_CLOEXEC 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const EPOLL_CLOEXEC: usize = O_CLOEXEC;
// EPOLL_CTL_ADD 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const EPOLL_CTL_ADD: usize = 1;
// EPOLL_CTL_DEL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const EPOLL_CTL_DEL: usize = 2;
// EPOLL_CTL_MOD 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const EPOLL_CTL_MOD: usize = 3;
// EPOLL_EVENT_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const EPOLL_EVENT_SIZE: usize = 12;
// EPOLLIN 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const EPOLLIN: usize = POLLIN;
// EPOLLPRI 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const EPOLLPRI: usize = 0x002;
// EPOLLOUT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const EPOLLOUT: usize = POLLOUT;
// EPOLLERR 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const EPOLLERR: usize = POLLERR;
// EPOLLHUP 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const EPOLLHUP: usize = POLLHUP;
// EPOLLRDHUP 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const EPOLLRDHUP: usize = POLLRDHUP;
// EPOLLET 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const EPOLLET: usize = 1usize << 31;
// EPOLLONESHOT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const EPOLLONESHOT: usize = 1usize << 30;
// EPOLLWAKEUP 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const EPOLLWAKEUP: usize = 1usize << 29;
// EPOLLEXCLUSIVE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const EPOLLEXCLUSIVE: usize = 1usize << 28;
// EPOLL_SUPPORTED_EVENTS 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const EPOLL_SUPPORTED_EVENTS: usize = EPOLLIN
    | EPOLLPRI
    | EPOLLOUT
    | EPOLLERR
    | EPOLLHUP
    | EPOLLRDHUP
    | 0xdfc0
    | EPOLLET
    | EPOLLONESHOT
    | EPOLLWAKEUP
    | EPOLLEXCLUSIVE;
// EFD_SEMAPHORE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const EFD_SEMAPHORE: usize = 0x1;
// EFD_CLOEXEC 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const EFD_CLOEXEC: usize = O_CLOEXEC;
// EFD_NONBLOCK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const EFD_NONBLOCK: usize = O_NONBLOCK;
// SFD_CLOEXEC 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const SFD_CLOEXEC: usize = O_CLOEXEC;
// SFD_NONBLOCK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const SFD_NONBLOCK: usize = O_NONBLOCK;
// PIDFD_NONBLOCK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const PIDFD_NONBLOCK: usize = O_NONBLOCK;
// TFD_CLOEXEC 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const TFD_CLOEXEC: usize = O_CLOEXEC;
// TFD_NONBLOCK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const TFD_NONBLOCK: usize = O_NONBLOCK;
// TFD_TIMER_ABSTIME 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const TFD_TIMER_ABSTIME: usize = 0x1;
// TFD_TIMER_CANCEL_ON_SET 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const TFD_TIMER_CANCEL_ON_SET: usize = 0x2;
// CLOSE_RANGE_UNSHARE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const CLOSE_RANGE_UNSHARE: usize = 0x2;
// CLOSE_RANGE_CLOEXEC 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const CLOSE_RANGE_CLOEXEC: usize = 0x4;
// LOCK_SH 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const LOCK_SH: usize = 0x1;
// LOCK_EX 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const LOCK_EX: usize = 0x2;
// LOCK_NB 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const LOCK_NB: usize = 0x4;
// LOCK_UN 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const LOCK_UN: usize = 0x8;
// O_CREAT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const O_CREAT: usize = 0x40;
// O_NONBLOCK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const O_NONBLOCK: usize = 0x800;
// O_APPEND 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const O_APPEND: usize = 0x400;
// O_LARGEFILE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const O_LARGEFILE: usize = 0x8000;
// O_CLOEXEC 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const O_CLOEXEC: usize = 0x8_0000;
// F_SETFL_SUPPORTED 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const F_SETFL_SUPPORTED: usize = O_NONBLOCK | O_APPEND | O_LARGEFILE | 0x3;
// POSIX_FADV_NORMAL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const POSIX_FADV_NORMAL: usize = 0;
// POSIX_FADV_NOREUSE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const POSIX_FADV_NOREUSE: usize = 5;
// SYNC_FILE_RANGE_WAIT_BEFORE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const SYNC_FILE_RANGE_WAIT_BEFORE: usize = 1;
// SYNC_FILE_RANGE_WRITE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const SYNC_FILE_RANGE_WRITE: usize = 2;
// SYNC_FILE_RANGE_WAIT_AFTER 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const SYNC_FILE_RANGE_WAIT_AFTER: usize = 4;
// SYNC_FILE_RANGE_SUPPORTED 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const SYNC_FILE_RANGE_SUPPORTED: usize =
    SYNC_FILE_RANGE_WAIT_BEFORE | SYNC_FILE_RANGE_WRITE | SYNC_FILE_RANGE_WAIT_AFTER;
// POLLIN 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const POLLIN: usize = 0x001;
// POLLOUT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const POLLOUT: usize = 0x004;
// POLLERR 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const POLLERR: usize = 0x008;
// POLLHUP 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const POLLHUP: usize = 0x010;
// POLLNVAL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const POLLNVAL: usize = 0x020;
// POLLRDNORM 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const POLLRDNORM: usize = 0x040;
// POLLWRNORM 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const POLLWRNORM: usize = 0x100;
// POLLRDHUP 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const POLLRDHUP: usize = 0x2000;
// POLL_READ_MASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const POLL_READ_MASK: usize = POLLIN | POLLRDNORM;
// POLL_WRITE_MASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const POLL_WRITE_MASK: usize = POLLOUT | POLLWRNORM;
// SYSLOG_ACTION_READ 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const SYSLOG_ACTION_READ: usize = 2;
// SYSLOG_ACTION_READ_ALL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const SYSLOG_ACTION_READ_ALL: usize = 3;
// SYSLOG_ACTION_READ_CLEAR 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const SYSLOG_ACTION_READ_CLEAR: usize = 4;
// SYSLOG_ACTION_CLEAR 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const SYSLOG_ACTION_CLEAR: usize = 5;
// SYSLOG_ACTION_SIZE_UNREAD 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const SYSLOG_ACTION_SIZE_UNREAD: usize = 9;
// SYSLOG_ACTION_SIZE_BUFFER 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const SYSLOG_ACTION_SIZE_BUFFER: usize = 10;
// USER_MMAP_LIMIT 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const USER_MMAP_LIMIT: usize = (1usize << 37) - PAGE_SIZE;
// PROT_READ 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const PROT_READ: usize = 0x1;
// PROT_WRITE 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const PROT_WRITE: usize = 0x2;
// PROT_EXEC 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const PROT_EXEC: usize = 0x4;
// MAP_PRIVATE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MAP_PRIVATE: usize = 0x02;
// MAP_SHARED 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MAP_SHARED: usize = 0x01;
// MAP_FIXED 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MAP_FIXED: usize = 0x10;
// MAP_ANONYMOUS 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MAP_ANONYMOUS: usize = 0x20;
// MAP_DENYWRITE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MAP_DENYWRITE: usize = 0x800;
// MAP_EXECUTABLE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MAP_EXECUTABLE: usize = 0x1000;
// MAP_NORESERVE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MAP_NORESERVE: usize = 0x4000;
// MAP_POPULATE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MAP_POPULATE: usize = 0x8000;
// MAP_NONBLOCK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MAP_NONBLOCK: usize = 0x10000;
// MAP_STACK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MAP_STACK: usize = 0x20000;
// MAP_FIXED_NOREPLACE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MAP_FIXED_NOREPLACE: usize = 0x100000;
// MREMAP_MAYMOVE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MREMAP_MAYMOVE: usize = 0x1;
// MREMAP_FIXED 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MREMAP_FIXED: usize = 0x2;
// MREMAP_DONTUNMAP 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MREMAP_DONTUNMAP: usize = 0x4;
// MS_ASYNC 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MS_ASYNC: usize = 0x1;
// MS_INVALIDATE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MS_INVALIDATE: usize = 0x2;
// MS_SYNC 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MS_SYNC: usize = 0x4;
// MCL_CURRENT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MCL_CURRENT: usize = 0x1;
// MCL_FUTURE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MCL_FUTURE: usize = 0x2;
// MCL_ONFAULT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MCL_ONFAULT: usize = 0x4;
// MADV_NORMAL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MADV_NORMAL: usize = 0;
// MADV_RANDOM 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MADV_RANDOM: usize = 1;
// MADV_SEQUENTIAL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MADV_SEQUENTIAL: usize = 2;
// MADV_WILLNEED 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MADV_WILLNEED: usize = 3;
// MADV_DONTNEED 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MADV_DONTNEED: usize = 4;
// MADV_FREE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MADV_FREE: usize = 8;
// MADV_DONTFORK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MADV_DONTFORK: usize = 10;
// MADV_DOFORK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MADV_DOFORK: usize = 11;
// MADV_MERGEABLE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MADV_MERGEABLE: usize = 12;
// MADV_UNMERGEABLE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MADV_UNMERGEABLE: usize = 13;
// MADV_HUGEPAGE 表示地址或页布局参数，底层地址计算必须和它保持一致。
pub(super) const MADV_HUGEPAGE: usize = 14;
// MADV_NOHUGEPAGE 表示地址或页布局参数，底层地址计算必须和它保持一致。
pub(super) const MADV_NOHUGEPAGE: usize = 15;
// MADV_DONTDUMP 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MADV_DONTDUMP: usize = 16;
// MADV_DODUMP 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MADV_DODUMP: usize = 17;
// MADV_WIPEONFORK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MADV_WIPEONFORK: usize = 18;
// MADV_KEEPONFORK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MADV_KEEPONFORK: usize = 19;
// MADV_COLD 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MADV_COLD: usize = 20;
// MADV_PAGEOUT 表示地址或页布局参数，底层地址计算必须和它保持一致。
pub(super) const MADV_PAGEOUT: usize = 21;
// MADV_POPULATE_READ 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MADV_POPULATE_READ: usize = 22;
// MADV_POPULATE_WRITE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MADV_POPULATE_WRITE: usize = 23;
// MPOL_DEFAULT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MPOL_DEFAULT: usize = 0;
// MPOL_PREFERRED 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MPOL_PREFERRED: usize = 1;
// MPOL_BIND 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MPOL_BIND: usize = 2;
// MPOL_INTERLEAVE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MPOL_INTERLEAVE: usize = 3;
// MPOL_LOCAL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MPOL_LOCAL: usize = 4;
// MPOL_PREFERRED_MANY 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MPOL_PREFERRED_MANY: usize = 5;
// MPOL_MAX 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const MPOL_MAX: usize = 6;
// MPOL_F_STATIC_NODES 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MPOL_F_STATIC_NODES: usize = 1 << 15;
// MPOL_F_RELATIVE_NODES 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MPOL_F_RELATIVE_NODES: usize = 1 << 14;
// MPOL_F_NUMA_BALANCING 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MPOL_F_NUMA_BALANCING: usize = 1 << 13;
// MPOL_MODE_FLAGS 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const MPOL_MODE_FLAGS: usize =
    MPOL_F_STATIC_NODES | MPOL_F_RELATIVE_NODES | MPOL_F_NUMA_BALANCING;
// MPOL_F_NODE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MPOL_F_NODE: usize = 1 << 0;
// MPOL_F_ADDR 表示地址或页布局参数，底层地址计算必须和它保持一致。
pub(super) const MPOL_F_ADDR: usize = 1 << 1;
// MPOL_F_MEMS_ALLOWED 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MPOL_F_MEMS_ALLOWED: usize = 1 << 2;
// MPOL_GET_FLAGS 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const MPOL_GET_FLAGS: usize = MPOL_F_NODE | MPOL_F_ADDR | MPOL_F_MEMS_ALLOWED;
// MPOL_MF_STRICT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MPOL_MF_STRICT: usize = 1 << 0;
// MPOL_MF_MOVE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MPOL_MF_MOVE: usize = 1 << 1;
// MPOL_MF_MOVE_ALL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MPOL_MF_MOVE_ALL: usize = 1 << 2;
// MPOL_MF_VALID 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const MPOL_MF_VALID: usize = MPOL_MF_STRICT | MPOL_MF_MOVE | MPOL_MF_MOVE_ALL;
// MINCORE_CHUNK_PAGES 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const MINCORE_CHUNK_PAGES: usize = 64;
// FILE_CREATION_MASK_BITS 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const FILE_CREATION_MASK_BITS: usize = 0o777;
// FILE_MODE_BITS 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const FILE_MODE_BITS: usize = 0o7777;
// PRIO_PROCESS 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const PRIO_PROCESS: usize = 0;
// PRIO_PGRP 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const PRIO_PGRP: usize = 1;
// PRIO_USER 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const PRIO_USER: usize = 2;
// NICE_MIN 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const NICE_MIN: isize = -20;
// NICE_MAX 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const NICE_MAX: isize = 19;
// LINUX_NICE_BIAS 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const LINUX_NICE_BIAS: isize = 20;
// SUPPLEMENTARY_GROUP_MAX 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const SUPPLEMENTARY_GROUP_MAX: usize = 16;
// RLIMIT_CPU 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const RLIMIT_CPU: usize = 0;
// RLIMIT_FSIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const RLIMIT_FSIZE: usize = 1;
// RLIMIT_DATA 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const RLIMIT_DATA: usize = 2;
// RLIMIT_STACK 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const RLIMIT_STACK: usize = 3;
// RLIMIT_CORE 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const RLIMIT_CORE: usize = 4;
// RLIMIT_RSS 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const RLIMIT_RSS: usize = 5;
// RLIMIT_NPROC 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const RLIMIT_NPROC: usize = 6;
// RLIMIT_NOFILE 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const RLIMIT_NOFILE: usize = 7;
// RLIMIT_MEMLOCK 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const RLIMIT_MEMLOCK: usize = 8;
// RLIMIT_AS 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const RLIMIT_AS: usize = 9;
// RLIMIT_LOCKS 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const RLIMIT_LOCKS: usize = 10;
// RLIMIT_SIGPENDING 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const RLIMIT_SIGPENDING: usize = 11;
// RLIMIT_MSGQUEUE 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const RLIMIT_MSGQUEUE: usize = 12;
// RLIMIT_NICE 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const RLIMIT_NICE: usize = 13;
// RLIMIT_RTPRIO 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const RLIMIT_RTPRIO: usize = 14;
// RLIMIT_RTTIME 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const RLIMIT_RTTIME: usize = 15;
// LINUX_RLIMIT64_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const LINUX_RLIMIT64_SIZE: usize = 16;
// LINUX_RUSAGE_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const LINUX_RUSAGE_SIZE: usize = 144;
// LINUX_SIGINFO_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const LINUX_SIGINFO_SIZE: usize = 128;
// LINUX_SIGINFO_SIGNO_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
pub(super) const LINUX_SIGINFO_SIGNO_OFFSET: usize = 0;
// LINUX_SIGINFO_ERRNO_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
pub(super) const LINUX_SIGINFO_ERRNO_OFFSET: usize = 4;
// LINUX_SIGINFO_CODE_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
pub(super) const LINUX_SIGINFO_CODE_OFFSET: usize = 8;
// LINUX_SIGINFO_PID_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
pub(super) const LINUX_SIGINFO_PID_OFFSET: usize = 16;
// LINUX_SIGINFO_UID_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
pub(super) const LINUX_SIGINFO_UID_OFFSET: usize = 20;
// LINUX_SIGINFO_STATUS_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
pub(super) const LINUX_SIGINFO_STATUS_OFFSET: usize = 24;
// SI_QUEUE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const SI_QUEUE: i32 = -1;
// SI_TKILL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const SI_TKILL: i32 = -6;
// SI_MESGQ 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const SI_MESGQ: i32 = -3;
// CLD_EXITED 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const CLD_EXITED: i32 = 1;
// CLD_KILLED 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const CLD_KILLED: i32 = 2;
// LINUX_SYSINFO_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const LINUX_SYSINFO_SIZE: usize = 112;
// SYSINFO_TOTAL_RAM 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const SYSINFO_TOTAL_RAM: u64 = 64 * 1024 * 1024;
// SYSINFO_FREE_RAM 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const SYSINFO_FREE_RAM: u64 = 32 * 1024 * 1024;
// SYSINFO_SHARED_RAM 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const SYSINFO_SHARED_RAM: u64 = 0;
// SYSINFO_BUFFER_RAM 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const SYSINFO_BUFFER_RAM: u64 = 0;
// SYSINFO_TOTAL_SWAP 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const SYSINFO_TOTAL_SWAP: u64 = 0;
// SYSINFO_FREE_SWAP 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const SYSINFO_FREE_SWAP: u64 = 0;
// SYSINFO_TOTAL_HIGH 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const SYSINFO_TOTAL_HIGH: u64 = 0;
// SYSINFO_FREE_HIGH 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const SYSINFO_FREE_HIGH: u64 = 0;
// SYSINFO_MEM_UNIT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const SYSINFO_MEM_UNIT: u32 = 1;
// ITIMER_REAL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const ITIMER_REAL: usize = 0;
// ITIMER_VIRTUAL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const ITIMER_VIRTUAL: usize = 1;
// ITIMER_PROF 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const ITIMER_PROF: usize = 2;
// LINUX_ITIMERVAL_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const LINUX_ITIMERVAL_SIZE: usize = 32;
// LINUX_ITIMERSPEC_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const LINUX_ITIMERSPEC_SIZE: usize = 32;
// CLOCK_REALTIME 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const CLOCK_REALTIME: usize = 0;
// CLOCK_MONOTONIC 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const CLOCK_MONOTONIC: usize = 1;
// CLOCK_PROCESS_CPUTIME_ID 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const CLOCK_PROCESS_CPUTIME_ID: usize = 2;
// CLOCK_THREAD_CPUTIME_ID 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const CLOCK_THREAD_CPUTIME_ID: usize = 3;
// CLOCK_MONOTONIC_RAW 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const CLOCK_MONOTONIC_RAW: usize = 4;
// CLOCK_REALTIME_COARSE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const CLOCK_REALTIME_COARSE: usize = 5;
// CLOCK_MONOTONIC_COARSE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const CLOCK_MONOTONIC_COARSE: usize = 6;
// CLOCK_BOOTTIME 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const CLOCK_BOOTTIME: usize = 7;
// CLOCK_TAI 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const CLOCK_TAI: usize = 11;
// TIMER_ABSTIME 是架构定时器相关常量，用来配置周期中断或清除计时器状态。
pub(super) const TIMER_ABSTIME: usize = 1;
// SCHED_OTHER 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const SCHED_OTHER: usize = 0;
// SCHED_FIFO 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const SCHED_FIFO: usize = 1;
// SCHED_RR 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const SCHED_RR: usize = 2;
// SCHED_BATCH 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const SCHED_BATCH: usize = 3;
// SCHED_IDLE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const SCHED_IDLE: usize = 5;
// SCHED_DEADLINE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const SCHED_DEADLINE: usize = 6;
// SCHED_RESET_ON_FORK 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const SCHED_RESET_ON_FORK: usize = 0x4000_0000;
// FUTEX_WAIT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const FUTEX_WAIT: usize = 0;
// FUTEX_WAKE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const FUTEX_WAKE: usize = 1;
// FUTEX_REQUEUE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const FUTEX_REQUEUE: usize = 3;
// FUTEX_CMP_REQUEUE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const FUTEX_CMP_REQUEUE: usize = 4;
// FUTEX_WAKE_OP 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const FUTEX_WAKE_OP: usize = 5;
// FUTEX_WAIT_BITSET 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const FUTEX_WAIT_BITSET: usize = 9;
// FUTEX_WAKE_BITSET 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const FUTEX_WAKE_BITSET: usize = 10;
// FUTEX_PRIVATE_FLAG 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const FUTEX_PRIVATE_FLAG: usize = 128;
// FUTEX_CLOCK_REALTIME 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const FUTEX_CLOCK_REALTIME: usize = 256;
// FUTEX_CMD_MASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub(super) const FUTEX_CMD_MASK: usize = !(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);
// FUTEX_WORD_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
pub(super) const FUTEX_WORD_SIZE: usize = core::mem::size_of::<u32>();
// FUTEX_BITSET_MATCH_ANY 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const FUTEX_BITSET_MATCH_ANY: usize = u32::MAX as usize;
// FUTEX_OP_SET 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const FUTEX_OP_SET: usize = 0;
// FUTEX_OP_ADD 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const FUTEX_OP_ADD: usize = 1;
// FUTEX_OP_OR 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const FUTEX_OP_OR: usize = 2;
// FUTEX_OP_ANDN 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const FUTEX_OP_ANDN: usize = 3;
// FUTEX_OP_XOR 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const FUTEX_OP_XOR: usize = 4;
// FUTEX_OP_OPARG_SHIFT 表示地址或页布局参数，底层地址计算必须和它保持一致。
pub(super) const FUTEX_OP_OPARG_SHIFT: usize = 8;
// FUTEX_OP_CMP_EQ 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const FUTEX_OP_CMP_EQ: usize = 0;
// FUTEX_OP_CMP_NE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const FUTEX_OP_CMP_NE: usize = 1;
// FUTEX_OP_CMP_LT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const FUTEX_OP_CMP_LT: usize = 2;
// FUTEX_OP_CMP_LE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const FUTEX_OP_CMP_LE: usize = 3;
// FUTEX_OP_CMP_GT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const FUTEX_OP_CMP_GT: usize = 4;
// FUTEX_OP_CMP_GE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const FUTEX_OP_CMP_GE: usize = 5;

// SYS_IO_SETUP 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_IO_SETUP: usize = 0;
// SYS_IO_DESTROY 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_IO_DESTROY: usize = 1;
// SYS_IO_SUBMIT 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_IO_SUBMIT: usize = 2;
// SYS_IO_CANCEL 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_IO_CANCEL: usize = 3;
// SYS_IO_GETEVENTS 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_IO_GETEVENTS: usize = 4;
// SYS_SETXATTR 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SETXATTR: usize = 5;
// SYS_LSETXATTR 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_LSETXATTR: usize = 6;
// SYS_FSETXATTR 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_FSETXATTR: usize = 7;
// SYS_GETXATTR 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_GETXATTR: usize = 8;
// SYS_LGETXATTR 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_LGETXATTR: usize = 9;
// SYS_FGETXATTR 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_FGETXATTR: usize = 10;
// SYS_LISTXATTR 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_LISTXATTR: usize = 11;
// SYS_LLISTXATTR 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_LLISTXATTR: usize = 12;
// SYS_FLISTXATTR 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_FLISTXATTR: usize = 13;
// SYS_REMOVEXATTR 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_REMOVEXATTR: usize = 14;
// SYS_LREMOVEXATTR 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_LREMOVEXATTR: usize = 15;
// SYS_FREMOVEXATTR 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_FREMOVEXATTR: usize = 16;
// SYS_GETCWD 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_GETCWD: usize = 17;
// SYS_EVENTFD2 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_EVENTFD2: usize = 19;
// SYS_EPOLL_CREATE1 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_EPOLL_CREATE1: usize = 20;
// SYS_EPOLL_CTL 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_EPOLL_CTL: usize = 21;
// SYS_EPOLL_PWAIT 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_EPOLL_PWAIT: usize = 22;
// SYS_DUP 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_DUP: usize = 23;
// SYS_DUP3 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_DUP3: usize = 24;
// SYS_FCNTL 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_FCNTL: usize = 25;
// SYS_INOTIFY_INIT1 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_INOTIFY_INIT1: usize = 26;
// SYS_INOTIFY_ADD_WATCH 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_INOTIFY_ADD_WATCH: usize = 27;
// SYS_INOTIFY_RM_WATCH 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_INOTIFY_RM_WATCH: usize = 28;
// SYS_IOCTL 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_IOCTL: usize = 29;
// SYS_IOPRIO_SET 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_IOPRIO_SET: usize = 30;
// SYS_IOPRIO_GET 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_IOPRIO_GET: usize = 31;
// SYS_FLOCK 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_FLOCK: usize = 32;
// SYS_MKNODAT 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_MKNODAT: usize = 33;
// SYS_MKDIRAT 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_MKDIRAT: usize = 34;
// SYS_UNLINKAT 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_UNLINKAT: usize = 35;
// SYS_SYMLINKAT 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SYMLINKAT: usize = 36;
// SYS_LINKAT 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_LINKAT: usize = 37;
// SYS_RENAMEAT 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_RENAMEAT: usize = 38;
// SYS_UMOUNT2 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_UMOUNT2: usize = 39;
// SYS_MOUNT 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_MOUNT: usize = 40;
// SYS_STATFS 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_STATFS: usize = 43;
// SYS_FSTATFS 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_FSTATFS: usize = 44;
// SYS_TRUNCATE 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_TRUNCATE: usize = 45;
// SYS_FTRUNCATE 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_FTRUNCATE: usize = 46;
// SYS_FALLOCATE 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_FALLOCATE: usize = 47;
// SYS_FACCESSAT 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_FACCESSAT: usize = 48;
// SYS_CHDIR 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_CHDIR: usize = 49;
// SYS_FCHDIR 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_FCHDIR: usize = 50;
// SYS_CHROOT 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_CHROOT: usize = 51;
// SYS_FCHMOD 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_FCHMOD: usize = 52;
// SYS_FCHMODAT 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_FCHMODAT: usize = 53;
// SYS_FCHOWNAT 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_FCHOWNAT: usize = 54;
// SYS_FCHOWN 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_FCHOWN: usize = 55;
// SYS_OPENAT 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_OPENAT: usize = 56;
// SYS_CLOSE 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_CLOSE: usize = 57;
// SYS_PIPE2 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_PIPE2: usize = 59;
// SYS_GETDENTS64 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_GETDENTS64: usize = 61;
// SYS_LSEEK 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_LSEEK: usize = 62;
// SYS_READ 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_READ: usize = 63;
// SYS_WRITE 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_WRITE: usize = 64;
// SYS_READV 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_READV: usize = 65;
// SYS_WRITEV 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_WRITEV: usize = 66;
// SYS_PREAD64 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_PREAD64: usize = 67;
// SYS_PWRITE64 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_PWRITE64: usize = 68;
// SYS_PREADV 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_PREADV: usize = 69;
// SYS_PWRITEV 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_PWRITEV: usize = 70;
// SYS_SENDFILE 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SENDFILE: usize = 71;
// SYS_PSELECT6 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_PSELECT6: usize = 72;
// SYS_PPOLL 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_PPOLL: usize = 73;
// SYS_SIGNALFD4 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SIGNALFD4: usize = 74;
// SYS_VMSPLICE 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_VMSPLICE: usize = 75;
// SYS_SPLICE 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SPLICE: usize = 76;
// SYS_TEE 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_TEE: usize = 77;
// SYS_READLINKAT 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_READLINKAT: usize = 78;
// SYS_NEWFSTATAT 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_NEWFSTATAT: usize = 79;
// SYS_FSTAT 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_FSTAT: usize = 80;
// SYS_SYNC 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SYNC: usize = 81;
// SYS_FSYNC 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_FSYNC: usize = 82;
// SYS_FDATASYNC 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_FDATASYNC: usize = 83;
// SYS_SYNC_FILE_RANGE 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SYNC_FILE_RANGE: usize = 84;
// SYS_TIMERFD_CREATE 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_TIMERFD_CREATE: usize = 85;
// SYS_TIMERFD_SETTIME 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_TIMERFD_SETTIME: usize = 86;
// SYS_TIMERFD_GETTIME 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_TIMERFD_GETTIME: usize = 87;
// SYS_UTIMENSAT 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_UTIMENSAT: usize = 88;
// SYS_CAPGET 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_CAPGET: usize = 90;
// SYS_CAPSET 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_CAPSET: usize = 91;
// SYS_PERSONALITY 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_PERSONALITY: usize = 92;
// SYS_EXIT 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_EXIT: usize = 93;
// SYS_EXIT_GROUP 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_EXIT_GROUP: usize = 94;
// SYS_SET_TID_ADDRESS 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SET_TID_ADDRESS: usize = 96;
// SYS_FUTEX 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_FUTEX: usize = 98;
// SYS_SET_ROBUST_LIST 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SET_ROBUST_LIST: usize = 99;
// SYS_GET_ROBUST_LIST 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_GET_ROBUST_LIST: usize = 100;
// SYS_NANOSLEEP 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_NANOSLEEP: usize = 101;
// SYS_GETITIMER 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_GETITIMER: usize = 102;
// SYS_SETITIMER 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SETITIMER: usize = 103;
// SYS_CLOCK_GETTIME 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_CLOCK_GETTIME: usize = 113;
// SYS_CLOCK_GETRES 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_CLOCK_GETRES: usize = 114;
// SYS_CLOCK_NANOSLEEP 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_CLOCK_NANOSLEEP: usize = 115;
// SYS_SYSLOG 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SYSLOG: usize = 116;
// SYS_SCHED_SETPARAM 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SCHED_SETPARAM: usize = 118;
// SYS_SCHED_SETSCHEDULER 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SCHED_SETSCHEDULER: usize = 119;
// SYS_SCHED_GETSCHEDULER 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SCHED_GETSCHEDULER: usize = 120;
// SYS_SCHED_GETPARAM 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SCHED_GETPARAM: usize = 121;
// SYS_SCHED_SETAFFINITY 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SCHED_SETAFFINITY: usize = 122;
// SYS_SCHED_GETAFFINITY 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SCHED_GETAFFINITY: usize = 123;
// SYS_SCHED_YIELD 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SCHED_YIELD: usize = 124;
// SYS_SCHED_GET_PRIORITY_MAX 固定长度或数量边界，相关检查统一引用这个约束。
pub const SYS_SCHED_GET_PRIORITY_MAX: usize = 125;
// SYS_SCHED_GET_PRIORITY_MIN 固定长度或数量边界，相关检查统一引用这个约束。
pub const SYS_SCHED_GET_PRIORITY_MIN: usize = 126;
// SYS_SCHED_RR_GET_INTERVAL 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SCHED_RR_GET_INTERVAL: usize = 127;
// SYS_KILL 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_KILL: usize = 129;
// SYS_TKILL 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_TKILL: usize = 130;
// SYS_TGKILL 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_TGKILL: usize = 131;
// SYS_SIGALTSTACK 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SIGALTSTACK: usize = 132;
// SYS_RT_SIGSUSPEND 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_RT_SIGSUSPEND: usize = 133;
// SYS_RT_SIGACTION 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_RT_SIGACTION: usize = 134;
// SYS_RT_SIGPROCMASK 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_RT_SIGPROCMASK: usize = 135;
// SYS_RT_SIGPENDING 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_RT_SIGPENDING: usize = 136;
// SYS_RT_SIGTIMEDWAIT 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_RT_SIGTIMEDWAIT: usize = 137;
// SYS_RT_SIGRETURN 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_RT_SIGRETURN: usize = 139;
// SYS_SETPRIORITY 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SETPRIORITY: usize = 140;
// SYS_GETPRIORITY 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_GETPRIORITY: usize = 141;
// SYS_SETREGID 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SETREGID: usize = 143;
// SYS_SETGID 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SETGID: usize = 144;
// SYS_SETREUID 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SETREUID: usize = 145;
// SYS_SETUID 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SETUID: usize = 146;
// SYS_SETRESUID 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SETRESUID: usize = 147;
// SYS_GETRESUID 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_GETRESUID: usize = 148;
// SYS_SETRESGID 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SETRESGID: usize = 149;
// SYS_GETRESGID 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_GETRESGID: usize = 150;
// SYS_SETFSUID 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SETFSUID: usize = 151;
// SYS_SETFSGID 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SETFSGID: usize = 152;
// SYS_TIMES 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_TIMES: usize = 153;
// SYS_SETPGID 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SETPGID: usize = 154;
// SYS_GETPGID 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_GETPGID: usize = 155;
// SYS_GETSID 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_GETSID: usize = 156;
// SYS_SETSID 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SETSID: usize = 157;
// SYS_GETGROUPS 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_GETGROUPS: usize = 158;
// SYS_SETGROUPS 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SETGROUPS: usize = 159;
// SYS_UNAME 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_UNAME: usize = 160;
// SYS_SETHOSTNAME 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SETHOSTNAME: usize = 161;
// SYS_SETDOMAINNAME 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SETDOMAINNAME: usize = 162;
// SYS_GETRLIMIT 固定长度或数量边界，相关检查统一引用这个约束。
pub const SYS_GETRLIMIT: usize = 163;
// SYS_SETRLIMIT 固定长度或数量边界，相关检查统一引用这个约束。
pub const SYS_SETRLIMIT: usize = 164;
// SYS_GETRUSAGE 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_GETRUSAGE: usize = 165;
// SYS_UMASK 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_UMASK: usize = 166;
// SYS_PRCTL 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_PRCTL: usize = 167;
// SYS_GETCPU 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_GETCPU: usize = 168;
// SYS_GETTIMEOFDAY 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_GETTIMEOFDAY: usize = 169;
// SYS_SET_TIMEOFDAY 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SET_TIMEOFDAY: usize = 170;
// SYS_ADJTIMEX 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_ADJTIMEX: usize = 171;
// SYS_MQ_OPEN 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_MQ_OPEN: usize = 180;
// SYS_MQ_UNLINK 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_MQ_UNLINK: usize = 181;
// SYS_MQ_TIMEDSEND 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_MQ_TIMEDSEND: usize = 182;
// SYS_MQ_TIMEDRECEIVE 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_MQ_TIMEDRECEIVE: usize = 183;
// SYS_MQ_NOTIFY 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_MQ_NOTIFY: usize = 184;
// SYS_MQ_GETSETATTR 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_MQ_GETSETATTR: usize = 185;
// SYS_GETPID 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_GETPID: usize = 172;
// SYS_GETPPID 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_GETPPID: usize = 173;
// SYS_GETUID 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_GETUID: usize = 174;
// SYS_GETEUID 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_GETEUID: usize = 175;
// SYS_GETGID 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_GETGID: usize = 176;
// SYS_GETEGID 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_GETEGID: usize = 177;
// SYS_GETTID 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_GETTID: usize = 178;
// SYS_SYSINFO 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SYSINFO: usize = 179;
// SYS_MSGGET 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_MSGGET: usize = 186;
// SYS_MSGCTL 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_MSGCTL: usize = 187;
// SYS_MSGRCV 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_MSGRCV: usize = 188;
// SYS_MSGSND 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_MSGSND: usize = 189;
// SYS_SEMGET 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SEMGET: usize = 190;
// SYS_SEMCTL 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SEMCTL: usize = 191;
// SYS_SEMTIMEDOP 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SEMTIMEDOP: usize = 192;
// SYS_SEMOP 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SEMOP: usize = 193;
// SYS_SOCKET 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SOCKET: usize = 198;
// SYS_SOCKETPAIR 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SOCKETPAIR: usize = 199;
// SYS_BIND 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_BIND: usize = 200;
// SYS_LISTEN 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_LISTEN: usize = 201;
// SYS_ACCEPT 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_ACCEPT: usize = 202;
// SYS_CONNECT 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_CONNECT: usize = 203;
// SYS_GETSOCKNAME 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_GETSOCKNAME: usize = 204;
// SYS_GETPEERNAME 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_GETPEERNAME: usize = 205;
// SYS_SENDTO 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SENDTO: usize = 206;
// SYS_RECVFROM 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_RECVFROM: usize = 207;
// SYS_SETSOCKOPT 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SETSOCKOPT: usize = 208;
// SYS_GETSOCKOPT 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_GETSOCKOPT: usize = 209;
// SYS_SHUTDOWN 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SHUTDOWN: usize = 210;
// SYS_SENDMSG 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SENDMSG: usize = 211;
// SYS_RECVMSG 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_RECVMSG: usize = 212;
// SYS_READAHEAD 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_READAHEAD: usize = 213;
// SYS_BRK 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_BRK: usize = 214;
// SYS_MUNMAP 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_MUNMAP: usize = 215;
// SYS_MREMAP 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_MREMAP: usize = 216;
// SYS_ADD_KEY 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_ADD_KEY: usize = 217;
// SYS_REQUEST_KEY 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_REQUEST_KEY: usize = 218;
// SYS_KEYCTL 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_KEYCTL: usize = 219;
// SYS_CLONE 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_CLONE: usize = 220;
// SYS_EXECVE 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_EXECVE: usize = 221;
// SYS_MMAP 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_MMAP: usize = 222;
// SYS_FADVISE64 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_FADVISE64: usize = 223;
// SYS_MPROTECT 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_MPROTECT: usize = 226;
// SYS_MSYNC 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_MSYNC: usize = 227;
// SYS_MLOCK 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_MLOCK: usize = 228;
// SYS_MUNLOCK 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_MUNLOCK: usize = 229;
// SYS_MLOCKALL 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_MLOCKALL: usize = 230;
// SYS_MUNLOCKALL 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_MUNLOCKALL: usize = 231;
// SYS_MINCORE 固定长度或数量边界，相关检查统一引用这个约束。
pub const SYS_MINCORE: usize = 232;
// SYS_MADVISE 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_MADVISE: usize = 233;
// SYS_MBIND 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_MBIND: usize = 235;
// SYS_GET_MEMPOLICY 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_GET_MEMPOLICY: usize = 236;
// SYS_SET_MEMPOLICY 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SET_MEMPOLICY: usize = 237;
// SYS_MIGRATE_PAGES 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_MIGRATE_PAGES: usize = 238;
// SYS_MOVE_PAGES 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_MOVE_PAGES: usize = 239;
// SYS_ACCEPT4 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_ACCEPT4: usize = 242;
// SYS_RECVMMSG 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_RECVMMSG: usize = 243;
// SYS_WAITID 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_WAITID: usize = 95;
// SYS_WAIT4 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_WAIT4: usize = 260;
// WNOHANG 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const WNOHANG: usize = 1;
// WUNTRACED 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const WUNTRACED: usize = 2;
// WEXITED 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const WEXITED: usize = 4;
// WCONTINUED 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const WCONTINUED: usize = 8;
// WNOWAIT 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const WNOWAIT: usize = 0x0100_0000;
// WNOTHREAD 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const WNOTHREAD: usize = 0x2000_0000;
// WALL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const WALL: usize = 0x4000_0000;
// WCLONE 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const WCLONE: usize = 0x8000_0000;
// SUPPORTED_WAIT_OPTIONS 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const SUPPORTED_WAIT_OPTIONS: usize =
    WNOHANG | WUNTRACED | WCONTINUED | WNOTHREAD | WALL | WCLONE;
// SUPPORTED_WAITID_OPTIONS 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const SUPPORTED_WAITID_OPTIONS: usize =
    WNOHANG | WUNTRACED | WEXITED | WCONTINUED | WNOWAIT | WNOTHREAD | WALL | WCLONE;
// WAITID_P_ALL 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const WAITID_P_ALL: usize = 0;
// WAITID_P_PID 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const WAITID_P_PID: usize = 1;
// WAITID_P_PGID 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const WAITID_P_PGID: usize = 2;
// WAITID_P_PIDFD 是系统调用兼容层依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub(super) const WAITID_P_PIDFD: usize = 3;
// SYS_PRLIMIT64 固定长度或数量边界，相关检查统一引用这个约束。
pub const SYS_PRLIMIT64: usize = 261;
// SYS_NAME_TO_HANDLE_AT 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_NAME_TO_HANDLE_AT: usize = 264;
// SYS_OPEN_BY_HANDLE_AT 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_OPEN_BY_HANDLE_AT: usize = 265;
// SYS_CLOCK_ADJTIME 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_CLOCK_ADJTIME: usize = 266;
// SYS_SYNCFS 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SYNCFS: usize = 267;
// SYS_SENDMMSG 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SENDMMSG: usize = 269;
// SYS_PROCESS_VM_READV 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_PROCESS_VM_READV: usize = 270;
// SYS_PROCESS_VM_WRITEV 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_PROCESS_VM_WRITEV: usize = 271;
// SYS_KCMP 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_KCMP: usize = 272;
// SYS_SCHED_SETATTR 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SCHED_SETATTR: usize = 274;
// SYS_SCHED_GETATTR 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SCHED_GETATTR: usize = 275;
// SYS_RENAMEAT2 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_RENAMEAT2: usize = 276;
// SYS_GETRANDOM 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_GETRANDOM: usize = 278;
// SYS_MEMFD_CREATE 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_MEMFD_CREATE: usize = 279;
// SYS_EXECVEAT 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_EXECVEAT: usize = 281;
// SYS_MEMBARRIER 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_MEMBARRIER: usize = 283;
// SYS_MLOCK2 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_MLOCK2: usize = 284;
// SYS_COPY_FILE_RANGE 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_COPY_FILE_RANGE: usize = 285;
// SYS_PREADV2 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_PREADV2: usize = 286;
// SYS_PWRITEV2 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_PWRITEV2: usize = 287;
// SYS_STATX 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_STATX: usize = 291;
// SYS_IO_PGETEVENTS 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_IO_PGETEVENTS: usize = 292;
// SYS_RSEQ 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_RSEQ: usize = 293;
// SYS_PIDFD_SEND_SIGNAL 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_PIDFD_SEND_SIGNAL: usize = 424;
// SYS_PIDFD_OPEN 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_PIDFD_OPEN: usize = 434;
// SYS_CLONE3 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_CLONE3: usize = 435;
// SYS_CLOSE_RANGE 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_CLOSE_RANGE: usize = 436;
// SYS_OPENAT2 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_OPENAT2: usize = 437;
// SYS_PIDFD_GETFD 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_PIDFD_GETFD: usize = 438;
// SYS_FACCESSAT2 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_FACCESSAT2: usize = 439;
// SYS_EPOLL_PWAIT2 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_EPOLL_PWAIT2: usize = 441;
// SYS_SET_MEMPOLICY_HOME_NODE 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_SET_MEMPOLICY_HOME_NODE: usize = 450;
// SYS_FCHMODAT2 记录 Linux 系统调用号，分发表用它把 trap 参数路由到具体处理函数。
pub const SYS_FCHMODAT2: usize = 452;
