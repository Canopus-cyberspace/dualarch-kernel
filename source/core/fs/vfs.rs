//! Minimal VFS surface for file-backed exec and runtime-owned writable overlay state.

use crate::core::block::{BlockCache, BlockIoError, BlockProvider};
use crate::core::random::fill_pseudorandom;
use crate::core::task::{
    single_parent_pid, single_pid, single_proc_count, single_proc_pid_at, single_proc_snapshot,
    single_resource_limit, single_user_vma_map_snapshot, single_user_vma_mapped_bytes, Pid,
    ProcessCredentials, ResourceLimitKind, SingleProcSnapshot, UserVmaMapEntry,
};
use crate::core::time::{
    current_monotonic_micros, current_time_value, LINUX_CLOCK_TICKS_PER_SECOND,
};

use super::ext4::{Ext4Error, Ext4File, Ext4Scratch, Ext4Volume};
#[cfg(test)]
use super::fd::message_queue_reset_limits;
use super::fd::{
    message_queue_limit, message_queue_message_limit, message_queue_message_size_limit,
    message_queue_set_limit, message_queue_set_message_limit, message_queue_set_message_size_limit,
    EpollEvent, EpollInterest, FdError, FileFlockWaitKey, FileRecordLock, FileRecordLockRequest,
    FileRecordLockWaitKey, FlockOperation, MessageQueueAttributes, MessageQueueCreateAttr,
    MessageQueueNotification, MessageQueueReceiveResult, MessageQueueSendResult,
    OpenFileDescription, OpenOptions, SocketBooleanOption, SocketDomain, SocketEndpoint,
    SocketInfo, SocketIntegerOption, SocketLinger, SocketPeerCredentials, SocketReceiveMode,
    SocketReceiveResult, SocketShutdown, SocketType, TimerFdSpec, FD_TABLE_CAPACITY,
    SOCKET_BIND_DEVICE_BYTES, SOCKET_TIMEVAL_BYTES,
};

// 引入 builtin 子模块，将builtin 相关逻辑从当前入口拆开。
mod builtin;
// 引入 mount 子模块，将mount 相关逻辑从当前入口拆开。
mod mount;
// 引入 overlay 子模块，将overlay 相关逻辑从当前入口拆开。
mod overlay;
// 引入 proc 子模块，将proc 相关逻辑从当前入口拆开。
mod proc;

// 引入 metadata 子模块，将metadata 相关逻辑从当前入口拆开。
mod metadata;
// 引入 path 子模块，将path 相关逻辑从当前入口拆开。
mod path;

pub use metadata::{
    FileIdentity, VfsDirEntry, VfsDirEntryKind, VfsFileTimes, VfsIoctl, VfsNodeKind, VfsStat,
    VfsTimestamp,
};
pub use path::{resolve_path, VfsPath, VfsPathBuffer};
use path::{validate_mount_text, validate_path, validate_symlink_target};

pub use builtin::*;
pub use mount::{VfsMountRecord, VfsMountTable};
use overlay::blocks_for_len;
pub use overlay::WritableOverlay;
pub use proc::*;

// VFS_NAME_MAX 固定长度或数量边界，相关检查统一引用这个约束。
pub const VFS_NAME_MAX: usize = 255;
// VFS_PATH_MAX 固定长度或数量边界，相关检查统一引用这个约束。
pub const VFS_PATH_MAX: usize = 256;
// VFS_OVERLAY_DIR_CAPACITY 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const VFS_OVERLAY_DIR_CAPACITY: usize = 128;
// VFS_OVERLAY_FILE_CAPACITY 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const VFS_OVERLAY_FILE_CAPACITY: usize = 128;
// VFS_OVERLAY_WHITEOUT_CAPACITY 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const VFS_OVERLAY_WHITEOUT_CAPACITY: usize = 4096;
// VFS_OVERLAY_FILE_BLOCK_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const VFS_OVERLAY_FILE_BLOCK_BYTES: usize = 4096;
// VFS_OVERLAY_FILE_BLOCK_CAPACITY 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const VFS_OVERLAY_FILE_BLOCK_CAPACITY: usize = 4096;
// VFS_OVERLAY_FILE_BLOCKS_PER_FILE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const VFS_OVERLAY_FILE_BLOCKS_PER_FILE: usize = 2048;
// VFS_OVERLAY_FILE_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const VFS_OVERLAY_FILE_BYTES: usize =
    VFS_OVERLAY_FILE_BLOCK_BYTES * VFS_OVERLAY_FILE_BLOCKS_PER_FILE;
// VFS_OVERLAY_FILE_BLOCK_NONE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const VFS_OVERLAY_FILE_BLOCK_NONE: usize = usize::MAX;
// VFS_OVERLAY_XATTR_CAPACITY 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const VFS_OVERLAY_XATTR_CAPACITY: usize = 128;
// VFS_OVERLAY_XATTR_VALUE_MAX 固定长度或数量边界，相关检查统一引用这个约束。
pub const VFS_OVERLAY_XATTR_VALUE_MAX: usize = 256;
// VFS_MOUNT_CAPACITY 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const VFS_MOUNT_CAPACITY: usize = 8;

// MmapFileBacking 封装文件资源状态，让权限、偏移和底层对象生命周期一起维护。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MmapFileBacking {
    identity: FileIdentity,
}

// 集中实现 MmapFileBacking 的方法，确保字段不变量只在类型内部被维护。
impl MmapFileBacking {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(identity: FileIdentity) -> Self {
        Self { identity }
    }

    // 返回 identity 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn identity(self) -> FileIdentity {
        self.identity
    }
}

// VFS_BUILTIN_PROC_DIR_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_DIR_INODE: u32 = 0x7000_0001;
// VFS_BUILTIN_PROC_MOUNTS_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_MOUNTS_INODE: u32 = 0x7000_0002;
// VFS_BUILTIN_PROC_MEMINFO_INODE 固定长度或数量边界，相关检查统一引用这个约束。
const VFS_BUILTIN_PROC_MEMINFO_INODE: u32 = 0x7000_0003;
// VFS_BUILTIN_DEV_DIR_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_DEV_DIR_INODE: u32 = 0x7000_0004;
// VFS_BUILTIN_DEV_NULL_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_DEV_NULL_INODE: u32 = 0x7000_0005;
// VFS_BUILTIN_DEV_MISC_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_DEV_MISC_INODE: u32 = 0x7000_0006;
// VFS_BUILTIN_DEV_RTC_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_DEV_RTC_INODE: u32 = 0x7000_0007;
// VFS_BUILTIN_DEV_ZERO_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_DEV_ZERO_INODE: u32 = 0x7000_0008;
// VFS_BUILTIN_DEV_TTY_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_DEV_TTY_INODE: u32 = 0x7000_0009;
// VFS_BUILTIN_DEV_CONSOLE_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_DEV_CONSOLE_INODE: u32 = 0x7000_000a;
// VFS_BUILTIN_DEV_URANDOM_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_DEV_URANDOM_INODE: u32 = 0x7000_000b;
// VFS_BUILTIN_PROC_CPUINFO_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_CPUINFO_INODE: u32 = 0x7000_000c;
// VFS_BUILTIN_PROC_UPTIME_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_UPTIME_INODE: u32 = 0x7000_000d;
const VFS_BUILTIN_PROC_DUALARCH_INODE: u32 = 0x7000_00a0;
// VFS_BUILTIN_PROC_SELF_DIR_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SELF_DIR_INODE: u32 = 0x7000_000e;
// VFS_BUILTIN_PROC_SELF_STATUS_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SELF_STATUS_INODE: u32 = 0x7000_000f;
// VFS_BUILTIN_PROC_SELF_STAT_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SELF_STAT_INODE: u32 = 0x7000_0010;
// VFS_BUILTIN_PROC_PID_DIR_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_PID_DIR_INODE: u32 = 0x7000_0011;
// VFS_BUILTIN_PROC_PID_STATUS_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_PID_STATUS_INODE: u32 = 0x7000_0012;
// VFS_BUILTIN_PROC_PID_STAT_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_PID_STAT_INODE: u32 = 0x7000_0013;
// VFS_BUILTIN_PROC_SELF_FD_DIR_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SELF_FD_DIR_INODE: u32 = 0x7000_0014;
// VFS_BUILTIN_PROC_PID_FD_DIR_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_PID_FD_DIR_INODE: u32 = 0x7000_0015;
// VFS_BUILTIN_DEV_FD_LINK_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_DEV_FD_LINK_INODE: u32 = 0x7000_0016;
// VFS_BUILTIN_DEV_STDIN_LINK_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_DEV_STDIN_LINK_INODE: u32 = 0x7000_0017;
// VFS_BUILTIN_DEV_STDOUT_LINK_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_DEV_STDOUT_LINK_INODE: u32 = 0x7000_0018;
// VFS_BUILTIN_DEV_STDERR_LINK_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_DEV_STDERR_LINK_INODE: u32 = 0x7000_0019;
// VFS_BUILTIN_PROC_SELF_CMDLINE_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SELF_CMDLINE_INODE: u32 = 0x7000_001a;
// VFS_BUILTIN_PROC_PID_CMDLINE_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_PID_CMDLINE_INODE: u32 = 0x7000_001b;
// VFS_BUILTIN_PROC_STAT_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_STAT_INODE: u32 = 0x7000_001c;
// VFS_BUILTIN_PROC_LOADAVG_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_LOADAVG_INODE: u32 = 0x7000_001d;
// VFS_BUILTIN_PROC_VERSION_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_VERSION_INODE: u32 = 0x7000_001e;
// VFS_BUILTIN_PROC_SYS_DIR_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_DIR_INODE: u32 = 0x7000_001f;
// VFS_BUILTIN_PROC_SYS_FS_DIR_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_FS_DIR_INODE: u32 = 0x7000_0020;
// VFS_BUILTIN_PROC_SYS_FS_MQUEUE_DIR_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_FS_MQUEUE_DIR_INODE: u32 = 0x7000_0021;
// VFS_BUILTIN_PROC_SYS_FS_MQUEUE_QUEUES_MAX_INODE 固定长度或数量边界，相关检查统一引用这个约束。
const VFS_BUILTIN_PROC_SYS_FS_MQUEUE_QUEUES_MAX_INODE: u32 = 0x7000_0022;
// VFS_BUILTIN_PROC_SYS_FS_MQUEUE_MSG_MAX_INODE 固定长度或数量边界，相关检查统一引用这个约束。
const VFS_BUILTIN_PROC_SYS_FS_MQUEUE_MSG_MAX_INODE: u32 = 0x7000_0023;
// VFS_BUILTIN_PROC_SYS_FS_MQUEUE_MSGSIZE_MAX_INODE 固定长度或数量边界，相关检查统一引用这个约束。
const VFS_BUILTIN_PROC_SYS_FS_MQUEUE_MSGSIZE_MAX_INODE: u32 = 0x7000_0024;
// VFS_BUILTIN_DEV_SHM_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_DEV_SHM_INODE: u32 = 0x7000_0025;
// VFS_BUILTIN_PROC_FILESYSTEMS_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_FILESYSTEMS_INODE: u32 = 0x7000_0026;
// VFS_BUILTIN_PROC_SELF_LIMITS_INODE 固定长度或数量边界，相关检查统一引用这个约束。
const VFS_BUILTIN_PROC_SELF_LIMITS_INODE: u32 = 0x7000_0027;
// VFS_BUILTIN_PROC_PID_LIMITS_INODE 固定长度或数量边界，相关检查统一引用这个约束。
const VFS_BUILTIN_PROC_PID_LIMITS_INODE: u32 = 0x7000_0028;
// VFS_BUILTIN_PROC_SELF_STATM_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SELF_STATM_INODE: u32 = 0x7000_0029;
// VFS_BUILTIN_PROC_PID_STATM_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_PID_STATM_INODE: u32 = 0x7000_002a;
// VFS_BUILTIN_PROC_SELF_FDINFO_DIR_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SELF_FDINFO_DIR_INODE: u32 = 0x7000_002b;
// VFS_BUILTIN_PROC_PID_FDINFO_DIR_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_PID_FDINFO_DIR_INODE: u32 = 0x7000_002c;
// VFS_BUILTIN_PROC_SELF_MAPS_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SELF_MAPS_INODE: u32 = 0x7000_002d;
// VFS_BUILTIN_PROC_PID_MAPS_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_PID_MAPS_INODE: u32 = 0x7000_002e;
// VFS_BUILTIN_PROC_SELF_MOUNTS_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SELF_MOUNTS_INODE: u32 = 0x7000_0077;
// VFS_BUILTIN_PROC_PID_MOUNTS_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_PID_MOUNTS_INODE: u32 = 0x7000_0078;
// VFS_BUILTIN_PROC_SELF_MOUNTINFO_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SELF_MOUNTINFO_INODE: u32 = 0x7000_0079;
// VFS_BUILTIN_PROC_PID_MOUNTINFO_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_PID_MOUNTINFO_INODE: u32 = 0x7000_007a;
// VFS_BUILTIN_TMP_DIR_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_TMP_DIR_INODE: u32 = 0x7000_007b;
// VFS_BUILTIN_VAR_DIR_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_VAR_DIR_INODE: u32 = 0x7000_007c;
// VFS_BUILTIN_VAR_TMP_DIR_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_VAR_TMP_DIR_INODE: u32 = 0x7000_007d;
// VFS_BUILTIN_RUN_DIR_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_RUN_DIR_INODE: u32 = 0x7000_007e;
// VFS_BUILTIN_PROC_SYS_KERNEL_DIR_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_KERNEL_DIR_INODE: u32 = 0x7000_0060;
// VFS_BUILTIN_PROC_SYS_KERNEL_OSTYPE_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_KERNEL_OSTYPE_INODE: u32 = 0x7000_0061;
// VFS_BUILTIN_PROC_SYS_KERNEL_OSRELEASE_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_KERNEL_OSRELEASE_INODE: u32 = 0x7000_0062;
// VFS_BUILTIN_PROC_SYS_KERNEL_VERSION_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_KERNEL_VERSION_INODE: u32 = 0x7000_0063;
// VFS_BUILTIN_PROC_SYS_KERNEL_HOSTNAME_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_KERNEL_HOSTNAME_INODE: u32 = 0x7000_0064;
// VFS_BUILTIN_PROC_SYS_KERNEL_DOMAINNAME_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_KERNEL_DOMAINNAME_INODE: u32 = 0x7000_0065;
// VFS_BUILTIN_PROC_SYS_KERNEL_PID_MAX_INODE 固定长度或数量边界，相关检查统一引用这个约束。
const VFS_BUILTIN_PROC_SYS_KERNEL_PID_MAX_INODE: u32 = 0x7000_0066;
// VFS_BUILTIN_PROC_SYS_KERNEL_THREADS_MAX_INODE 固定长度或数量边界，相关检查统一引用这个约束。
const VFS_BUILTIN_PROC_SYS_KERNEL_THREADS_MAX_INODE: u32 = 0x7000_0067;
// VFS_BUILTIN_PROC_SYS_KERNEL_RANDOMIZE_VA_SPACE_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_KERNEL_RANDOMIZE_VA_SPACE_INODE: u32 = 0x7000_0068;
// VFS_BUILTIN_PROC_SYS_KERNEL_PANIC_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_KERNEL_PANIC_INODE: u32 = 0x7000_0069;
// VFS_BUILTIN_PROC_SYS_KERNEL_NGROUPS_MAX_INODE 固定长度或数量边界，相关检查统一引用这个约束。
const VFS_BUILTIN_PROC_SYS_KERNEL_NGROUPS_MAX_INODE: u32 = 0x7000_006a;
// VFS_BUILTIN_PROC_SYS_KERNEL_CAP_LAST_CAP_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_KERNEL_CAP_LAST_CAP_INODE: u32 = 0x7000_006b;
// VFS_BUILTIN_PROC_SYS_VM_DIR_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_VM_DIR_INODE: u32 = 0x7000_0070;
// VFS_BUILTIN_PROC_SYS_VM_OVERCOMMIT_MEMORY_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_VM_OVERCOMMIT_MEMORY_INODE: u32 = 0x7000_0071;
// VFS_BUILTIN_PROC_SYS_VM_MAX_MAP_COUNT_INODE 固定长度或数量边界，相关检查统一引用这个约束。
const VFS_BUILTIN_PROC_SYS_VM_MAX_MAP_COUNT_INODE: u32 = 0x7000_0072;
// VFS_BUILTIN_PROC_SYS_VM_MMAP_MIN_ADDR_INODE 固定长度或数量边界，相关检查统一引用这个约束。
const VFS_BUILTIN_PROC_SYS_VM_MMAP_MIN_ADDR_INODE: u32 = 0x7000_0073;
// VFS_BUILTIN_PROC_SYS_VM_SWAPPINESS_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_VM_SWAPPINESS_INODE: u32 = 0x7000_0074;
// VFS_BUILTIN_PROC_SYS_VM_DIRTY_BACKGROUND_RATIO_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_VM_DIRTY_BACKGROUND_RATIO_INODE: u32 = 0x7000_0075;
// VFS_BUILTIN_PROC_SYS_VM_DIRTY_RATIO_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_VM_DIRTY_RATIO_INODE: u32 = 0x7000_0076;
// VFS_BUILTIN_PROC_SYS_NET_DIR_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_NET_DIR_INODE: u32 = 0x7000_0040;
// VFS_BUILTIN_PROC_SYS_NET_CORE_DIR_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_NET_CORE_DIR_INODE: u32 = 0x7000_0041;
// VFS_BUILTIN_PROC_SYS_NET_IPV4_DIR_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_NET_IPV4_DIR_INODE: u32 = 0x7000_0042;
// VFS_BUILTIN_PROC_SYS_NET_IPV6_DIR_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_NET_IPV6_DIR_INODE: u32 = 0x7000_0043;
// VFS_BUILTIN_PROC_SYS_NET_IPV6_CONF_DIR_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_NET_IPV6_CONF_DIR_INODE: u32 = 0x7000_0044;
// VFS_BUILTIN_PROC_SYS_NET_IPV6_CONF_ALL_DIR_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_NET_IPV6_CONF_ALL_DIR_INODE: u32 = 0x7000_0045;
// VFS_BUILTIN_PROC_SYS_NET_IPV6_CONF_DEFAULT_DIR_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_NET_IPV6_CONF_DEFAULT_DIR_INODE: u32 = 0x7000_0046;
// VFS_BUILTIN_PROC_SYS_NET_CORE_SOMAXCONN_INODE 固定长度或数量边界，相关检查统一引用这个约束。
const VFS_BUILTIN_PROC_SYS_NET_CORE_SOMAXCONN_INODE: u32 = 0x7000_0047;
// VFS_BUILTIN_PROC_SYS_NET_CORE_RMEM_DEFAULT_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_NET_CORE_RMEM_DEFAULT_INODE: u32 = 0x7000_0048;
// VFS_BUILTIN_PROC_SYS_NET_CORE_RMEM_MAX_INODE 固定长度或数量边界，相关检查统一引用这个约束。
const VFS_BUILTIN_PROC_SYS_NET_CORE_RMEM_MAX_INODE: u32 = 0x7000_0049;
// VFS_BUILTIN_PROC_SYS_NET_CORE_WMEM_DEFAULT_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_NET_CORE_WMEM_DEFAULT_INODE: u32 = 0x7000_004a;
// VFS_BUILTIN_PROC_SYS_NET_CORE_WMEM_MAX_INODE 固定长度或数量边界，相关检查统一引用这个约束。
const VFS_BUILTIN_PROC_SYS_NET_CORE_WMEM_MAX_INODE: u32 = 0x7000_004b;
// VFS_BUILTIN_PROC_SYS_NET_CORE_NETDEV_MAX_BACKLOG_INODE 固定长度或数量边界，相关检查统一引用这个约束。
const VFS_BUILTIN_PROC_SYS_NET_CORE_NETDEV_MAX_BACKLOG_INODE: u32 = 0x7000_004c;
// VFS_BUILTIN_PROC_SYS_NET_IPV4_IP_FORWARD_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_NET_IPV4_IP_FORWARD_INODE: u32 = 0x7000_004d;
// VFS_BUILTIN_PROC_SYS_NET_IPV4_IP_LOCAL_PORT_RANGE_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_NET_IPV4_IP_LOCAL_PORT_RANGE_INODE: u32 = 0x7000_004e;
// VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_SYNCOOKIES_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_SYNCOOKIES_INODE: u32 = 0x7000_004f;
// VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_FIN_TIMEOUT_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_FIN_TIMEOUT_INODE: u32 = 0x7000_0050;
// VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_KEEPALIVE_TIME_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_KEEPALIVE_TIME_INODE: u32 = 0x7000_0051;
// VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_KEEPALIVE_INTVL_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_KEEPALIVE_INTVL_INODE: u32 = 0x7000_0052;
// VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_KEEPALIVE_PROBES_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_KEEPALIVE_PROBES_INODE: u32 = 0x7000_0053;
// VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_SYN_RETRIES_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_SYN_RETRIES_INODE: u32 = 0x7000_0054;
// VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_SYNACK_RETRIES_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_SYNACK_RETRIES_INODE: u32 = 0x7000_0055;
// VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_RETRIES1_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_RETRIES1_INODE: u32 = 0x7000_0056;
// VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_RETRIES2_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_RETRIES2_INODE: u32 = 0x7000_0057;
// VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_CONGESTION_CONTROL_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_NET_IPV4_TCP_CONGESTION_CONTROL_INODE: u32 = 0x7000_0058;
// VFS_BUILTIN_PROC_SYS_NET_IPV6_CONF_ALL_DISABLE_IPV6_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_NET_IPV6_CONF_ALL_DISABLE_IPV6_INODE: u32 = 0x7000_0059;
// VFS_BUILTIN_PROC_SYS_NET_IPV6_CONF_ALL_FORWARDING_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_NET_IPV6_CONF_ALL_FORWARDING_INODE: u32 = 0x7000_005a;
// VFS_BUILTIN_PROC_SYS_NET_IPV6_CONF_DEFAULT_DISABLE_IPV6_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_NET_IPV6_CONF_DEFAULT_DISABLE_IPV6_INODE: u32 = 0x7000_005b;
// VFS_BUILTIN_PROC_SYS_NET_IPV6_CONF_DEFAULT_FORWARDING_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_SYS_NET_IPV6_CONF_DEFAULT_FORWARDING_INODE: u32 = 0x7000_005c;
// VFS_BUILTIN_PROC_NET_DIR_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_NET_DIR_INODE: u32 = 0x7000_0030;
// VFS_BUILTIN_PROC_NET_DEV_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_NET_DEV_INODE: u32 = 0x7000_0031;
// VFS_BUILTIN_PROC_NET_ROUTE_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_NET_ROUTE_INODE: u32 = 0x7000_0032;
// VFS_BUILTIN_PROC_NET_TCP_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_NET_TCP_INODE: u32 = 0x7000_0033;
// VFS_BUILTIN_PROC_NET_UDP_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_NET_UDP_INODE: u32 = 0x7000_0034;
// VFS_BUILTIN_PROC_NET_RAW_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_NET_RAW_INODE: u32 = 0x7000_0035;
// VFS_BUILTIN_PROC_NET_IF_INET6_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_NET_IF_INET6_INODE: u32 = 0x7000_0036;
// VFS_BUILTIN_PROC_NET_TCP6_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_NET_TCP6_INODE: u32 = 0x7000_0037;
// VFS_BUILTIN_PROC_NET_UDP6_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_NET_UDP6_INODE: u32 = 0x7000_0038;
// VFS_BUILTIN_PROC_NET_RAW6_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_NET_RAW6_INODE: u32 = 0x7000_0039;
// VFS_BUILTIN_PROC_NET_UNIX_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_NET_UNIX_INODE: u32 = 0x7000_003a;
// VFS_BUILTIN_PROC_NET_SNMP_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_NET_SNMP_INODE: u32 = 0x7000_003b;
// VFS_BUILTIN_PROC_NET_NETSTAT_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_NET_NETSTAT_INODE: u32 = 0x7000_003c;
// VFS_BUILTIN_PROC_NET_SOCKSTAT_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_NET_SOCKSTAT_INODE: u32 = 0x7000_003d;
// VFS_BUILTIN_PROC_NET_SOCKSTAT6_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_NET_SOCKSTAT6_INODE: u32 = 0x7000_003e;
// VFS_BUILTIN_PROC_NET_PROTOCOLS_INODE 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const VFS_BUILTIN_PROC_NET_PROTOCOLS_INODE: u32 = 0x7000_003f;
// VFS_BUILTIN_PROC_FD_LINK_INODE_BASE 表示地址或页布局参数，底层地址计算必须和它保持一致。
const VFS_BUILTIN_PROC_FD_LINK_INODE_BASE: u32 = 0x7000_0100;
// VFS_BUILTIN_PROC_EXE_LINK_INODE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_PROC_EXE_LINK_INODE: u32 = 0x7000_0200;
// VFS_BUILTIN_PROC_FDINFO_FILE_INODE_BASE 表示地址或页布局参数，底层地址计算必须和它保持一致。
const VFS_BUILTIN_PROC_FDINFO_FILE_INODE_BASE: u32 = 0x7000_0400;
// VFS_BUILTIN_BLOCK_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const VFS_BUILTIN_BLOCK_SIZE: u32 = 4096;
// VFS_BUILTIN_DIR_MODE 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const VFS_BUILTIN_DIR_MODE: u16 = 0o040555;
// VFS_BUILTIN_STICKY_TMP_DIR_MODE 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const VFS_BUILTIN_STICKY_TMP_DIR_MODE: u16 = 0o041777;
// VFS_BUILTIN_REG_MODE 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const VFS_BUILTIN_REG_MODE: u16 = 0o100444;
// VFS_BUILTIN_WRITABLE_REG_MODE 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const VFS_BUILTIN_WRITABLE_REG_MODE: u16 = 0o100644;
// VFS_BUILTIN_CHAR_MODE 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const VFS_BUILTIN_CHAR_MODE: u16 = 0o020666;
// VFS_BUILTIN_SYMLINK_MODE 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const VFS_BUILTIN_SYMLINK_MODE: u16 = 0o120777;
// VFS_BUILTIN_TEXT_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_BUILTIN_TEXT_BYTES: usize = 2048;
// VFS_OVERLAY_INODE_BASE 表示地址或页布局参数，底层地址计算必须和它保持一致。
const VFS_OVERLAY_INODE_BASE: u32 = 0x8000_0000;
// VFS_OVERLAY_FILE_INODE_BASE 表示地址或页布局参数，底层地址计算必须和它保持一致。
const VFS_OVERLAY_FILE_INODE_BASE: u32 = VFS_OVERLAY_INODE_BASE + 0x1000;
// VFS_OVERLAY_BLOCK_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const VFS_OVERLAY_BLOCK_SIZE: u32 = 4096;
// VFS_OVERLAY_TYPE_MASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const VFS_OVERLAY_TYPE_MASK: u16 = 0o170000;
// VFS_OVERLAY_DIR_TYPE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_OVERLAY_DIR_TYPE: u16 = 0o040000;
// VFS_OVERLAY_REG_TYPE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_OVERLAY_REG_TYPE: u16 = 0o100000;
// VFS_OVERLAY_SOCKET_TYPE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_OVERLAY_SOCKET_TYPE: u16 = 0o140000;
// VFS_OVERLAY_SYMLINK_TYPE 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const VFS_OVERLAY_SYMLINK_TYPE: u16 = 0o120000;
// VFS_MOUNT_TEXT_MAX 固定长度或数量边界，相关检查统一引用这个约束。
const VFS_MOUNT_TEXT_MAX: usize = VFS_PATH_MAX;
// VFS_ACCESS_X_OK 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const VFS_ACCESS_X_OK: u8 = 0x1;
// VFS_ACCESS_W_OK 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const VFS_ACCESS_W_OK: u8 = 0x2;
// VFS_ACCESS_R_OK 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const VFS_ACCESS_R_OK: u8 = 0x4;
// LINUX_IOCTL_REQUEST_MASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const LINUX_IOCTL_REQUEST_MASK: usize = 0xffff_ffff;
// RTC_RD_TIME_REQUEST 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const RTC_RD_TIME_REQUEST: usize = 0x8024_7009;
// TIOCOUTQ_REQUEST 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const TIOCOUTQ_REQUEST: usize = 0x5411;
// FIONREAD_REQUEST 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const FIONREAD_REQUEST: usize = 0x541b;
// FIONBIO_REQUEST 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const FIONBIO_REQUEST: usize = 0x5421;
// TIOCGWINSZ_REQUEST 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const TIOCGWINSZ_REQUEST: usize = 0x5413;
// SIOCGIFNAME_REQUEST 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIOCGIFNAME_REQUEST: usize = 0x8910;
// SIOCGIFCONF_REQUEST 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIOCGIFCONF_REQUEST: usize = 0x8912;
// SIOCGIFFLAGS_REQUEST 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub const SIOCGIFFLAGS_REQUEST: usize = 0x8913;
// SIOCGIFADDR_REQUEST 表示地址或页布局参数，底层地址计算必须和它保持一致。
pub const SIOCGIFADDR_REQUEST: usize = 0x8915;
// SIOCGIFDSTADDR_REQUEST 表示地址或页布局参数，底层地址计算必须和它保持一致。
pub const SIOCGIFDSTADDR_REQUEST: usize = 0x8917;
// SIOCGIFBRDADDR_REQUEST 表示地址或页布局参数，底层地址计算必须和它保持一致。
pub const SIOCGIFBRDADDR_REQUEST: usize = 0x8919;
// SIOCGIFNETMASK_REQUEST 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub const SIOCGIFNETMASK_REQUEST: usize = 0x891b;
// SIOCGIFMTU_REQUEST 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIOCGIFMTU_REQUEST: usize = 0x8921;
// SIOCGIFHWADDR_REQUEST 表示地址或页布局参数，底层地址计算必须和它保持一致。
pub const SIOCGIFHWADDR_REQUEST: usize = 0x8927;
// SIOCGIFINDEX_REQUEST 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIOCGIFINDEX_REQUEST: usize = 0x8933;
// SIOCGIFPFLAGS_REQUEST 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
pub const SIOCGIFPFLAGS_REQUEST: usize = 0x8935;
// SIOCGIFTXQLEN_REQUEST 固定长度或数量边界，相关检查统一引用这个约束。
pub const SIOCGIFTXQLEN_REQUEST: usize = 0x8942;
// SIOCOUTQNSD_REQUEST 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIOCOUTQNSD_REQUEST: usize = 0x894b;
// SIOCGIFMAP_REQUEST 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
pub const SIOCGIFMAP_REQUEST: usize = 0x8970;
// PROC_MEMINFO_BYTES 固定长度或数量边界，相关检查统一引用这个约束。
const PROC_MEMINFO_BYTES: &[u8] =
    b"MemTotal:          65536 kB\nMemFree:           32768 kB\nMemAvailable:      32768 kB\nBuffers:               0 kB\nCached:             8192 kB\n";

// PROC_CPUINFO_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "riscv64")]
const PROC_CPUINFO_BYTES: &[u8] =
    b"processor\t: 0\nhart\t\t: 0\nisa\t\t: rv64imafdc\nmmu\t\t: sv39\nmodel name\t: uestc source virtual cpu\ncpu cores\t: 1\n";
// PROC_CPUINFO_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(target_arch = "loongarch64")]
const PROC_CPUINFO_BYTES: &[u8] =
    b"processor\t: 0\nisa\t\t: loongarch64\nmodel name\t: uestc source virtual cpu\ncpu family\t: LoongArch\ncpu cores\t: 1\n";
// PROC_CPUINFO_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
#[cfg(not(any(target_arch = "riscv64", target_arch = "loongarch64")))]
const PROC_CPUINFO_BYTES: &[u8] =
    b"processor\t: 0\nmodel name\t: uestc source virtual cpu\ncpu cores\t: 1\n";
// PROC_VERSION_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_VERSION_BYTES: &[u8] = b"Linux version 6.6.0 (uestc source kernel) #1 SMP\n";
// PROC_FILESYSTEMS_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_FILESYSTEMS_BYTES: &[u8] =
    b"nodev\tsysfs\nnodev\tproc\nnodev\tdevtmpfs\nnodev\tdevpts\nnodev\ttmpfs\n\text4\n";
// PROC_NET_DEV_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_NET_DEV_BYTES: &[u8] =
    b"Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo:       0       0    0    0    0     0          0         0        0       0    0    0    0     0       0          0\n";
// PROC_NET_ROUTE_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_NET_ROUTE_BYTES: &[u8] =
    b"Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\nlo\t0000007F\t00000000\t0001\t0\t0\t0\t000000FF\t0\t0\t0\n";
// PROC_NET_TCP_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_NET_TCP_BYTES: &[u8] =
    b"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
// PROC_NET_UDP_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_NET_UDP_BYTES: &[u8] =
    b"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n";
// PROC_NET_RAW_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_NET_RAW_BYTES: &[u8] =
    b"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
// PROC_NET_IF_INET6_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_NET_IF_INET6_BYTES: &[u8] = b"00000000000000000000000000000001 01 80 10 80       lo\n";
// PROC_NET_UNIX_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_NET_UNIX_BYTES: &[u8] = b"Num       RefCount Protocol Flags    Type St Inode Path\n";
// PROC_NET_SNMP_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_NET_SNMP_BYTES: &[u8] =
    b"Ip: Forwarding DefaultTTL InReceives InHdrErrors InAddrErrors ForwDatagrams InUnknownProtos InDiscards InDelivers OutRequests OutDiscards OutNoRoutes ReasmTimeout ReasmReqds ReasmOKs ReasmFails FragOKs FragFails FragCreates OutTransmits\nIp: 2 64 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\nIcmp: InMsgs InErrors InCsumErrors OutMsgs OutErrors\nIcmp: 0 0 0 0 0\nTcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts InCsumErrors\nTcp: 1 200 120000 -1 0 0 0 0 0 0 0 0 0 0 0\nUdp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors IgnoredMulti MemErrors\nUdp: 0 0 0 0 0 0 0 0 0\nUdpLite: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors IgnoredMulti MemErrors\nUdpLite: 0 0 0 0 0 0 0 0 0\n";
// PROC_NET_NETSTAT_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_NET_NETSTAT_BYTES: &[u8] =
    b"TcpExt: SyncookiesSent SyncookiesRecv SyncookiesFailed EmbryonicRsts PruneCalled RcvPruned OfoPruned OutOfWindowIcmps LockDroppedIcmps ArpFilter TW TWRecycled TWKilled PAWSActive PAWSEstab DelayedACKs DelayedACKLocked DelayedACKLost ListenOverflows ListenDrops TCPHPHits TCPPureAcks TCPHPAcks TCPRenoRecovery TCPSackRecovery TCPSACKReneging TCPSACKReorder TCPRenoReorder TCPTSReorder TCPFullUndo TCPPartialUndo TCPDSACKUndo TCPLossUndo TCPLostRetransmit TCPRenoFailures TCPSackFailures TCPLossFailures TCPFastRetrans TCPTimeouts TCPLossProbes TCPLossProbeRecovery TCPRenoRecoveryFail TCPSackRecoveryFail TCPBacklogCoalesce TCPDSACKOldSent TCPDSACKOfoSent TCPDSACKRecv TCPDSACKOfoRecv TCPAbortOnData TCPAbortOnClose TCPAbortOnMemory TCPAbortOnTimeout TCPAbortOnLinger TCPAbortFailed TCPMemoryPressures TCPMemoryPressuresChrono TCPSACKDiscard TCPDSACKIgnoredOld TCPDSACKIgnoredNoUndo TCPSpuriousRTOs TCPMD5NotFound TCPMD5Unexpected TCPMD5Failure TCPSackShifted TCPSackMerged TCPSackShiftFallback TCPBacklogDrop PFMemallocDrop TCPMinTTLDrop TCPDeferAcceptDrop IPReversePathFilter TCPTimeWaitOverflow TCPReqQFullDoCookies TCPReqQFullDrop TCPRetransFail TCPRcvCoalesce TCPOFOQueue TCPOFODrop TCPOFOMerge TCPChallengeACK TCPSYNChallenge TCPFastOpenActive TCPFastOpenActiveFail TCPFastOpenPassive TCPFastOpenPassiveFail TCPFastOpenListenOverflow TCPFastOpenCookieReqd TCPFastOpenBlackhole TCPSpuriousRtxHostQueues BusyPollRxPackets TCPAutoCorking TCPFromZeroWindowAdv TCPToZeroWindowAdv TCPWantZeroWindowAdv TCPSynRetrans TCPOrigDataSent TCPHystartTrainDetect TCPHystartTrainCwnd TCPHystartDelayDetect TCPHystartDelayCwnd TCPACKSkippedSynRecv TCPACKSkippedPAWS TCPACKSkippedSeq TCPACKSkippedFinWait2 TCPACKSkippedTimeWait TCPACKSkippedChallenge TCPWinProbe TCPKeepAlive TCPMTUPFail TCPMTUPSuccess TCPDelivered TCPDeliveredCE TCPAckCompressed TCPZeroWindowDrop TCPRcvQDrop TCPWqueueTooBig TCPFastOpenPassiveAltKey TcpTimeoutRehash TcpDuplicateDataRehash TCPDSACKRecvSegs TCPDSACKIgnoredDubious TCPMigrateReqSuccess TCPMigrateReqFailure\nTcpExt: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\nIpExt: InNoRoutes InTruncatedPkts InMcastPkts OutMcastPkts InBcastPkts OutBcastPkts InOctets OutOctets InMcastOctets OutMcastOctets InBcastOctets OutBcastOctets InNoECTPkts InECT1Pkts InECT0Pkts InCEPkts ReasmOverlaps\nIpExt: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n";
// PROC_NET_SOCKSTAT_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_NET_SOCKSTAT_BYTES: &[u8] =
    b"sockets: used 0\nTCP: inuse 0 orphan 0 tw 0 alloc 0 mem 0\nUDP: inuse 0 mem 0\nUDPLITE: inuse 0\nRAW: inuse 0\nFRAG: inuse 0 memory 0\n";
// PROC_NET_SOCKSTAT6_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_NET_SOCKSTAT6_BYTES: &[u8] =
    b"TCP6: inuse 0\nUDP6: inuse 0\nUDPLITE6: inuse 0\nRAW6: inuse 0\nFRAG6: inuse 0 memory 0\n";
// PROC_NET_PROTOCOLS_BYTES 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const PROC_NET_PROTOCOLS_BYTES: &[u8] =
    b"protocol  size sockets  memory press maxhdr  slab module     cl co di ac io in de sh ss gs se re sp bi br ha uh gp em\nTCP       0      0      no     no    0       no   kernel       y  y  y  y  y  y  y  y  y  y  y  y  y  y  y  y  y  y  y\nUDP       0      0      no     no    0       no   kernel       y  y  y  y  y  y  y  y  y  y  y  y  y  y  y  y  y  y  y\nRAW       0      0      no     no    0       no   kernel       y  y  y  y  y  y  y  y  y  y  y  y  y  y  y  y  y  y  y\nUNIX      0      0      no     no    0       no   kernel       y  y  y  y  y  y  y  y  y  y  y  y  y  y  y  y  y  y  y\n";
// PROC_SYSCTL_ZERO_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_SYSCTL_ZERO_BYTES: &[u8] = b"0\n";
// PROC_SYSCTL_ONE_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_SYSCTL_ONE_BYTES: &[u8] = b"1\n";
// PROC_SYSCTL_SOMAXCONN_BYTES 固定长度或数量边界，相关检查统一引用这个约束。
const PROC_SYSCTL_SOMAXCONN_BYTES: &[u8] = b"128\n";
// PROC_SYSCTL_SOCKET_BUFFER_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_SYSCTL_SOCKET_BUFFER_BYTES: &[u8] = b"212992\n";
// PROC_SYSCTL_NETDEV_MAX_BACKLOG_BYTES 固定长度或数量边界，相关检查统一引用这个约束。
const PROC_SYSCTL_NETDEV_MAX_BACKLOG_BYTES: &[u8] = b"1000\n";
// PROC_SYSCTL_IP_LOCAL_PORT_RANGE_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_SYSCTL_IP_LOCAL_PORT_RANGE_BYTES: &[u8] = b"32768\t60999\n";
// PROC_SYSCTL_TCP_FIN_TIMEOUT_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_SYSCTL_TCP_FIN_TIMEOUT_BYTES: &[u8] = b"60\n";
// PROC_SYSCTL_TCP_KEEPALIVE_TIME_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_SYSCTL_TCP_KEEPALIVE_TIME_BYTES: &[u8] = b"7200\n";
// PROC_SYSCTL_TCP_KEEPALIVE_INTVL_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_SYSCTL_TCP_KEEPALIVE_INTVL_BYTES: &[u8] = b"75\n";
// PROC_SYSCTL_TCP_KEEPALIVE_PROBES_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_SYSCTL_TCP_KEEPALIVE_PROBES_BYTES: &[u8] = b"9\n";
// PROC_SYSCTL_TCP_SYN_RETRIES_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_SYSCTL_TCP_SYN_RETRIES_BYTES: &[u8] = b"6\n";
// PROC_SYSCTL_TCP_SYNACK_RETRIES_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_SYSCTL_TCP_SYNACK_RETRIES_BYTES: &[u8] = b"5\n";
// PROC_SYSCTL_TCP_RETRIES1_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_SYSCTL_TCP_RETRIES1_BYTES: &[u8] = b"3\n";
// PROC_SYSCTL_TCP_RETRIES2_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_SYSCTL_TCP_RETRIES2_BYTES: &[u8] = b"15\n";
// PROC_SYSCTL_TCP_CONGESTION_CONTROL_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_SYSCTL_TCP_CONGESTION_CONTROL_BYTES: &[u8] = b"reno\n";
// PROC_SYSCTL_OSTYPE_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_SYSCTL_OSTYPE_BYTES: &[u8] = b"Linux\n";
// PROC_SYSCTL_OSRELEASE_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_SYSCTL_OSRELEASE_BYTES: &[u8] = b"6.6.0\n";
// PROC_SYSCTL_VERSION_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_SYSCTL_VERSION_BYTES: &[u8] = b"#1 SMP\n";
// PROC_SYSCTL_HOSTNAME_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_SYSCTL_HOSTNAME_BYTES: &[u8] = b"uestc-source\n";
// PROC_SYSCTL_DOMAINNAME_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_SYSCTL_DOMAINNAME_BYTES: &[u8] = b"(none)\n";
// PROC_SYSCTL_PID_MAX_BYTES 固定长度或数量边界，相关检查统一引用这个约束。
const PROC_SYSCTL_PID_MAX_BYTES: &[u8] = b"4194304\n";
// PROC_SYSCTL_THREADS_MAX_BYTES 固定长度或数量边界，相关检查统一引用这个约束。
const PROC_SYSCTL_THREADS_MAX_BYTES: &[u8] = b"1024\n";
// PROC_SYSCTL_NGROUPS_MAX_BYTES 固定长度或数量边界，相关检查统一引用这个约束。
const PROC_SYSCTL_NGROUPS_MAX_BYTES: &[u8] = b"65536\n";
// PROC_SYSCTL_CAP_LAST_CAP_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_SYSCTL_CAP_LAST_CAP_BYTES: &[u8] = b"40\n";
// PROC_SYSCTL_OVERCOMMIT_MEMORY_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_SYSCTL_OVERCOMMIT_MEMORY_BYTES: &[u8] = b"0\n";
// PROC_SYSCTL_MAX_MAP_COUNT_BYTES 固定长度或数量边界，相关检查统一引用这个约束。
const PROC_SYSCTL_MAX_MAP_COUNT_BYTES: &[u8] = b"65530\n";
// PROC_SYSCTL_MMAP_MIN_ADDR_BYTES 固定长度或数量边界，相关检查统一引用这个约束。
const PROC_SYSCTL_MMAP_MIN_ADDR_BYTES: &[u8] = b"65536\n";
// PROC_SYSCTL_SWAPPINESS_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_SYSCTL_SWAPPINESS_BYTES: &[u8] = b"60\n";
// PROC_SYSCTL_DIRTY_BACKGROUND_RATIO_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_SYSCTL_DIRTY_BACKGROUND_RATIO_BYTES: &[u8] = b"10\n";
// PROC_SYSCTL_DIRTY_RATIO_BYTES 是VFS依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const PROC_SYSCTL_DIRTY_RATIO_BYTES: &[u8] = b"20\n";

// VfsXattrSetMode 列出VFS的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VfsXattrSetMode {
    Upsert,
    Create,
    Replace,
}

// SyscallVfs 抽象VFS需要调用的能力，调用方依赖接口而不是绑定具体后端。
pub trait SyscallVfs {
    // 处理 stat path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn stat_path(&self, path: VfsPath<'_>) -> Result<VfsStat, VfsError>;
    // 处理 stat path at 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn stat_path_at(&self, dirfd: isize, path: &[u8]) -> Result<VfsStat, VfsRuntimeError>;
    // 处理 stat path at nofollow 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn stat_path_at_nofollow(&self, dirfd: isize, path: &[u8]) -> Result<VfsStat, VfsRuntimeError> {
        self.stat_path_at(dirfd, path)
    }
    // 处理 set xattr path at 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn set_xattr_path_at(
        &self,
        _dirfd: isize,
        _path: &[u8],
        _follow_final_symlink: bool,
        _name: &[u8],
        _value: &[u8],
        _mode: VfsXattrSetMode,
    ) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::UnsupportedPath))
    }
    // 处理 set xattr fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn set_xattr_fd(
        &self,
        _fd: usize,
        _name: &[u8],
        _value: &[u8],
        _mode: VfsXattrSetMode,
    ) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::UnsupportedPath))
    }
    // 处理 get xattr path at 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn get_xattr_path_at(
        &self,
        _dirfd: isize,
        _path: &[u8],
        _follow_final_symlink: bool,
        _name: &[u8],
        _out: &mut [u8],
    ) -> Result<usize, VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::UnsupportedPath))
    }
    // 处理 get xattr fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn get_xattr_fd(
        &self,
        _fd: usize,
        _name: &[u8],
        _out: &mut [u8],
    ) -> Result<usize, VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::UnsupportedPath))
    }
    // 处理 list xattr path at 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn list_xattr_path_at(
        &self,
        _dirfd: isize,
        _path: &[u8],
        _follow_final_symlink: bool,
        _out: &mut [u8],
    ) -> Result<usize, VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::UnsupportedPath))
    }
    // 处理 list xattr fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn list_xattr_fd(&self, _fd: usize, _out: &mut [u8]) -> Result<usize, VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::UnsupportedPath))
    }
    // 从当前状态中取出 xattr path at，并恢复缓冲区或队列的不变量。
    fn remove_xattr_path_at(
        &self,
        _dirfd: isize,
        _path: &[u8],
        _follow_final_symlink: bool,
        _name: &[u8],
    ) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::UnsupportedPath))
    }
    // 从当前状态中取出 xattr fd，并恢复缓冲区或队列的不变量。
    fn remove_xattr_fd(&self, _fd: usize, _name: &[u8]) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::UnsupportedPath))
    }
    // readlink_at 是 VFS 的辅助函数，负责 readlink at 相关的状态更新或结果计算。
    fn readlink_at(
        &self,
        dirfd: isize,
        path: &[u8],
        out: &mut [u8],
    ) -> Result<usize, VfsRuntimeError>;
    // symlink_at 是 VFS 的辅助函数，负责 symlink at 相关的状态更新或结果计算。
    fn symlink_at(
        &self,
        target: &[u8],
        new_dirfd: isize,
        link_path: &[u8],
    ) -> Result<(), VfsRuntimeError>;
    // link_at 是 VFS 的辅助函数，负责 link at 相关的状态更新或结果计算。
    fn link_at(
        &self,
        old_dirfd: isize,
        old_path: &[u8],
        new_dirfd: isize,
        new_path: &[u8],
        flags: usize,
    ) -> Result<(), VfsRuntimeError>;
    // 处理 link fd at 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn link_fd_at(
        &self,
        old_fd: usize,
        new_dirfd: isize,
        new_path: &[u8],
    ) -> Result<(), VfsRuntimeError>;
    // 处理 open path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn open_path(
        &self,
        path: VfsPath<'_>,
        options: OpenOptions,
        mode: u16,
    ) -> Result<usize, VfsRuntimeError>;
    // 处理 open path at 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn open_path_at(
        &self,
        dirfd: isize,
        path: &[u8],
        options: OpenOptions,
        mode: u16,
    ) -> Result<usize, VfsRuntimeError>;
    // 处理 open path at resolved 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn open_path_at_resolved(
        &self,
        dirfd: isize,
        path: &[u8],
        options: OpenOptions,
        mode: u16,
        resolve: OpenResolveFlags,
    ) -> Result<usize, VfsRuntimeError> {
        if !resolve.is_empty() {
            return Err(VfsRuntimeError::Vfs(VfsError::UnsupportedPath));
        }
        self.open_path_at(dirfd, path, options, mode)
    }
    // 处理 truncate path at 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn truncate_path_at(
        &self,
        dirfd: isize,
        path: &[u8],
        byte_len: u64,
    ) -> Result<(), VfsRuntimeError>;
    // change_dir 是 VFS 的辅助函数，负责 change dir 相关的状态更新或结果计算。
    fn change_dir(&self, path: &[u8]) -> Result<(), VfsRuntimeError>;
    // 处理 change dir fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn change_dir_fd(&self, fd: usize) -> Result<(), VfsRuntimeError>;
    // change_root 是 VFS 的辅助函数，负责 change root 相关的状态更新或结果计算。
    fn change_root(&self, path: &[u8]) -> Result<(), VfsRuntimeError>;
    // 处理 chmod path at 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn chmod_path_at(&self, dirfd: isize, path: &[u8], mode: u16) -> Result<(), VfsRuntimeError>;
    // 处理 chmod fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn chmod_fd(&self, fd: usize, mode: u16) -> Result<(), VfsRuntimeError>;
    // 处理 chown path at 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn chown_path_at(
        &self,
        dirfd: isize,
        path: &[u8],
        uid: Option<u32>,
        gid: Option<u32>,
        follow_final_symlink: bool,
    ) -> Result<(), VfsRuntimeError>;
    // 处理 chown fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn chown_fd(
        &self,
        fd: usize,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<(), VfsRuntimeError>;
    // 处理 set times path at 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn set_times_path_at(
        &self,
        dirfd: isize,
        path: &[u8],
        follow_final_symlink: bool,
        access_time: Option<VfsTimestamp>,
        modification_time: Option<VfsTimestamp>,
        change_time: VfsTimestamp,
    ) -> Result<(), VfsRuntimeError>;
    // 处理 set times fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn set_times_fd(
        &self,
        fd: usize,
        access_time: Option<VfsTimestamp>,
        modification_time: Option<VfsTimestamp>,
        change_time: VfsTimestamp,
    ) -> Result<(), VfsRuntimeError>;
    // create_regular_node_at 是 VFS 的辅助函数，负责 create regular node at 相关的状态更新或结果计算。
    fn create_regular_node_at(
        &self,
        dirfd: isize,
        path: &[u8],
        mode: u16,
    ) -> Result<(), VfsRuntimeError>;
    // mkdir_at 是 VFS 的辅助函数，负责 mkdir at 相关的状态更新或结果计算。
    fn mkdir_at(&self, dirfd: isize, path: &[u8], mode: u16) -> Result<(), VfsRuntimeError>;
    // unlink_at 是 VFS 的辅助函数，负责 unlink at 相关的状态更新或结果计算。
    fn unlink_at(&self, dirfd: isize, path: &[u8], flags: usize) -> Result<(), VfsRuntimeError>;
    // rename_at 是 VFS 的辅助函数，负责 rename at 相关的状态更新或结果计算。
    fn rename_at(
        &self,
        old_dirfd: isize,
        old_path: &[u8],
        new_dirfd: isize,
        new_path: &[u8],
        flags: usize,
    ) -> Result<(), VfsRuntimeError>;
    // open_by_handle 是 VFS 的辅助函数，负责 open by handle 相关的状态更新或结果计算。
    fn open_by_handle(
        &self,
        inode: u32,
        kind: VfsNodeKind,
        options: OpenOptions,
    ) -> Result<usize, VfsRuntimeError>;
    // 处理 memfd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn memfd(
        &self,
        close_on_exec: bool,
        mode: u16,
        initial_seals: u32,
    ) -> Result<usize, VfsRuntimeError>;
    // 处理 mount 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn mount(
        &self,
        source: &[u8],
        target: &[u8],
        filesystem: &[u8],
        flags: usize,
    ) -> Result<(), VfsRuntimeError>;
    // 处理 unmount 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn unmount(&self, target: &[u8], flags: usize) -> Result<(), VfsRuntimeError>;
    // pipe 是 VFS 的辅助函数，负责 pipe 相关的状态更新或结果计算。
    fn pipe(
        &self,
        close_on_exec: bool,
        nonblocking: bool,
    ) -> Result<(usize, usize), VfsRuntimeError>;
    // 处理 eventfd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn eventfd(
        &self,
        initval: u64,
        close_on_exec: bool,
        nonblocking: bool,
        semaphore: bool,
    ) -> Result<usize, VfsRuntimeError>;
    // 处理 timerfd 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
    fn timerfd(
        &self,
        clock_id: usize,
        close_on_exec: bool,
        nonblocking: bool,
    ) -> Result<usize, VfsRuntimeError>;
    // epoll 是 VFS 的辅助函数，负责 epoll 相关的状态更新或结果计算。
    fn epoll(&self, close_on_exec: bool) -> Result<usize, VfsRuntimeError>;
    // epoll_add 是 VFS 的辅助函数，负责 epoll add 相关的状态更新或结果计算。
    fn epoll_add(&self, epfd: usize, fd: usize, event: EpollEvent) -> Result<(), VfsRuntimeError>;
    // epoll_modify 是 VFS 的辅助函数，负责 epoll modify 相关的状态更新或结果计算。
    fn epoll_modify(
        &self,
        epfd: usize,
        fd: usize,
        event: EpollEvent,
    ) -> Result<(), VfsRuntimeError>;
    // epoll_delete 是 VFS 的辅助函数，负责 epoll delete 相关的状态更新或结果计算。
    fn epoll_delete(&self, epfd: usize, fd: usize) -> Result<(), VfsRuntimeError>;
    // epoll_interest_at 是 VFS 的辅助函数，负责 epoll interest at 相关的状态更新或结果计算。
    fn epoll_interest_at(
        &self,
        epfd: usize,
        index: usize,
    ) -> Result<Option<EpollInterest>, VfsRuntimeError>;
    // epoll_disable_interest_at 是 VFS 的辅助函数，负责 epoll disable interest at 相关的状态更新或结果计算。
    fn epoll_disable_interest_at(&self, epfd: usize, index: usize) -> Result<(), VfsRuntimeError>;
    // 维护 signalfd 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    fn signalfd(
        &self,
        fd: Option<usize>,
        mask: usize,
        close_on_exec: bool,
        nonblocking: bool,
    ) -> Result<usize, VfsRuntimeError>;
    // inotify 是 VFS 的辅助函数，负责 inotify 相关的状态更新或结果计算。
    fn inotify(&self, close_on_exec: bool, nonblocking: bool) -> Result<usize, VfsRuntimeError>;
    // 处理 pidfd open 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn pidfd_open(&self, pid: Pid, nonblocking: bool) -> Result<usize, VfsRuntimeError>;
    // socket 是 VFS 的辅助函数，负责 socket 相关的状态更新或结果计算。
    fn socket(
        &self,
        domain: SocketDomain,
        socket_type: SocketType,
        protocol: usize,
        close_on_exec: bool,
        nonblocking: bool,
    ) -> Result<usize, VfsRuntimeError>;
    // socket_pair 是 VFS 的辅助函数，负责 socket pair 相关的状态更新或结果计算。
    fn socket_pair(
        &self,
        socket_type: SocketType,
        protocol: usize,
        close_on_exec: bool,
        nonblocking: bool,
    ) -> Result<(usize, usize), VfsRuntimeError>;
    // socket_bind 是 VFS 的辅助函数，负责 socket bind 相关的状态更新或结果计算。
    fn socket_bind(&self, fd: usize, endpoint: SocketEndpoint) -> Result<(), VfsRuntimeError>;
    // socket_listen 是 VFS 的辅助函数，负责 socket listen 相关的状态更新或结果计算。
    fn socket_listen(&self, fd: usize, backlog: usize) -> Result<(), VfsRuntimeError>;
    // socket_connect 是 VFS 的辅助函数，负责 socket connect 相关的状态更新或结果计算。
    fn socket_connect(&self, fd: usize, endpoint: SocketEndpoint) -> Result<(), VfsRuntimeError>;
    // socket_accept 是 VFS 的辅助函数，负责 socket accept 相关的状态更新或结果计算。
    fn socket_accept(
        &self,
        fd: usize,
        close_on_exec: bool,
        nonblocking: bool,
    ) -> Result<(usize, SocketEndpoint), VfsRuntimeError>;
    // socket_name 是 VFS 的辅助函数，负责 socket name 相关的状态更新或结果计算。
    fn socket_name(&self, fd: usize) -> Result<SocketEndpoint, VfsRuntimeError>;
    // socket_peer_name 是 VFS 的辅助函数，负责 socket peer name 相关的状态更新或结果计算。
    fn socket_peer_name(&self, fd: usize) -> Result<SocketEndpoint, VfsRuntimeError>;
    // socket_type_of 是 VFS 的辅助函数，负责 socket type of 相关的状态更新或结果计算。
    fn socket_type_of(&self, fd: usize) -> Result<SocketType, VfsRuntimeError>;
    // socket_info 是 VFS 的辅助函数，负责 socket info 相关的状态更新或结果计算。
    fn socket_info(&self, fd: usize) -> Result<SocketInfo, VfsRuntimeError>;
    // socket_peer_credentials 是 VFS 的辅助函数，负责 socket peer credentials 相关的状态更新或结果计算。
    fn socket_peer_credentials(&self, fd: usize) -> Result<SocketPeerCredentials, VfsRuntimeError>;
    // socket_set_peek_offset 是 VFS 的辅助函数，负责 socket set peek offset 相关的状态更新或结果计算。
    fn socket_set_peek_offset(&self, fd: usize, offset: i32) -> Result<(), VfsRuntimeError>;
    // socket_peek_offset 是 VFS 的辅助函数，负责 socket peek offset 相关的状态更新或结果计算。
    fn socket_peek_offset(&self, fd: usize) -> Result<i32, VfsRuntimeError>;
    // socket_set_bind_device 是 VFS 的辅助函数，负责 socket set bind device 相关的状态更新或结果计算。
    fn socket_set_bind_device(&self, fd: usize, name: &[u8]) -> Result<(), VfsRuntimeError>;
    // socket_bind_device 是 VFS 的辅助函数，负责 socket bind device 相关的状态更新或结果计算。
    fn socket_bind_device(
        &self,
        fd: usize,
        out: &mut [u8; SOCKET_BIND_DEVICE_BYTES],
    ) -> Result<usize, VfsRuntimeError>;
    // socket_timeout 是 VFS 的辅助函数，负责 socket timeout 相关的状态更新或结果计算。
    fn socket_timeout(
        &self,
        fd: usize,
        receive: bool,
    ) -> Result<[u8; SOCKET_TIMEVAL_BYTES], VfsRuntimeError>;
    // socket_shutdown 是 VFS 的辅助函数，负责 socket shutdown 相关的状态更新或结果计算。
    fn socket_shutdown(&self, fd: usize, how: SocketShutdown) -> Result<(), VfsRuntimeError>;
    // socket_send_to 是 VFS 的辅助函数，负责 socket send to 相关的状态更新或结果计算。
    fn socket_send_to(
        &self,
        fd: usize,
        bytes: &[u8],
        endpoint: Option<SocketEndpoint>,
    ) -> Result<usize, VfsRuntimeError>;
    // socket_recv_from 是 VFS 的辅助函数，负责 socket recv from 相关的状态更新或结果计算。
    fn socket_recv_from(
        &self,
        fd: usize,
        out: &mut [u8],
        mode: SocketReceiveMode,
    ) -> Result<SocketReceiveResult, VfsRuntimeError>;
    // socket_set_timeout 是 VFS 的辅助函数，负责 socket set timeout 相关的状态更新或结果计算。
    fn socket_set_timeout(
        &self,
        fd: usize,
        receive: bool,
        value: &[u8],
    ) -> Result<(), VfsRuntimeError>;
    // socket_set_boolean_option 是 VFS 的辅助函数，负责 socket set boolean option 相关的状态更新或结果计算。
    fn socket_set_boolean_option(
        &self,
        fd: usize,
        option: SocketBooleanOption,
        enabled: bool,
    ) -> Result<(), VfsRuntimeError>;
    // socket_boolean_option 是 VFS 的辅助函数，负责 socket boolean option 相关的状态更新或结果计算。
    fn socket_boolean_option(
        &self,
        fd: usize,
        option: SocketBooleanOption,
    ) -> Result<bool, VfsRuntimeError>;
    // socket_set_integer_option 是 VFS 的辅助函数，负责 socket set integer option 相关的状态更新或结果计算。
    fn socket_set_integer_option(
        &self,
        fd: usize,
        option: SocketIntegerOption,
        value: usize,
    ) -> Result<(), VfsRuntimeError>;
    // socket_integer_option 是 VFS 的辅助函数，负责 socket integer option 相关的状态更新或结果计算。
    fn socket_integer_option(
        &self,
        fd: usize,
        option: SocketIntegerOption,
    ) -> Result<usize, VfsRuntimeError>;
    // socket_set_linger 是 VFS 的辅助函数，负责 socket set linger 相关的状态更新或结果计算。
    fn socket_set_linger(&self, fd: usize, linger: SocketLinger) -> Result<(), VfsRuntimeError>;
    // socket_linger 是 VFS 的辅助函数，负责 socket linger 相关的状态更新或结果计算。
    fn socket_linger(&self, fd: usize) -> Result<SocketLinger, VfsRuntimeError>;
    // inotify_add_watch 是 VFS 的辅助函数，负责 inotify add watch 相关的状态更新或结果计算。
    fn inotify_add_watch(&self, fd: usize, path: &[u8], mask: u32) -> Result<i32, VfsRuntimeError>;
    // inotify_remove_watch 是 VFS 的辅助函数，负责 inotify remove watch 相关的状态更新或结果计算。
    fn inotify_remove_watch(&self, fd: usize, wd: i32) -> Result<(), VfsRuntimeError>;
    // message_queue_open 是 VFS 的辅助函数，负责 message queue open 相关的状态更新或结果计算。
    fn message_queue_open(
        &self,
        name: &[u8],
        options: OpenOptions,
        mode: u16,
        attr: MessageQueueCreateAttr,
        credentials: ProcessCredentials,
    ) -> Result<usize, VfsRuntimeError>;
    // message_queue_unlink 是 VFS 的辅助函数，负责 message queue unlink 相关的状态更新或结果计算。
    fn message_queue_unlink(&self, name: &[u8]) -> Result<(), VfsRuntimeError>;
    // message_queue_send 是 VFS 的辅助函数，负责 message queue send 相关的状态更新或结果计算。
    fn message_queue_send(
        &self,
        fd: usize,
        bytes: &[u8],
        priority: u32,
    ) -> Result<MessageQueueSendResult, VfsRuntimeError>;
    // message_queue_receive 是 VFS 的辅助函数，负责 message queue receive 相关的状态更新或结果计算。
    fn message_queue_receive(
        &self,
        fd: usize,
        out: &mut [u8],
    ) -> Result<MessageQueueReceiveResult, VfsRuntimeError>;
    // message_queue_getsetattr 是 VFS 的辅助函数，负责 message queue getsetattr 相关的状态更新或结果计算。
    fn message_queue_getsetattr(
        &self,
        fd: usize,
        set_nonblocking: Option<bool>,
    ) -> Result<MessageQueueAttributes, VfsRuntimeError>;
    // message_queue_notify 是 VFS 的辅助函数，负责 message queue notify 相关的状态更新或结果计算。
    fn message_queue_notify(
        &self,
        fd: usize,
        notification: Option<MessageQueueNotification>,
    ) -> Result<(), VfsRuntimeError>;
    // 处理 set timerfd time 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
    fn set_timerfd_time(
        &self,
        fd: usize,
        now_micros: usize,
        flags: usize,
        initial_micros: usize,
        interval_micros: usize,
        absolute_flag: usize,
    ) -> Result<TimerFdSpec, VfsRuntimeError>;
    // 处理 timerfd time 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
    fn timerfd_time(&self, fd: usize, now_micros: usize) -> Result<TimerFdSpec, VfsRuntimeError>;
    // 返回 owns stdio fds 字段或派生状态，让调用方无需直接访问内部结构。
    fn owns_stdio_fds(&self) -> bool;
    // 处理 available fd slots below 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn available_fd_slots_below(&self, limit: usize) -> usize;
    // 处理 getcwd 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn getcwd(&self, out: &mut [u8]) -> Result<usize, VfsRuntimeError>;
    // 返回 unshare fd table 字段或派生状态，让调用方无需直接访问内部结构。
    fn unshare_fd_table(&self) -> Result<(), FdError>;
    // 处理 close fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn close_fd(&self, fd: usize) -> Result<(), FdError>;
    // 处理 fstat fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fstat_fd(&self, fd: usize) -> Result<VfsStat, VfsRuntimeError>;
    // 读取 fd，并在结果进入VFS前完成边界和格式检查。
    fn read_fd(&self, fd: usize, out: &mut [u8]) -> Result<usize, VfsRuntimeError>;
    // 读取 fd at，并在结果进入VFS前完成边界和格式检查。
    fn read_fd_at(&self, fd: usize, offset: u64, out: &mut [u8]) -> Result<usize, VfsRuntimeError>;
    // 处理 peek pipe fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn peek_pipe_fd(
        &self,
        fd: usize,
        skip: usize,
        out: &mut [u8],
    ) -> Result<usize, VfsRuntimeError>;
    // 写入 fd，同时集中处理短写、地址错误或输出失败。
    fn write_fd(&self, fd: usize, bytes: &[u8]) -> Result<usize, VfsRuntimeError>;
    // 写入 fd at，同时集中处理短写、地址错误或输出失败。
    fn write_fd_at(&self, fd: usize, offset: u64, bytes: &[u8]) -> Result<usize, VfsRuntimeError>;
    // 处理 zero fd range 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn zero_fd_range(&self, fd: usize, start: u64, end: u64) -> Result<(), VfsRuntimeError>;
    // 处理 mmap file backing 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn mmap_file_backing(
        &self,
        fd: usize,
        shared: bool,
        writable: bool,
    ) -> Result<MmapFileBacking, VfsRuntimeError>;
    // 计算或更新 pin mapped file pages，保持页对齐、权限位和地址边界一致。
    fn pin_mapped_file_pages(&self, _inode: u32, _pages: usize) -> Result<(), VfsRuntimeError> {
        Ok(())
    }
    // 计算或更新 unpin mapped file pages，保持页对齐、权限位和地址边界一致。
    fn unpin_mapped_file_pages(&self, _inode: u32, _pages: usize) {}
    // 读取 mapped file，并在结果进入VFS前完成边界和格式检查。
    fn read_mapped_file(
        &self,
        _inode: u32,
        _file_byte_len: u64,
        _offset: u64,
        _out: &mut [u8],
    ) -> Result<usize, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }
    // 写入 mapped file，同时集中处理短写、地址错误或输出失败。
    fn write_mapped_file(
        &self,
        inode: u32,
        offset: u64,
        bytes: &[u8],
    ) -> Result<usize, VfsRuntimeError>;
    // 处理 truncate fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn truncate_fd(&self, fd: usize, byte_len: u64) -> Result<(), VfsRuntimeError>;
    // 返回 sync all 字段或派生状态，让调用方无需直接访问内部结构。
    fn sync_all(&self) -> Result<(), VfsRuntimeError>;
    // 处理 sync fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn sync_fd(&self, fd: usize) -> Result<(), VfsRuntimeError>;
    // 处理 fd pipe id 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_pipe_id(&self, fd: usize) -> Result<Option<usize>, VfsRuntimeError>;
    // 处理 fd eventfd id 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_eventfd_id(&self, fd: usize) -> Result<Option<usize>, VfsRuntimeError>;
    // 处理 fd timerfd id 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
    fn fd_timerfd_id(&self, fd: usize) -> Result<Option<usize>, VfsRuntimeError>;
    // 处理 fd epoll id 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_epoll_id(&self, fd: usize) -> Result<Option<usize>, VfsRuntimeError>;
    // 维护 fd signalfd id 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    fn fd_signalfd_id(&self, fd: usize) -> Result<Option<usize>, VfsRuntimeError>;
    // 处理 fd inotify id 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_inotify_id(&self, fd: usize) -> Result<Option<usize>, VfsRuntimeError>;
    // 处理 fd message queue id 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_message_queue_id(&self, fd: usize) -> Result<Option<usize>, VfsRuntimeError>;
    // 处理 fd socket id 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_socket_id(&self, fd: usize) -> Result<Option<usize>, VfsRuntimeError>;
    // 处理 fd pidfd pid 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_pidfd_pid(&self, fd: usize) -> Result<Option<Pid>, VfsRuntimeError>;
    // 处理 fd process id 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_process_id(&self, fd: usize) -> Result<Option<Pid>, VfsRuntimeError>;
    // 处理 kcmp file 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn kcmp_file(
        &self,
        pid1: Pid,
        pid2: Pid,
        fd1: usize,
        fd2: usize,
    ) -> Result<i32, VfsRuntimeError>;
    // 处理 kcmp files 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn kcmp_files(&self, pid1: Pid, pid2: Pid) -> Result<i32, VfsRuntimeError>;
    // 处理 fd timerfd wake micros 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
    fn fd_timerfd_wake_micros(
        &self,
        fd: usize,
        now_micros: usize,
    ) -> Result<Option<usize>, VfsRuntimeError>;
    // 处理 fd pipe write capacity 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_pipe_write_capacity(&self, fd: usize) -> Result<Option<usize>, VfsRuntimeError>;
    // 处理 ioctl fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn ioctl_fd(&self, fd: usize, request: usize) -> Result<VfsIoctl, VfsRuntimeError>;
    // 处理 fd readable 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_readable(&self, fd: usize) -> Result<bool, VfsRuntimeError>;
    // 处理 fd writable 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_writable(&self, fd: usize) -> Result<bool, VfsRuntimeError>;
    // 处理 fd read hangup 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_read_hangup(&self, fd: usize) -> Result<bool, VfsRuntimeError>;
    // 把 fd write error 压缩成稳定错误编码，供日志、状态寄存器或 errno 路径使用。
    fn fd_write_error(&self, fd: usize) -> Result<bool, VfsRuntimeError>;
    // 处理 lseek fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn lseek_fd(&self, fd: usize, offset: i64, whence: usize) -> Result<u64, VfsRuntimeError>;
    // 处理 dir entry at fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn dir_entry_at_fd(&self, fd: usize) -> Result<Option<VfsDirEntry>, VfsRuntimeError>;
    // 处理 set fd offset 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn set_fd_offset(&self, fd: usize, offset: u64) -> Result<(), FdError>;
    // 处理 set fd close on exec 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn set_fd_close_on_exec(&self, fd: usize, close_on_exec: bool) -> Result<(), FdError>;
    // 处理 fd close on exec 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_close_on_exec(&self, fd: usize) -> Result<bool, FdError>;
    // 处理 fd status flags 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_status_flags(&self, fd: usize) -> Result<usize, FdError>;
    // 处理 set fd status flags 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn set_fd_status_flags(&self, fd: usize, flags: usize) -> Result<(), FdError>;
    // 处理 fd get seals 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_get_seals(&self, fd: usize) -> Result<u32, VfsRuntimeError>;
    // 处理 fd add seals 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_add_seals(&self, fd: usize, seals: u32) -> Result<(), VfsRuntimeError>;
    // 处理 flock fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn flock_fd(
        &self,
        fd: usize,
        operation: FlockOperation,
        nonblocking: bool,
    ) -> Result<(), FdError>;
    // 处理 flock wait key fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn flock_wait_key_fd(&self, fd: usize) -> Result<FileFlockWaitKey, FdError>;
    // 处理 get record lock fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn get_record_lock_fd(
        &self,
        fd: usize,
        request: FileRecordLockRequest,
        owner_pid: usize,
    ) -> Result<Option<FileRecordLock>, FdError>;
    // 处理 set record lock fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn set_record_lock_fd(
        &self,
        fd: usize,
        request: FileRecordLockRequest,
        owner_pid: usize,
        wait: bool,
    ) -> Result<(), FdError>;
    // 处理 record lock wait key fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn record_lock_wait_key_fd(
        &self,
        fd: usize,
        request: FileRecordLockRequest,
        owner_pid: usize,
    ) -> Result<FileRecordLockWaitKey, FdError>;
    // 处理 duplicate fd min 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn duplicate_fd_min(
        &self,
        old_fd: usize,
        min_fd: usize,
        close_on_exec: bool,
    ) -> Result<usize, FdError>;
    // 处理 duplicate fd to 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn duplicate_fd_to(
        &self,
        old_fd: usize,
        new_fd: usize,
        close_on_exec: bool,
    ) -> Result<usize, FdError>;
    // 处理 duplicate process fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn duplicate_process_fd(
        &self,
        current_pid: Pid,
        target_pid: Pid,
        target_fd: usize,
        close_on_exec: bool,
    ) -> Result<usize, VfsRuntimeError>;
}

// OpenResolveFlags 是 VFS 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpenResolveFlags {
    no_xdev: bool,
    no_magiclinks: bool,
    no_symlinks: bool,
    beneath: bool,
    in_root: bool,
}

// 集中实现 OpenResolveFlags 的方法，确保字段不变量只在类型内部被维护。
impl OpenResolveFlags {
    // 构造 VFS 的初始空状态，后续写入会从这个稳定基线开始。
    pub const fn empty() -> Self {
        Self {
            no_xdev: false,
            no_magiclinks: false,
            no_symlinks: false,
            beneath: false,
            in_root: false,
        }
    }

    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(
        no_xdev: bool,
        no_magiclinks: bool,
        no_symlinks: bool,
        beneath: bool,
        in_root: bool,
    ) -> Self {
        Self {
            no_xdev,
            no_magiclinks,
            no_symlinks,
            beneath,
            in_root,
        }
    }

    // 返回 is empty 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn is_empty(self) -> bool {
        !self.no_xdev && !self.no_magiclinks && !self.no_symlinks && !self.beneath && !self.in_root
    }

    // 返回 no xdev 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn no_xdev(self) -> bool {
        self.no_xdev
    }

    // 返回 no magiclinks 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn no_magiclinks(self) -> bool {
        self.no_magiclinks
    }

    // 返回 no symlinks 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn no_symlinks(self) -> bool {
        self.no_symlinks
    }

    // 返回 beneath 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn beneath(self) -> bool {
        self.beneath
    }

    // 返回 in root 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn in_root(self) -> bool {
        self.in_root
    }

    // 返回 rejects magiclinks 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn rejects_magiclinks(self) -> bool {
        self.no_magiclinks || self.no_symlinks || self.beneath || self.in_root
    }
}

// NoSyscallVfs 是 VFS 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NoSyscallVfs;

// 为 NoSyscallVfs 实现 SyscallVfs，让该类型满足上层抽象接口。
impl SyscallVfs for NoSyscallVfs {
    // 处理 stat path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn stat_path(&self, _path: VfsPath<'_>) -> Result<VfsStat, VfsError> {
        Err(VfsError::RootfsSourceMissing)
    }

    // 处理 stat path at 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn stat_path_at(&self, _dirfd: isize, _path: &[u8]) -> Result<VfsStat, VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing))
    }

    // 处理 open path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn open_path(
        &self,
        _path: VfsPath<'_>,
        _options: OpenOptions,
        _mode: u16,
    ) -> Result<usize, VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing))
    }

    // 处理 open path at 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn open_path_at(
        &self,
        _dirfd: isize,
        _path: &[u8],
        _options: OpenOptions,
        _mode: u16,
    ) -> Result<usize, VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing))
    }

    // 处理 truncate path at 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn truncate_path_at(
        &self,
        _dirfd: isize,
        _path: &[u8],
        _byte_len: u64,
    ) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing))
    }

    // readlink_at 是 VFS 的辅助函数，负责 readlink at 相关的状态更新或结果计算。
    fn readlink_at(
        &self,
        _dirfd: isize,
        _path: &[u8],
        _out: &mut [u8],
    ) -> Result<usize, VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing))
    }

    // symlink_at 是 VFS 的辅助函数，负责 symlink at 相关的状态更新或结果计算。
    fn symlink_at(
        &self,
        _target: &[u8],
        _new_dirfd: isize,
        _link_path: &[u8],
    ) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing))
    }

    // link_at 是 VFS 的辅助函数，负责 link at 相关的状态更新或结果计算。
    fn link_at(
        &self,
        _old_dirfd: isize,
        _old_path: &[u8],
        _new_dirfd: isize,
        _new_path: &[u8],
        _flags: usize,
    ) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing))
    }

    // 处理 link fd at 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn link_fd_at(
        &self,
        _old_fd: usize,
        _new_dirfd: isize,
        _new_path: &[u8],
    ) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing))
    }

    // change_dir 是 VFS 的辅助函数，负责 change dir 相关的状态更新或结果计算。
    fn change_dir(&self, _path: &[u8]) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing))
    }

    // 处理 change dir fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn change_dir_fd(&self, _fd: usize) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // change_root 是 VFS 的辅助函数，负责 change root 相关的状态更新或结果计算。
    fn change_root(&self, _path: &[u8]) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing))
    }

    // 处理 chmod path at 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn chmod_path_at(
        &self,
        _dirfd: isize,
        _path: &[u8],
        _mode: u16,
    ) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing))
    }

    // 处理 chmod fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn chmod_fd(&self, _fd: usize, _mode: u16) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 处理 chown path at 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn chown_path_at(
        &self,
        _dirfd: isize,
        _path: &[u8],
        _uid: Option<u32>,
        _gid: Option<u32>,
        _follow_final_symlink: bool,
    ) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing))
    }

    // 处理 chown fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn chown_fd(
        &self,
        _fd: usize,
        _uid: Option<u32>,
        _gid: Option<u32>,
    ) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 处理 set times path at 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn set_times_path_at(
        &self,
        _dirfd: isize,
        _path: &[u8],
        _follow_final_symlink: bool,
        _access_time: Option<VfsTimestamp>,
        _modification_time: Option<VfsTimestamp>,
        _change_time: VfsTimestamp,
    ) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing))
    }

    // 处理 set times fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn set_times_fd(
        &self,
        _fd: usize,
        _access_time: Option<VfsTimestamp>,
        _modification_time: Option<VfsTimestamp>,
        _change_time: VfsTimestamp,
    ) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // create_regular_node_at 是 VFS 的辅助函数，负责 create regular node at 相关的状态更新或结果计算。
    fn create_regular_node_at(
        &self,
        _dirfd: isize,
        _path: &[u8],
        _mode: u16,
    ) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing))
    }

    // mkdir_at 是 VFS 的辅助函数，负责 mkdir at 相关的状态更新或结果计算。
    fn mkdir_at(&self, _dirfd: isize, _path: &[u8], _mode: u16) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing))
    }

    // unlink_at 是 VFS 的辅助函数，负责 unlink at 相关的状态更新或结果计算。
    fn unlink_at(&self, _dirfd: isize, _path: &[u8], _flags: usize) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing))
    }

    // rename_at 是 VFS 的辅助函数，负责 rename at 相关的状态更新或结果计算。
    fn rename_at(
        &self,
        _old_dirfd: isize,
        _old_path: &[u8],
        _new_dirfd: isize,
        _new_path: &[u8],
        _flags: usize,
    ) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing))
    }

    // open_by_handle 是 VFS 的辅助函数，负责 open by handle 相关的状态更新或结果计算。
    fn open_by_handle(
        &self,
        _inode: u32,
        _kind: VfsNodeKind,
        _options: OpenOptions,
    ) -> Result<usize, VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing))
    }

    // 处理 memfd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn memfd(
        &self,
        _close_on_exec: bool,
        _mode: u16,
        _initial_seals: u32,
    ) -> Result<usize, VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing))
    }

    // 处理 mount 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn mount(
        &self,
        _source: &[u8],
        _target: &[u8],
        _filesystem: &[u8],
        _flags: usize,
    ) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing))
    }

    // 处理 unmount 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn unmount(&self, _target: &[u8], _flags: usize) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing))
    }

    // pipe 是 VFS 的辅助函数，负责 pipe 相关的状态更新或结果计算。
    fn pipe(
        &self,
        _close_on_exec: bool,
        _nonblocking: bool,
    ) -> Result<(usize, usize), VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing))
    }

    // 处理 eventfd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn eventfd(
        &self,
        _initval: u64,
        _close_on_exec: bool,
        _nonblocking: bool,
        _semaphore: bool,
    ) -> Result<usize, VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing))
    }

    // 处理 timerfd 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
    fn timerfd(
        &self,
        _clock_id: usize,
        _close_on_exec: bool,
        _nonblocking: bool,
    ) -> Result<usize, VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing))
    }

    // epoll 是 VFS 的辅助函数，负责 epoll 相关的状态更新或结果计算。
    fn epoll(&self, _close_on_exec: bool) -> Result<usize, VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing))
    }

    // epoll_add 是 VFS 的辅助函数，负责 epoll add 相关的状态更新或结果计算。
    fn epoll_add(
        &self,
        _epfd: usize,
        _fd: usize,
        _event: EpollEvent,
    ) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // epoll_modify 是 VFS 的辅助函数，负责 epoll modify 相关的状态更新或结果计算。
    fn epoll_modify(
        &self,
        _epfd: usize,
        _fd: usize,
        _event: EpollEvent,
    ) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // epoll_delete 是 VFS 的辅助函数，负责 epoll delete 相关的状态更新或结果计算。
    fn epoll_delete(&self, _epfd: usize, _fd: usize) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // epoll_interest_at 是 VFS 的辅助函数，负责 epoll interest at 相关的状态更新或结果计算。
    fn epoll_interest_at(
        &self,
        _epfd: usize,
        _index: usize,
    ) -> Result<Option<EpollInterest>, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // epoll_disable_interest_at 是 VFS 的辅助函数，负责 epoll disable interest at 相关的状态更新或结果计算。
    fn epoll_disable_interest_at(
        &self,
        _epfd: usize,
        _index: usize,
    ) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 维护 signalfd 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    fn signalfd(
        &self,
        _fd: Option<usize>,
        _mask: usize,
        _close_on_exec: bool,
        _nonblocking: bool,
    ) -> Result<usize, VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing))
    }

    // inotify 是 VFS 的辅助函数，负责 inotify 相关的状态更新或结果计算。
    fn inotify(&self, _close_on_exec: bool, _nonblocking: bool) -> Result<usize, VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing))
    }

    // 处理 pidfd open 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn pidfd_open(&self, _pid: Pid, _nonblocking: bool) -> Result<usize, VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing))
    }

    // socket 是 VFS 的辅助函数，负责 socket 相关的状态更新或结果计算。
    fn socket(
        &self,
        _domain: SocketDomain,
        _socket_type: SocketType,
        _protocol: usize,
        _close_on_exec: bool,
        _nonblocking: bool,
    ) -> Result<usize, VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing))
    }

    // socket_pair 是 VFS 的辅助函数，负责 socket pair 相关的状态更新或结果计算。
    fn socket_pair(
        &self,
        _socket_type: SocketType,
        _protocol: usize,
        _close_on_exec: bool,
        _nonblocking: bool,
    ) -> Result<(usize, usize), VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing))
    }

    // socket_bind 是 VFS 的辅助函数，负责 socket bind 相关的状态更新或结果计算。
    fn socket_bind(&self, _fd: usize, _endpoint: SocketEndpoint) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // socket_listen 是 VFS 的辅助函数，负责 socket listen 相关的状态更新或结果计算。
    fn socket_listen(&self, _fd: usize, _backlog: usize) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // socket_connect 是 VFS 的辅助函数，负责 socket connect 相关的状态更新或结果计算。
    fn socket_connect(&self, _fd: usize, _endpoint: SocketEndpoint) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // socket_accept 是 VFS 的辅助函数，负责 socket accept 相关的状态更新或结果计算。
    fn socket_accept(
        &self,
        _fd: usize,
        _close_on_exec: bool,
        _nonblocking: bool,
    ) -> Result<(usize, SocketEndpoint), VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // socket_name 是 VFS 的辅助函数，负责 socket name 相关的状态更新或结果计算。
    fn socket_name(&self, _fd: usize) -> Result<SocketEndpoint, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // socket_peer_name 是 VFS 的辅助函数，负责 socket peer name 相关的状态更新或结果计算。
    fn socket_peer_name(&self, _fd: usize) -> Result<SocketEndpoint, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // socket_type_of 是 VFS 的辅助函数，负责 socket type of 相关的状态更新或结果计算。
    fn socket_type_of(&self, _fd: usize) -> Result<SocketType, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // socket_info 是 VFS 的辅助函数，负责 socket info 相关的状态更新或结果计算。
    fn socket_info(&self, _fd: usize) -> Result<SocketInfo, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // socket_peer_credentials 是 VFS 的辅助函数，负责 socket peer credentials 相关的状态更新或结果计算。
    fn socket_peer_credentials(
        &self,
        _fd: usize,
    ) -> Result<SocketPeerCredentials, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // socket_set_peek_offset 是 VFS 的辅助函数，负责 socket set peek offset 相关的状态更新或结果计算。
    fn socket_set_peek_offset(&self, _fd: usize, _offset: i32) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // socket_peek_offset 是 VFS 的辅助函数，负责 socket peek offset 相关的状态更新或结果计算。
    fn socket_peek_offset(&self, _fd: usize) -> Result<i32, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // socket_set_bind_device 是 VFS 的辅助函数，负责 socket set bind device 相关的状态更新或结果计算。
    fn socket_set_bind_device(&self, _fd: usize, _name: &[u8]) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // socket_bind_device 是 VFS 的辅助函数，负责 socket bind device 相关的状态更新或结果计算。
    fn socket_bind_device(
        &self,
        _fd: usize,
        _out: &mut [u8; SOCKET_BIND_DEVICE_BYTES],
    ) -> Result<usize, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // socket_timeout 是 VFS 的辅助函数，负责 socket timeout 相关的状态更新或结果计算。
    fn socket_timeout(
        &self,
        _fd: usize,
        _receive: bool,
    ) -> Result<[u8; SOCKET_TIMEVAL_BYTES], VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // socket_shutdown 是 VFS 的辅助函数，负责 socket shutdown 相关的状态更新或结果计算。
    fn socket_shutdown(&self, _fd: usize, _how: SocketShutdown) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // socket_send_to 是 VFS 的辅助函数，负责 socket send to 相关的状态更新或结果计算。
    fn socket_send_to(
        &self,
        _fd: usize,
        _bytes: &[u8],
        _endpoint: Option<SocketEndpoint>,
    ) -> Result<usize, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // socket_recv_from 是 VFS 的辅助函数，负责 socket recv from 相关的状态更新或结果计算。
    fn socket_recv_from(
        &self,
        _fd: usize,
        _out: &mut [u8],
        _mode: SocketReceiveMode,
    ) -> Result<SocketReceiveResult, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // socket_set_timeout 是 VFS 的辅助函数，负责 socket set timeout 相关的状态更新或结果计算。
    fn socket_set_timeout(
        &self,
        _fd: usize,
        _receive: bool,
        _value: &[u8],
    ) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // socket_set_boolean_option 是 VFS 的辅助函数，负责 socket set boolean option 相关的状态更新或结果计算。
    fn socket_set_boolean_option(
        &self,
        _fd: usize,
        _option: SocketBooleanOption,
        _enabled: bool,
    ) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // socket_boolean_option 是 VFS 的辅助函数，负责 socket boolean option 相关的状态更新或结果计算。
    fn socket_boolean_option(
        &self,
        _fd: usize,
        _option: SocketBooleanOption,
    ) -> Result<bool, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // socket_set_integer_option 是 VFS 的辅助函数，负责 socket set integer option 相关的状态更新或结果计算。
    fn socket_set_integer_option(
        &self,
        _fd: usize,
        _option: SocketIntegerOption,
        _value: usize,
    ) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // socket_integer_option 是 VFS 的辅助函数，负责 socket integer option 相关的状态更新或结果计算。
    fn socket_integer_option(
        &self,
        _fd: usize,
        _option: SocketIntegerOption,
    ) -> Result<usize, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // socket_set_linger 是 VFS 的辅助函数，负责 socket set linger 相关的状态更新或结果计算。
    fn socket_set_linger(&self, _fd: usize, _linger: SocketLinger) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // socket_linger 是 VFS 的辅助函数，负责 socket linger 相关的状态更新或结果计算。
    fn socket_linger(&self, _fd: usize) -> Result<SocketLinger, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // inotify_add_watch 是 VFS 的辅助函数，负责 inotify add watch 相关的状态更新或结果计算。
    fn inotify_add_watch(
        &self,
        _fd: usize,
        _path: &[u8],
        _mask: u32,
    ) -> Result<i32, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // inotify_remove_watch 是 VFS 的辅助函数，负责 inotify remove watch 相关的状态更新或结果计算。
    fn inotify_remove_watch(&self, _fd: usize, _wd: i32) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // message_queue_open 是 VFS 的辅助函数，负责 message queue open 相关的状态更新或结果计算。
    fn message_queue_open(
        &self,
        _name: &[u8],
        _options: OpenOptions,
        _mode: u16,
        _attr: MessageQueueCreateAttr,
        _credentials: ProcessCredentials,
    ) -> Result<usize, VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing))
    }

    // message_queue_unlink 是 VFS 的辅助函数，负责 message queue unlink 相关的状态更新或结果计算。
    fn message_queue_unlink(&self, _name: &[u8]) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::NoEntry))
    }

    // message_queue_send 是 VFS 的辅助函数，负责 message queue send 相关的状态更新或结果计算。
    fn message_queue_send(
        &self,
        _fd: usize,
        _bytes: &[u8],
        _priority: u32,
    ) -> Result<MessageQueueSendResult, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // message_queue_receive 是 VFS 的辅助函数，负责 message queue receive 相关的状态更新或结果计算。
    fn message_queue_receive(
        &self,
        _fd: usize,
        _out: &mut [u8],
    ) -> Result<MessageQueueReceiveResult, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // message_queue_getsetattr 是 VFS 的辅助函数，负责 message queue getsetattr 相关的状态更新或结果计算。
    fn message_queue_getsetattr(
        &self,
        _fd: usize,
        _set_nonblocking: Option<bool>,
    ) -> Result<MessageQueueAttributes, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // message_queue_notify 是 VFS 的辅助函数，负责 message queue notify 相关的状态更新或结果计算。
    fn message_queue_notify(
        &self,
        _fd: usize,
        _notification: Option<MessageQueueNotification>,
    ) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 处理 set timerfd time 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
    fn set_timerfd_time(
        &self,
        _fd: usize,
        _now_micros: usize,
        _flags: usize,
        _initial_micros: usize,
        _interval_micros: usize,
        _absolute_flag: usize,
    ) -> Result<TimerFdSpec, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 处理 timerfd time 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
    fn timerfd_time(&self, _fd: usize, _now_micros: usize) -> Result<TimerFdSpec, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 返回 owns stdio fds 字段或派生状态，让调用方无需直接访问内部结构。
    fn owns_stdio_fds(&self) -> bool {
        false
    }

    // 处理 available fd slots below 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn available_fd_slots_below(&self, limit: usize) -> usize {
        core::cmp::min(limit, FD_TABLE_CAPACITY)
    }

    // 处理 getcwd 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    fn getcwd(&self, _out: &mut [u8]) -> Result<usize, VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::RootfsSourceMissing))
    }

    // 返回 unshare fd table 字段或派生状态，让调用方无需直接访问内部结构。
    fn unshare_fd_table(&self) -> Result<(), FdError> {
        Ok(())
    }

    // 处理 close fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn close_fd(&self, _fd: usize) -> Result<(), FdError> {
        Err(FdError::BadFileDescriptor)
    }

    // 处理 fstat fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fstat_fd(&self, _fd: usize) -> Result<VfsStat, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 读取 fd，并在结果进入VFS前完成边界和格式检查。
    fn read_fd(&self, _fd: usize, _out: &mut [u8]) -> Result<usize, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 读取 fd at，并在结果进入VFS前完成边界和格式检查。
    fn read_fd_at(
        &self,
        _fd: usize,
        _offset: u64,
        _out: &mut [u8],
    ) -> Result<usize, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 处理 peek pipe fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn peek_pipe_fd(
        &self,
        _fd: usize,
        _skip: usize,
        _out: &mut [u8],
    ) -> Result<usize, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 写入 fd，同时集中处理短写、地址错误或输出失败。
    fn write_fd(&self, _fd: usize, _bytes: &[u8]) -> Result<usize, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 写入 fd at，同时集中处理短写、地址错误或输出失败。
    fn write_fd_at(
        &self,
        _fd: usize,
        _offset: u64,
        _bytes: &[u8],
    ) -> Result<usize, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 处理 zero fd range 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn zero_fd_range(&self, _fd: usize, _start: u64, _end: u64) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 处理 mmap file backing 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn mmap_file_backing(
        &self,
        _fd: usize,
        _shared: bool,
        _writable: bool,
    ) -> Result<MmapFileBacking, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 读取 mapped file，并在结果进入VFS前完成边界和格式检查。
    fn read_mapped_file(
        &self,
        _inode: u32,
        _file_byte_len: u64,
        _offset: u64,
        _out: &mut [u8],
    ) -> Result<usize, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 写入 mapped file，同时集中处理短写、地址错误或输出失败。
    fn write_mapped_file(
        &self,
        _inode: u32,
        _offset: u64,
        _bytes: &[u8],
    ) -> Result<usize, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 处理 truncate fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn truncate_fd(&self, _fd: usize, _byte_len: u64) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 返回 sync all 字段或派生状态，让调用方无需直接访问内部结构。
    fn sync_all(&self) -> Result<(), VfsRuntimeError> {
        Ok(())
    }

    // 处理 sync fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn sync_fd(&self, _fd: usize) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 处理 fd pipe id 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_pipe_id(&self, _fd: usize) -> Result<Option<usize>, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 处理 fd eventfd id 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_eventfd_id(&self, _fd: usize) -> Result<Option<usize>, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 处理 fd timerfd id 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
    fn fd_timerfd_id(&self, _fd: usize) -> Result<Option<usize>, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 处理 fd epoll id 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_epoll_id(&self, _fd: usize) -> Result<Option<usize>, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 维护 fd signalfd id 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
    fn fd_signalfd_id(&self, _fd: usize) -> Result<Option<usize>, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 处理 fd inotify id 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_inotify_id(&self, _fd: usize) -> Result<Option<usize>, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 处理 fd message queue id 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_message_queue_id(&self, _fd: usize) -> Result<Option<usize>, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 处理 fd socket id 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_socket_id(&self, _fd: usize) -> Result<Option<usize>, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 处理 fd pidfd pid 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_pidfd_pid(&self, _fd: usize) -> Result<Option<Pid>, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 处理 fd process id 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_process_id(&self, _fd: usize) -> Result<Option<Pid>, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 处理 kcmp file 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn kcmp_file(
        &self,
        _pid1: Pid,
        _pid2: Pid,
        _fd1: usize,
        _fd2: usize,
    ) -> Result<i32, VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::UnsupportedPath))
    }

    // 处理 kcmp files 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn kcmp_files(&self, _pid1: Pid, _pid2: Pid) -> Result<i32, VfsRuntimeError> {
        Err(VfsRuntimeError::Vfs(VfsError::UnsupportedPath))
    }

    // 处理 fd timerfd wake micros 的定时器状态，保持硬件计数、内核时间和中断清除顺序一致。
    fn fd_timerfd_wake_micros(
        &self,
        _fd: usize,
        _now_micros: usize,
    ) -> Result<Option<usize>, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 处理 fd pipe write capacity 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_pipe_write_capacity(&self, _fd: usize) -> Result<Option<usize>, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 处理 ioctl fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn ioctl_fd(&self, _fd: usize, _request: usize) -> Result<VfsIoctl, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 处理 fd readable 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_readable(&self, _fd: usize) -> Result<bool, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 处理 fd writable 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_writable(&self, _fd: usize) -> Result<bool, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 处理 fd read hangup 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_read_hangup(&self, _fd: usize) -> Result<bool, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 把 fd write error 压缩成稳定错误编码，供日志、状态寄存器或 errno 路径使用。
    fn fd_write_error(&self, _fd: usize) -> Result<bool, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 处理 lseek fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn lseek_fd(&self, _fd: usize, _offset: i64, _whence: usize) -> Result<u64, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 处理 dir entry at fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn dir_entry_at_fd(&self, _fd: usize) -> Result<Option<VfsDirEntry>, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 处理 set fd offset 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn set_fd_offset(&self, _fd: usize, _offset: u64) -> Result<(), FdError> {
        Err(FdError::BadFileDescriptor)
    }

    // 处理 set fd close on exec 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn set_fd_close_on_exec(&self, _fd: usize, _close_on_exec: bool) -> Result<(), FdError> {
        Err(FdError::BadFileDescriptor)
    }

    // 处理 fd close on exec 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_close_on_exec(&self, _fd: usize) -> Result<bool, FdError> {
        Err(FdError::BadFileDescriptor)
    }

    // 处理 fd status flags 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_status_flags(&self, _fd: usize) -> Result<usize, FdError> {
        Err(FdError::BadFileDescriptor)
    }

    // 处理 set fd status flags 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn set_fd_status_flags(&self, _fd: usize, _flags: usize) -> Result<(), FdError> {
        Err(FdError::BadFileDescriptor)
    }

    // 处理 fd get seals 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_get_seals(&self, _fd: usize) -> Result<u32, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 处理 fd add seals 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn fd_add_seals(&self, _fd: usize, _seals: u32) -> Result<(), VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }

    // 处理 flock fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn flock_fd(
        &self,
        _fd: usize,
        _operation: FlockOperation,
        _nonblocking: bool,
    ) -> Result<(), FdError> {
        Err(FdError::BadFileDescriptor)
    }

    // 处理 flock wait key fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn flock_wait_key_fd(&self, _fd: usize) -> Result<FileFlockWaitKey, FdError> {
        Err(FdError::BadFileDescriptor)
    }

    // 处理 get record lock fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn get_record_lock_fd(
        &self,
        _fd: usize,
        _request: FileRecordLockRequest,
        _owner_pid: usize,
    ) -> Result<Option<FileRecordLock>, FdError> {
        Err(FdError::BadFileDescriptor)
    }

    // 处理 set record lock fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn set_record_lock_fd(
        &self,
        _fd: usize,
        _request: FileRecordLockRequest,
        _owner_pid: usize,
        _wait: bool,
    ) -> Result<(), FdError> {
        Err(FdError::BadFileDescriptor)
    }

    // 处理 record lock wait key fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn record_lock_wait_key_fd(
        &self,
        _fd: usize,
        _request: FileRecordLockRequest,
        _owner_pid: usize,
    ) -> Result<FileRecordLockWaitKey, FdError> {
        Err(FdError::BadFileDescriptor)
    }

    // 处理 duplicate fd min 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn duplicate_fd_min(
        &self,
        _old_fd: usize,
        _min_fd: usize,
        _close_on_exec: bool,
    ) -> Result<usize, FdError> {
        Err(FdError::BadFileDescriptor)
    }

    // 处理 duplicate fd to 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn duplicate_fd_to(
        &self,
        _old_fd: usize,
        _new_fd: usize,
        _close_on_exec: bool,
    ) -> Result<usize, FdError> {
        Err(FdError::BadFileDescriptor)
    }

    // 处理 duplicate process fd 的文件资源，统一 fd 所有权、权限检查和错误返回。
    fn duplicate_process_fd(
        &self,
        _current_pid: Pid,
        _target_pid: Pid,
        _target_fd: usize,
        _close_on_exec: bool,
    ) -> Result<usize, VfsRuntimeError> {
        Err(VfsRuntimeError::Fd(FdError::BadFileDescriptor))
    }
}

// VfsRuntimeError 汇总本路径的失败原因，便于统一转换为 errno 或阻塞状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VfsRuntimeError {
    Fd(FdError),
    Vfs(VfsError),
}

// VfsReadResult 是 VFS 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VfsReadResult {
    bytes: usize,
}

// 集中实现 VfsReadResult 的方法，确保字段不变量只在类型内部被维护。
impl VfsReadResult {
    // 返回 bytes 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn bytes(self) -> usize {
        self.bytes
    }
}

// VfsError 汇总本路径的失败原因，便于统一转换为 errno 或阻塞状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VfsError {
    AlreadyExists,
    Block(BlockIoError),
    CrossDevice,
    DirectoryExpected,
    DirectoryNotEmpty,
    EmptyFile,
    FileTooLarge,
    InvalidPath,
    MetadataCorrupt,
    NoData,
    NoSpace,
    NotExecutable,
    NotRegularFile,
    OperationNotPermitted,
    PathNotFound,
    PermissionDenied,
    ReadOnlyFilesystem,
    Range,
    RootfsSourceMissing,
    TooManySymlinks,
    UnsupportedPath,
    UnsupportedRootfs,
}

// MountedRootfs 是 VFS 的状态载体，字段组合表达需要一起维护的不变量。
pub struct MountedRootfs {
    provider: BlockProvider,
    cache: BlockCache,
    volume: Ext4Volume,
    scratch: Ext4Scratch,
}

// 集中实现 MountedRootfs 的方法，确保字段不变量只在类型内部被维护。
impl MountedRootfs {
    // 处理 mount ext4 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
    pub fn mount_ext4(provider: BlockProvider) -> Result<Self, VfsError> {
        let mut cache = BlockCache::new();
        let volume = Ext4Volume::mount(&mut cache, provider).map_err(map_ext4_error)?;
        Ok(Self {
            provider,
            cache,
            volume,
            scratch: Ext4Scratch::new(),
        })
    }

    // open 是 VFS 的辅助函数，负责 open 相关的状态更新或结果计算。
    pub fn open(&mut self, path: VfsPath<'_>) -> Result<OpenFileDescription, VfsError> {
        self.open_with_options(
            path,
            OpenOptions::from_linux_flags(0).map_err(|_| VfsError::UnsupportedPath)?,
        )
    }

    // open_with_options 是 VFS 的辅助函数，负责 open with options 相关的状态更新或结果计算。
    pub fn open_with_options(
        &mut self,
        path: VfsPath<'_>,
        options: OpenOptions,
    ) -> Result<OpenFileDescription, VfsError> {
        if options.writable() || options.create() || options.truncate() || options.append() {
            return Err(VfsError::UnsupportedPath);
        }
        validate_path(path.bytes())?;
        let file = self
            .volume
            .lookup_path(
                &mut self.cache,
                self.provider,
                path.bytes(),
                &mut self.scratch,
            )
            .map_err(map_ext4_error)?;
        let identity = file.identity();
        if options.directory_required() && !identity.is_directory() {
            return Err(VfsError::DirectoryExpected);
        }
        Ok(OpenFileDescription::with_path_options(
            identity,
            options,
            VfsPathBuffer::from_absolute(path.bytes())?,
        ))
    }

    // 读取 all，并在结果进入VFS前完成边界和格式检查。
    pub fn read_all(
        &mut self,
        file: &OpenFileDescription,
        out: &mut [u8],
    ) -> Result<VfsReadResult, VfsError> {
        let byte_len = file.identity().byte_len();
        if byte_len == 0 {
            return Err(VfsError::EmptyFile);
        }
        if byte_len > out.len() as u64 {
            return Err(VfsError::FileTooLarge);
        }

        self.read_at(file, 0, out)
    }

    // 读取 at，并在结果进入VFS前完成边界和格式检查。
    pub fn read_at(
        &mut self,
        file: &OpenFileDescription,
        offset: u64,
        out: &mut [u8],
    ) -> Result<VfsReadResult, VfsError> {
        let identity = file.identity();
        if !identity.is_regular() {
            return Err(VfsError::NotRegularFile);
        }
        let ext4_file = Ext4File::new(
            identity.inode(),
            identity.byte_len(),
            identity.executable(),
            true,
            false,
            identity.mode(),
            identity.links(),
            identity.blocks(),
        );
        let bytes = self
            .volume
            .read_file(
                &mut self.cache,
                self.provider,
                ext4_file,
                offset,
                out,
                &mut self.scratch,
            )
            .map_err(map_ext4_error)?;
        Ok(VfsReadResult { bytes })
    }

    // readlink 是 VFS 的辅助函数，负责 readlink 相关的状态更新或结果计算。
    pub fn readlink(&mut self, path: VfsPath<'_>, out: &mut [u8]) -> Result<usize, VfsError> {
        validate_path(path.bytes())?;
        let file = self
            .volume
            .lookup_path_no_follow(
                &mut self.cache,
                self.provider,
                path.bytes(),
                &mut self.scratch,
            )
            .map_err(map_ext4_error)?;
        if !file.is_symlink() {
            return Err(VfsError::InvalidPath);
        }
        self.volume
            .read_symlink(&mut self.cache, self.provider, file, out, &mut self.scratch)
            .map_err(map_ext4_error)
    }

    // stat 是 VFS 的辅助函数，负责 stat 相关的状态更新或结果计算。
    pub fn stat(&mut self, path: VfsPath<'_>) -> Result<VfsStat, VfsError> {
        validate_path(path.bytes())?;
        let file = self
            .volume
            .lookup_path(
                &mut self.cache,
                self.provider,
                path.bytes(),
                &mut self.scratch,
            )
            .map_err(map_ext4_error)?;
        Ok(VfsStat::new(
            file.identity(),
            self.volume.block_size() as u32,
        ))
    }

    // stat_no_follow 是 VFS 的辅助函数，负责 stat no follow 相关的状态更新或结果计算。
    pub fn stat_no_follow(&mut self, path: VfsPath<'_>) -> Result<VfsStat, VfsError> {
        validate_path(path.bytes())?;
        let file = self
            .volume
            .lookup_path_no_follow(
                &mut self.cache,
                self.provider,
                path.bytes(),
                &mut self.scratch,
            )
            .map_err(map_ext4_error)?;
        Ok(VfsStat::new(
            file.identity(),
            self.volume.block_size() as u32,
        ))
    }

    // stat_open 是 VFS 的辅助函数，负责 stat open 相关的状态更新或结果计算。
    pub fn stat_open(&self, file: OpenFileDescription) -> VfsStat {
        VfsStat::new(file.identity(), self.volume.block_size() as u32)
    }

    // dir_entry_at 是 VFS 的辅助函数，负责 dir entry at 相关的状态更新或结果计算。
    pub fn dir_entry_at(
        &mut self,
        file: OpenFileDescription,
        offset: u64,
    ) -> Result<Option<VfsDirEntry>, VfsError> {
        if !file.is_directory() {
            return Err(VfsError::DirectoryExpected);
        }
        self.volume
            .read_dir_entry_at(
                &mut self.cache,
                self.provider,
                file.identity(),
                offset,
                &mut self.scratch,
            )
            .map_err(map_ext4_error)
    }

    // 返回 cache 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn cache(&self) -> &BlockCache {
        &self.cache
    }
}

// 将 ext4 error 映射为调用方需要的错误码或状态。
fn map_ext4_error(error: Ext4Error) -> VfsError {
    match error {
        Ext4Error::Block(block) => match block {
            BlockIoError::ProviderMissing => VfsError::RootfsSourceMissing,
            other => VfsError::Block(other),
        },
        Ext4Error::DirectoryExpected => VfsError::DirectoryExpected,
        Ext4Error::FileTooLarge => VfsError::FileTooLarge,
        Ext4Error::MetadataCorrupt => VfsError::MetadataCorrupt,
        Ext4Error::NotRegularFile => VfsError::NotRegularFile,
        Ext4Error::PathNotFound => VfsError::PathNotFound,
        Ext4Error::TooManySymlinks => VfsError::TooManySymlinks,
        Ext4Error::UnsupportedPath => VfsError::UnsupportedPath,
        Ext4Error::UnsupportedRootfs => VfsError::UnsupportedRootfs,
    }
}
