//! Shared kernel core gateway.

// 引入 block 子模块，将块设备抽象从当前入口拆开。
pub mod block;
pub mod ramdisk;
pub(crate) mod klog;
pub(crate) mod metrics;
// 引入 fs 子模块，将文件系统与 fd 层从当前入口拆开。
pub mod fs;
// 引入 loader 子模块，将用户程序加载器从当前入口拆开。
pub mod loader;
// 引入 mm 子模块，将内存管理从当前入口拆开。
pub mod mm;
// 引入 random 子模块，将随机数辅助逻辑从当前入口拆开。
pub mod random;
// 引入 scheduler 子模块，将调度桥接层从当前入口拆开。
pub mod scheduler;
// 引入 syscall 子模块，将Linux 系统调用兼容层从当前入口拆开。
pub mod syscall;
// 引入 task 子模块，将任务与进程模型从当前入口拆开。
pub mod task;
// 引入 time 子模块，将时间子系统从当前入口拆开。
pub mod time;
