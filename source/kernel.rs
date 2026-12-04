//! Kernel orchestration gateway.

// 引入 boot 子模块，将启动流程从当前入口拆开。
pub mod boot;
// 引入 exec 子模块，将程序执行路径从当前入口拆开。
pub mod exec;
// 引入 exec_buffer 子模块，将exec 临时缓冲区从当前入口拆开。
pub(crate) mod exec_buffer;
// 引入 linker 子模块，将链接边界符号从当前入口拆开。
pub mod linker;
// 引入 scheduler 子模块，将调度桥接层从当前入口拆开。
pub mod scheduler;
// 引入 syscall_runtime 子模块，将系统调用运行时从当前入口拆开。
pub mod syscall_runtime;
