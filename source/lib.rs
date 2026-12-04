#![no_std]
#![deny(warnings)]

// 引入 arch 子模块，将arch 相关逻辑从当前入口拆开。
pub mod arch;
// 引入 core 子模块，将core 相关逻辑从当前入口拆开。
pub mod core;
// 引入 kernel 子模块，将kernel 相关逻辑从当前入口拆开。
pub mod kernel;
// 引入 official 子模块，将official 相关逻辑从当前入口拆开。
pub mod official;

// 引入 panic 子模块，将裸机 panic 处理从当前入口拆开。
#[cfg(not(test))]
mod panic;
