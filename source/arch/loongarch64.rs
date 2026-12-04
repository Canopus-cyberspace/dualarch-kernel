//! LoongArch BSP gateway.

// 引入 block 子模块，将块设备抽象从当前入口拆开。
pub mod block;
// 引入 boot 子模块，将启动流程从当前入口拆开。
pub mod boot;
// 引入 console 子模块，将console 相关逻辑从当前入口拆开。
pub mod console;
// 引入 context 子模块，将context 相关逻辑从当前入口拆开。
pub mod context;
// 引入 halt 子模块，将halt 相关逻辑从当前入口拆开。
pub mod halt;
// 引入 mmu 子模块，将mmu 相关逻辑从当前入口拆开。
pub mod mmu;
// 引入 timer 子模块，将timer 相关逻辑从当前入口拆开。
pub mod timer;
// 引入 trap 子模块，将trap 相关逻辑从当前入口拆开。
pub mod trap;
// 引入 trap_block 子模块，将trap_block 相关逻辑从当前入口拆开。
mod trap_block;
// 引入 user_entry 子模块，将user_entry 相关逻辑从当前入口拆开。
pub mod user_entry;
