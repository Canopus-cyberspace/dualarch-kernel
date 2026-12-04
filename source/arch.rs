//! Architecture gateway.

// 引入 contract 子模块，将跨架构硬件契约从当前入口拆开。
pub mod contract;
// 引入 loongarch64 子模块，将LoongArch64 平台实现从当前入口拆开。
pub mod loongarch64;
// 引入 riscv64 子模块，将RISC-V 平台实现从当前入口拆开。
pub mod riscv64;
