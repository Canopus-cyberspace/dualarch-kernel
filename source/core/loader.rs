//! Shared executable-loader gateway.

// 引入 elf 子模块，将elf 相关逻辑从当前入口拆开。
pub mod elf;

pub use elf::{
    executable_interpreter, prepare_executable_entry, prepare_executable_image,
    prepare_interpreted_executable_image, AuxEntry, AuxVectorPlan, ElfInterpreter, ExecutableAbi,
    ExecutableEntryPlan, ExecutableImage, ExecutableLoadPlan, ExecutableSegmentPlan,
    ExecutableSegmentPlanSet, LoadedUserImage, LoaderBlocker,
};
