//! Official-output gateway.

// 引入 judge_output 子模块，将评测输出适配从当前入口拆开。
pub mod judge_output;
// 引入 user_output 子模块，将用户态输出转发从当前入口拆开。
pub mod user_output;
