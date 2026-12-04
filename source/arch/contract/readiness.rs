// HardwareReadiness 列出跨架构契约的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HardwareReadiness {
    Ready,
    NotReady(ReadinessReason),
    Unsupported(ReadinessReason),
}

// ReadinessReason 列出跨架构契约的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadinessReason {
    HardwareExecutionNotVerified,
    BlockProviderMissing,
    ContextSwitchNotBound,
    PageTableRootMissing,
    TrapVectorNotInstalled,
    TimerSourceNotBound,
    UserAddressSpaceMissing,
}
