use super::{MappingFlags, PAGE_SIZE};

// UserFaultAccess 列出内存管理的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UserFaultAccess {
    Execute,
    Read,
    Write,
}

// 集中实现 UserFaultAccess 的方法，确保字段不变量只在类型内部被维护。
impl UserFaultAccess {
    // 判断 is allowed by 是否成立，让调用方在产生副作用前先做条件分支。
    pub const fn is_allowed_by(self, flags: MappingFlags) -> bool {
        match self {
            Self::Execute => flags.is_user_accessible() && flags.is_executable(),
            Self::Read => flags.is_user_accessible() && flags.is_readable(),
            Self::Write => flags.is_user_accessible() && flags.is_writable(),
        }
    }
}

// UserFaultBacking 列出内存管理的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UserFaultBacking {
    DemandZero,
    Resident,
}

// 集中实现 UserFaultBacking 的方法，确保字段不变量只在类型内部被维护。
impl UserFaultBacking {
    // 返回 can zero fill 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn can_zero_fill(self) -> bool {
        match self {
            Self::DemandZero => true,
            Self::Resident => false,
        }
    }
}

// UserFaultDisposition 列出内存管理的互斥结果分支，match 时可以显式覆盖每种情况。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UserFaultDisposition {
    InvalidAddress,
    MappedRegion {
        page_start: usize,
        flags: MappingFlags,
        backing: UserFaultBacking,
    },
    PermissionDenied {
        region_start: usize,
        region_end: usize,
        flags: MappingFlags,
    },
}

// 计算或更新 user fault page start，保持页对齐、权限位和地址边界一致。
pub const fn user_fault_page_start(address: usize) -> usize {
    address / PAGE_SIZE * PAGE_SIZE
}
