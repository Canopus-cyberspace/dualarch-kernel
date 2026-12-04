use crate::core::mm::{UserAddressSpace, UserEntryAddress};

// UserRegisterImage 是 任务模型 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserRegisterImage {
    arg0: usize,
    arg1: usize,
    arg2: usize,
}

// 集中实现 UserRegisterImage 的方法，确保字段不变量只在类型内部被维护。
impl UserRegisterImage {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(arg0: usize, arg1: usize, arg2: usize) -> Self {
        Self { arg0, arg1, arg2 }
    }

    // 返回 arg0 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn arg0(self) -> usize {
        self.arg0
    }

    // 返回 arg1 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn arg1(self) -> usize {
        self.arg1
    }

    // 返回 arg2 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn arg2(self) -> usize {
        self.arg2
    }
}

// UserEntrySpec 是 任务模型 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserEntrySpec {
    entry: UserEntryAddress,
    stack_pointer: usize,
    registers: UserRegisterImage,
}

// 集中实现 UserEntrySpec 的方法，确保字段不变量只在类型内部被维护。
impl UserEntrySpec {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(
        entry: UserEntryAddress,
        stack_pointer: usize,
        registers: UserRegisterImage,
    ) -> Self {
        Self {
            entry,
            stack_pointer,
            registers,
        }
    }

    // 返回 entry 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn entry(self) -> UserEntryAddress {
        self.entry
    }

    // 返回 entry pc 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn entry_pc(self) -> usize {
        self.entry.value()
    }

    // 返回 stack pointer 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn stack_pointer(self) -> usize {
        self.stack_pointer
    }

    // 返回 registers 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn registers(self) -> UserRegisterImage {
        self.registers
    }
}

// PendingUserEntry 是 任务模型 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PendingUserEntry {
    address_space: UserAddressSpace,
    registers: UserRegisterImage,
}

// 集中实现 PendingUserEntry 的方法，确保字段不变量只在类型内部被维护。
impl PendingUserEntry {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(address_space: UserAddressSpace, registers: UserRegisterImage) -> Self {
        Self {
            address_space,
            registers,
        }
    }

    // 返回 address space 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn address_space(self) -> UserAddressSpace {
        self.address_space
    }

    // 返回 registers 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn registers(self) -> UserRegisterImage {
        self.registers
    }
}
