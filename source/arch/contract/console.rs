// FatalConsole 是 跨架构契约 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy)]
pub struct FatalConsole {
    write: fn(&[u8]) -> usize,
}

// 集中实现 FatalConsole 的方法，确保字段不变量只在类型内部被维护。
impl FatalConsole {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(write: fn(&[u8]) -> usize) -> Self {
        Self { write }
    }

    // 返回 writer 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn writer(self) -> fn(&[u8]) -> usize {
        self.write
    }

    // write 是 跨架构契约 的辅助函数，负责 write 相关的状态更新或结果计算。
    pub fn write(self, bytes: &[u8]) -> usize {
        (self.write)(bytes)
    }
}
