use crate::core::block::{BlockProvider, BlockReadCompletion, BlockReadRequest, BlockSector};

// BlockServices 是 跨架构契约 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy)]
pub struct BlockServices {
    provider: BlockProvider,
}

// 集中实现 BlockServices 的方法，确保字段不变量只在类型内部被维护。
impl BlockServices {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(
        read_sector: fn(BlockReadRequest, &mut BlockSector) -> BlockReadCompletion,
    ) -> Self {
        Self {
            provider: BlockProvider::new(read_sector),
        }
    }

    // 返回 provider 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn provider(self) -> BlockProvider {
        self.provider
    }
}
