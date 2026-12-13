//! Immutable, sector-addressed storage for diskless boot and test images.
use super::block::{
    BlockIoError, BlockReadCompletion, BlockReadRequest, BlockSector, BLOCK_SECTOR_SIZE,
};

pub struct RamDisk<'a>(&'a [u8]);

impl<'a> RamDisk<'a> {
    pub const fn new(image: &'a [u8]) -> Self {
        Self(image)
    }

    pub fn read(&self, request: BlockReadRequest, out: &mut BlockSector) -> BlockReadCompletion {
        let Some(start) = usize::try_from(request.sector())
            .ok()
            .and_then(|n| n.checked_mul(BLOCK_SECTOR_SIZE))
        else {
            return BlockReadCompletion::failed(request, BlockIoError::RequestOverflow);
        };
        let Some(bytes) = self
            .0
            .get(start..)
            .and_then(|tail| tail.get(..BLOCK_SECTOR_SIZE))
        else {
            return BlockReadCompletion::failed(request, BlockIoError::SectorOutOfRange);
        };
        out.copy_from_slice(bytes);
        BlockReadCompletion::completed(request)
    }
}

#[cfg(embedded_rootfs)]
pub(crate) const fn root_provider(_: super::block::BlockProvider) -> super::block::BlockProvider {
    static IMAGE: RamDisk<'static> = RamDisk::new(include_bytes!(env!("EMBEDDED_ROOTFS_PATH")));
    super::block::BlockProvider::new(|request, out| IMAGE.read(request, out))
}

#[cfg(not(embedded_rootfs))]
pub(crate) const fn root_provider(
    device: super::block::BlockProvider,
) -> super::block::BlockProvider {
    device
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_complete_sectors_are_visible() {
        let mut image = [0; BLOCK_SECTOR_SIZE * 2 + 1];
        image[BLOCK_SECTOR_SIZE..].fill(23);
        let disk = RamDisk::new(&image);
        let mut out = [0; BLOCK_SECTOR_SIZE];
        assert_eq!(disk.read(BlockReadRequest::new(1), &mut out).error(), None);
        for (sector, error) in [
            (2, BlockIoError::SectorOutOfRange),
            (u64::MAX, BlockIoError::RequestOverflow),
        ] {
            let request = BlockReadRequest::new(sector);
            let completion = disk.read(request, &mut out);
            assert_eq!(completion.error(), Some(error));
            assert_eq!(completion.request(), request);
            assert_eq!(out, [23; BLOCK_SECTOR_SIZE]);
        }
    }
}
