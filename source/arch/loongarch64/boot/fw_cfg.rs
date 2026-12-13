//! QEMU virt direct boot without a firmware device tree.
//! The file directory is big endian. LoongArch etc/memmap records are little
//! endian and describe physical RAM banks, including the gap below high RAM.
//! https://www.qemu.org/docs/master/specs/fw_cfg.html
//! https://github.com/qemu/qemu/blob/master/hw/loongarch/virt.c

use crate::core::mm::{BootMemoryBlocker as Error, KernelImageRange, PhysRange, PAGE_SIZE};

const SIGNATURE: u16 = 0;
const DIRECTORY: u16 = 0x19;
const FILE_FIRST: u16 = 0x20;
const MAX_FILES: u32 = 4096;
const MAX_BANKS: usize = 256;
const RECORD_BYTES: usize = 24;
const RAM: u32 = 1;

trait Firmware {
    fn select(&mut self, key: u16);
    fn read<const N: usize>(&mut self) -> [u8; N];
}

#[cfg(target_arch = "loongarch64")]
struct BootPort;

#[cfg(target_arch = "loongarch64")]
impl Firmware for BootPort {
    fn select(&mut self, key: u16) {
        // Called only by the boot CPU in direct addressing mode, before
        // activating paging or the uncached direct-map window.
        unsafe { (0x1e02_0008 as *mut u16).write_volatile(key.to_be()) }
    }

    fn read<const N: usize>(&mut self) -> [u8; N] {
        core::array::from_fn(|_| unsafe { (0x1e02_0000 as *const u8).read_volatile() })
    }
}

#[cfg(target_arch = "loongarch64")]
pub(super) fn memory_after_kernel(image: KernelImageRange) -> Result<PhysRange, Error> {
    discover(&mut BootPort, image)
}

fn discover(port: &mut impl Firmware, image: KernelImageRange) -> Result<PhysRange, Error> {
    port.select(SIGNATURE);
    if port.read::<4>() != *b"QEMU" {
        return Err(Error::FirmwarePointerMissing);
    }
    port.select(DIRECTORY);
    let count = u32::from_be_bytes(port.read());
    if count > MAX_FILES {
        return Err(Error::FirmwareTableMalformed);
    }
    for _ in 0..count {
        let size = u32::from_be_bytes(port.read()) as usize;
        let key = u16::from_be_bytes(port.read());
        let _reserved = port.read::<2>();
        let name = port.read::<56>();
        if !name.starts_with(b"etc/memmap\0") {
            continue;
        }
        if !(FILE_FIRST..0x4000).contains(&key)
            || size == 0
            || size % RECORD_BYTES != 0
            || size / RECORD_BYTES > MAX_BANKS
        {
            return Err(Error::FirmwareTableMalformed);
        }
        port.select(key);
        return read_banks(port, size / RECORD_BYTES, image);
    }
    Err(Error::MemoryNodeMissing)
}

fn read_banks(
    port: &mut impl Firmware,
    count: usize,
    image: KernelImageRange,
) -> Result<PhysRange, Error> {
    let mut end_of_ram = None;
    let mut limit = 1usize << 48;
    for _ in 0..count {
        let start = u64::from_le_bytes(port.read()) as usize;
        let size = u64::from_le_bytes(port.read()) as usize;
        let kind = u32::from_le_bytes(port.read());
        let _reserved = port.read::<4>();
        let end = start
            .checked_add(size)
            .ok_or(Error::FirmwareTableMalformed)?;
        if size == 0 {
            continue;
        }
        if kind != RAM {
            if start < image.end() && end > image.start() {
                return Err(Error::KernelImageOutsideUsableMemory);
            }
            if start >= image.end() {
                limit = limit.min(start);
            }
        } else if start <= image.start() && image.end() <= end {
            if end_of_ram.replace(end).is_some() {
                return Err(Error::FirmwareTableMalformed);
            }
        }
    }
    let end = end_of_ram
        .ok_or(Error::KernelImageOutsideUsableMemory)?
        .min(limit);
    let start = image
        .end()
        .checked_add(PAGE_SIZE - 1)
        .ok_or(Error::NoUsableFramesAfterKernel)?;
    PhysRange::new(start & !(PAGE_SIZE - 1), end & !(PAGE_SIZE - 1))
        .map_err(|_| Error::NoUsableFramesAfterKernel)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Mock {
        directory: [u8; 132],
        map: [u8; 72],
        key: u16,
        offset: usize,
    }

    impl Firmware for Mock {
        fn select(&mut self, key: u16) {
            self.key = key;
            self.offset = 0;
        }

        fn read<const N: usize>(&mut self) -> [u8; N] {
            let bytes: &[u8] = match self.key {
                SIGNATURE => b"QEMU",
                DIRECTORY => &self.directory,
                0x41 => &self.map,
                _ => panic!("wrong file selector"),
            };
            self.offset += N;
            bytes[self.offset - N..self.offset].try_into().unwrap()
        }
    }

    impl Mock {
        fn new() -> Self {
            let mut port = Self {
                directory: [0; 132],
                map: [0; 72],
                key: 0xffff,
                offset: 0,
            };
            port.directory[..4].copy_from_slice(&2u32.to_be_bytes());
            port.directory[12..24].copy_from_slice(b"etc/memmap-x");
            port.directory[68..72].copy_from_slice(&72u32.to_be_bytes());
            port.directory[72..74].copy_from_slice(&0x41u16.to_be_bytes());
            port.directory[76..86].copy_from_slice(b"etc/memmap");
            port.bank(0, 0, 0x1000_0000, RAM);
            port.bank(1, 0x8000_0000, 0x1800_0000, RAM);
            port
        }

        fn bank(&mut self, n: usize, base: u64, size: u64, kind: u32) {
            let record = &mut self.map[n * RECORD_BYTES..];
            record[..8].copy_from_slice(&base.to_le_bytes());
            record[8..16].copy_from_slice(&size.to_le_bytes());
            record[16..20].copy_from_slice(&kind.to_le_bytes());
        }

        fn range(&mut self) -> Result<PhysRange, Error> {
            discover(
                self,
                KernelImageRange::new(0x9000_0000, 0x9400_0001).unwrap(),
            )
        }
    }

    #[test]
    fn follows_firmware_bank_boundaries_and_page_alignment() {
        let mut port = Mock::new();
        assert_eq!(
            port.range(),
            Ok(PhysRange::new(0x9400_1000, 0x9800_0000).unwrap())
        );
        port.bank(1, 0x9000_0000, 0x3000_0000, RAM);
        assert_eq!(port.range().unwrap().end(), 0xc000_0000);
        port.bank(2, 0xa000_0123, PAGE_SIZE as u64, 2);
        assert_eq!(port.range().unwrap().end(), 0xa000_0000);
    }

    #[test]
    fn missing_or_invalid_directory_never_selects_a_file() {
        let mut port = Mock::new();
        port.directory[76] = 0;
        assert_eq!(port.range(), Err(Error::MemoryNodeMissing));
        port.directory[..4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(port.range(), Err(Error::FirmwareTableMalformed));
        let mut port = Mock::new();
        port.directory[68..72].copy_from_slice(&71u32.to_be_bytes());
        assert_eq!(port.range(), Err(Error::FirmwareTableMalformed));
        port.directory[68..72].copy_from_slice(&72u32.to_be_bytes());
        port.directory[72..74].copy_from_slice(&0x4000u16.to_be_bytes());
        assert_eq!(port.range(), Err(Error::FirmwareTableMalformed));
    }

    #[test]
    fn rejects_unbacked_overlapping_and_overflowing_images() {
        let mut port = Mock::new();
        port.bank(1, 0x8000_0000, 0x1000_0000, RAM);
        assert_eq!(port.range(), Err(Error::KernelImageOutsideUsableMemory));
        port.bank(1, 0x8000_0000, 0x1400_1000, RAM);
        assert_eq!(port.range(), Err(Error::NoUsableFramesAfterKernel));
        port.bank(2, 0x9000_1000, 0x1000, 2);
        assert_eq!(port.range(), Err(Error::KernelImageOutsideUsableMemory));
        port.bank(2, u64::MAX, 1, RAM);
        assert_eq!(port.range(), Err(Error::FirmwareTableMalformed));
    }
}
