use super::page_table::MappingFlags;

// UserCopyError 汇总本路径的失败原因，便于统一转换为 errno 或阻塞状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UserCopyError {
    AddressOverflow,
    InvalidUserRange,
    NotMapped,
    PermissionDenied,
    Unsupported,
}

// UserMemoryReader 抽象内存管理需要调用的能力，调用方依赖接口而不是绑定具体后端。
pub trait UserMemoryReader {
    // 读取 user，并在结果进入内存管理前完成边界和格式检查。
    fn read_user(&self, address: usize, out: &mut [u8]) -> Result<(), UserCopyError>;
}

// UserMemoryWriter 抽象内存管理需要调用的能力，调用方依赖接口而不是绑定具体后端。
pub trait UserMemoryWriter {
    // 写入 user，同时集中处理短写、地址错误或输出失败。
    fn write_user(&self, address: usize, input: &[u8]) -> Result<(), UserCopyError>;
}

// ProcessMemoryAccess 抽象内存管理需要调用的能力，调用方依赖接口而不是绑定具体后端。
pub trait ProcessMemoryAccess {
    // 读取 process user，并在结果进入内存管理前完成边界和格式检查。
    fn read_process_user(
        &self,
        pid: usize,
        address: usize,
        out: &mut [u8],
    ) -> Result<(), UserCopyError>;

    // 写入 process user，同时集中处理短写、地址错误或输出失败。
    fn write_process_user(
        &self,
        pid: usize,
        address: usize,
        input: &[u8],
    ) -> Result<(), UserCopyError>;
}

// UserMapError 汇总本路径的失败原因，便于统一转换为 errno 或阻塞状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UserMapError {
    AddressOverflow,
    AlreadyMapped,
    FrameExhausted,
    InvalidRange,
    NotReady,
    PermissionDenied,
    Unsupported,
}

// UserMemoryMapper 抽象内存管理需要调用的能力，调用方依赖接口而不是绑定具体后端。
pub trait UserMemoryMapper {
    /// Make a user page accessible without loading or storing user bytes.
    fn prefault_user_page(&self, _page: usize, _write: bool) -> Result<(), UserMapError> {
        Err(UserMapError::Unsupported)
    }

    // 将 zeroed user pages 映射为调用方需要的错误码或状态。
    fn map_zeroed_user_pages(&self, start: usize, byte_len: usize) -> Result<(), UserMapError>;

    // 将 zeroed user pages with flags 映射为调用方需要的错误码或状态。
    fn map_zeroed_user_pages_with_flags(
        &self,
        start: usize,
        byte_len: usize,
        _flags: MappingFlags,
    ) -> Result<(), UserMapError> {
        self.map_zeroed_user_pages(start, byte_len)
    }

    // 将 user page with bytes 映射为调用方需要的错误码或状态。
    fn map_user_page_with_bytes(
        &self,
        _start: usize,
        _flags: MappingFlags,
        _bytes: &[u8; super::PAGE_SIZE],
    ) -> Result<(), UserMapError> {
        Err(UserMapError::Unsupported)
    }

    // 计算或更新 replace zeroed user pages with flags，保持页对齐、权限位和地址边界一致。
    fn replace_zeroed_user_pages_with_flags(
        &self,
        start: usize,
        byte_len: usize,
        flags: MappingFlags,
    ) -> Result<(), UserMapError> {
        self.map_zeroed_user_pages_with_flags(start, byte_len, flags)
    }

    // 计算或更新 protect user pages with flags，保持页对齐、权限位和地址边界一致。
    fn protect_user_pages_with_flags(
        &self,
        _start: usize,
        _byte_len: usize,
        _flags: MappingFlags,
    ) -> Result<(), UserMapError> {
        Err(UserMapError::Unsupported)
    }

    // 计算或更新 unmap user pages，保持页对齐、权限位和地址边界一致。
    fn unmap_user_pages(&self, _start: usize, _byte_len: usize) -> Result<(), UserMapError> {
        Err(UserMapError::Unsupported)
    }

    // 计算或更新 query user pages resident，保持页对齐、权限位和地址边界一致。
    fn query_user_pages_resident(
        &self,
        _start: usize,
        _byte_len: usize,
        _out: &mut [u8],
    ) -> Result<(), UserMapError> {
        Err(UserMapError::Unsupported)
    }

    // 把 cow user page 中的外部标识解析成 内存管理 可以操作的内部对象。
    fn resolve_cow_user_page(
        &self,
        _address: usize,
        _flags: MappingFlags,
    ) -> Result<(), UserMapError> {
        Err(UserMapError::Unsupported)
    }

    // 把 shared file write user page 中的外部标识解析成 内存管理 可以操作的内部对象。
    fn resolve_shared_file_write_user_page(
        &self,
        _address: usize,
        _flags: MappingFlags,
    ) -> Result<(), UserMapError> {
        Err(UserMapError::Unsupported)
    }
}

// NoUserMemory 是 内存管理 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NoUserMemory;

// 为 NoUserMemory 实现 UserMemoryReader，让该类型满足上层抽象接口。
impl UserMemoryReader for NoUserMemory {
    // 读取 user，并在结果进入内存管理前完成边界和格式检查。
    fn read_user(&self, _address: usize, _out: &mut [u8]) -> Result<(), UserCopyError> {
        Err(UserCopyError::Unsupported)
    }
}

// 为 NoUserMemory 实现 UserMemoryWriter，让该类型满足上层抽象接口。
impl UserMemoryWriter for NoUserMemory {
    // 写入 user，同时集中处理短写、地址错误或输出失败。
    fn write_user(&self, _address: usize, _input: &[u8]) -> Result<(), UserCopyError> {
        Err(UserCopyError::Unsupported)
    }
}

// 为 NoUserMemory 实现 ProcessMemoryAccess，让该类型满足上层抽象接口。
impl ProcessMemoryAccess for NoUserMemory {
    // 读取 process user，并在结果进入内存管理前完成边界和格式检查。
    fn read_process_user(
        &self,
        _pid: usize,
        _address: usize,
        _out: &mut [u8],
    ) -> Result<(), UserCopyError> {
        Err(UserCopyError::Unsupported)
    }

    // 写入 process user，同时集中处理短写、地址错误或输出失败。
    fn write_process_user(
        &self,
        _pid: usize,
        _address: usize,
        _input: &[u8],
    ) -> Result<(), UserCopyError> {
        Err(UserCopyError::Unsupported)
    }
}

// 为 NoUserMemory 实现 UserMemoryMapper，让该类型满足上层抽象接口。
impl UserMemoryMapper for NoUserMemory {
    // 将 zeroed user pages 映射为调用方需要的错误码或状态。
    fn map_zeroed_user_pages(&self, _start: usize, _byte_len: usize) -> Result<(), UserMapError> {
        Err(UserMapError::Unsupported)
    }
}

// 在用户空间和内核缓冲之间复制 from user，所有访问都经过地址边界校验。
pub fn copy_from_user<R: UserMemoryReader>(
    reader: &R,
    address: usize,
    out: &mut [u8],
) -> Result<(), UserCopyError> {
    reader.read_user(address, out)
}

// 在用户空间和内核缓冲之间复制 to user，所有访问都经过地址边界校验。
pub fn copy_to_user<W: UserMemoryWriter>(
    writer: &W,
    address: usize,
    input: &[u8],
) -> Result<(), UserCopyError> {
    writer.write_user(address, input)
}

// 将 zeroed user pages 映射为调用方需要的错误码或状态。
pub fn map_zeroed_user_pages<M: UserMemoryMapper>(
    mapper: &M,
    start: usize,
    byte_len: usize,
) -> Result<(), UserMapError> {
    mapper.map_zeroed_user_pages(start, byte_len)
}
