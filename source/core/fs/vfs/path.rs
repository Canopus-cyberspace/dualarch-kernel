use super::*;

// VfsPath 是 VFS 的状态载体，字段组合表达需要一起维护的不变量。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VfsPath<'a> {
    bytes: &'a [u8],
}

// 集中实现 VfsPath<'a> 的方法，确保字段不变量只在类型内部被维护。
impl<'a> VfsPath<'a> {
    // 构造 new 对应值，并在入口处建立字段之间的不变量。
    pub const fn new(bytes: &'a [u8]) -> Result<Self, VfsError> {
        if bytes.is_empty() || bytes[0] != b'/' {
            Err(VfsError::InvalidPath)
        } else {
            Ok(Self { bytes })
        }
    }

    // 返回 bytes 字段或派生状态，让调用方无需直接访问内部结构。
    pub const fn bytes(self) -> &'a [u8] {
        self.bytes
    }
}

// VfsPathBuffer 同时保存缓冲区内容和有效长度，避免容量与实际数据范围混淆。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VfsPathBuffer {
    pub(super) bytes: [u8; VFS_PATH_MAX],
    pub(super) len: usize,
}

// 集中实现 VfsPathBuffer 的方法，确保字段不变量只在类型内部被维护。
impl VfsPathBuffer {
    // 构造 VFS 的初始空状态，后续写入会从这个稳定基线开始。
    pub const fn root() -> Self {
        let mut bytes = [0u8; VFS_PATH_MAX];
        bytes[0] = b'/';
        Self { bytes, len: 1 }
    }

    // 构造 from absolute 对应值，并在入口处建立字段之间的不变量。
    pub fn from_absolute(bytes: &[u8]) -> Result<Self, VfsError> {
        let root = Self::root();
        resolve_path(root.as_path()?, bytes)
    }

    // parent_of_absolute 是 VFS 的辅助函数，负责 parent of absolute 相关的状态更新或结果计算。
    pub fn parent_of_absolute(bytes: &[u8]) -> Result<Self, VfsError> {
        let mut path = Self::from_absolute(bytes)?;
        path.pop_component();
        Ok(path)
    }

    // 把当前值转换成 as path 视图，隐藏内部字段布局。
    pub fn as_path(&self) -> Result<VfsPath<'_>, VfsError> {
        VfsPath::new(&self.bytes[..self.len])
    }

    // 返回 bytes 字段或派生状态，让调用方无需直接访问内部结构。
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    // 把 component 加入当前状态集合，并同步维护长度、索引或等待关系。
    fn push_component(&mut self, component: &[u8]) -> Result<(), VfsError> {
        if component.is_empty() || component.len() > VFS_NAME_MAX {
            return Err(VfsError::InvalidPath);
        }
        let separator = if self.len == 1 { 0 } else { 1 };
        let next_len = self
            .len
            .checked_add(separator)
            .and_then(|len| len.checked_add(component.len()))
            .ok_or(VfsError::InvalidPath)?;
        if next_len > self.bytes.len() {
            return Err(VfsError::InvalidPath);
        }
        if separator != 0 {
            self.bytes[self.len] = b'/';
            self.len += 1;
        }
        self.bytes[self.len..self.len + component.len()].copy_from_slice(component);
        self.len += component.len();
        Ok(())
    }

    // 从当前状态中取出 component，并恢复缓冲区或队列的不变量。
    fn pop_component(&mut self) {
        if self.len == 1 {
            return;
        }
        while self.len > 1 && self.bytes[self.len - 1] != b'/' {
            self.len -= 1;
        }
        if self.len > 1 {
            self.len -= 1;
        }
    }
}

// 把 path 中的外部标识解析成 VFS 可以操作的内部对象。
pub fn resolve_path(cwd: VfsPath<'_>, path: &[u8]) -> Result<VfsPathBuffer, VfsError> {
    if path.is_empty() {
        return Err(VfsError::InvalidPath);
    }

    let mut resolved = if path[0] == b'/' {
        VfsPathBuffer::root()
    } else {
        VfsPathBuffer::from_absolute(cwd.bytes())?
    };
    let mut cursor = if path[0] == b'/' { 1 } else { 0 };
    while cursor < path.len() {
        while cursor < path.len() && path[cursor] == b'/' {
            cursor += 1;
        }
        if cursor >= path.len() {
            break;
        }
        let start = cursor;
        while cursor < path.len() && path[cursor] != b'/' {
            if path[cursor] == 0 {
                return Err(VfsError::InvalidPath);
            }
            cursor += 1;
        }
        let component = &path[start..cursor];
        if component == b"." {
            continue;
        }
        if component == b".." {
            resolved.pop_component();
            continue;
        }
        resolved.push_component(component)?;
    }

    Ok(resolved)
}

// 校验 path，提前拒绝越界、空指针或不受支持的组合。
pub(super) fn validate_path(path: &[u8]) -> Result<(), VfsError> {
    if path.is_empty() || path[0] != b'/' {
        return Err(VfsError::InvalidPath);
    }

    let mut index = 0usize;
    while index < path.len() {
        match path[index] {
            0 => return Err(VfsError::InvalidPath),
            b'.' => {
                let previous_is_separator = index == 0 || path[index - 1] == b'/';
                let next = index + 1;
                let single_dot = next == path.len() || path[next] == b'/';
                let double_dot = next < path.len()
                    && path[next] == b'.'
                    && (next + 1 == path.len() || path[next + 1] == b'/');
                if previous_is_separator && (single_dot || double_dot) {
                    return Err(VfsError::UnsupportedPath);
                }
            }
            _ => {}
        }
        index += 1;
    }

    Ok(())
}

// 校验 symlink target，提前拒绝越界、空指针或不受支持的组合。
pub(super) fn validate_symlink_target(target: &[u8]) -> Result<(), VfsError> {
    if target.is_empty() {
        return Err(VfsError::PathNotFound);
    }
    if target.len() > VFS_OVERLAY_FILE_BYTES {
        return Err(VfsError::FileTooLarge);
    }
    let mut index = 0usize;
    while index < target.len() {
        if target[index] == 0 {
            return Err(VfsError::InvalidPath);
        }
        index += 1;
    }
    Ok(())
}

// 校验 mount text，提前拒绝越界、空指针或不受支持的组合。
pub(super) fn validate_mount_text(bytes: &[u8]) -> Result<(), VfsError> {
    if bytes.is_empty() || bytes.len() > VFS_MOUNT_TEXT_MAX {
        return Err(VfsError::InvalidPath);
    }

    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == 0 {
            return Err(VfsError::InvalidPath);
        }
        index += 1;
    }

    Ok(())
}
