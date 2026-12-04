use super::*;

// extent_depth 是 EXT4 解析器 的辅助函数，负责 extent depth 相关的状态更新或结果计算。
pub(super) fn extent_depth(node: &[u8; EXT4_MAX_BLOCK_SIZE]) -> Result<u16, Ext4Error> {
    if read_u16(node, 0)? != EXT4_EXTENT_MAGIC {
        Err(Ext4Error::MetadataCorrupt)
    } else {
        Ok(read_u16(node, 6)?)
    }
}

// extent_leaf_lookup 是 EXT4 解析器 的辅助函数，负责 extent leaf lookup 相关的状态更新或结果计算。
pub(super) fn extent_leaf_lookup(
    node: &[u8; EXT4_MAX_BLOCK_SIZE],
    logical_block: u32,
) -> Result<Option<u64>, Ext4Error> {
    let entries = read_u16(node, 2)? as usize;
    let mut index = 0usize;
    while index < entries {
        let offset = EXT4_EXTENT_HEADER_SIZE + index * EXT4_EXTENT_SIZE;
        if offset + EXT4_EXTENT_SIZE > node.len() {
            return Err(Ext4Error::MetadataCorrupt);
        }
        let first = read_u32(node, offset)?;
        let len_raw = read_u16(node, offset + 4)?;
        let start_hi = read_u16(node, offset + 6)? as u64;
        let start_lo = read_u32(node, offset + 8)? as u64;
        let initialized_len = (len_raw & 0x7fff) as u32;
        if initialized_len == 0 {
            return Err(Ext4Error::MetadataCorrupt);
        }
        if first <= logical_block && logical_block < first + initialized_len {
            if len_raw & 0x8000 != 0 {
                return Ok(None);
            }
            let start = start_lo | (start_hi << 32);
            return Ok(Some(start + (logical_block - first) as u64));
        }
        index += 1;
    }

    Ok(None)
}

// extent_index_lookup 是 EXT4 解析器 的辅助函数，负责 extent index lookup 相关的状态更新或结果计算。
pub(super) fn extent_index_lookup(
    node: &[u8; EXT4_MAX_BLOCK_SIZE],
    logical_block: u32,
) -> Result<u64, Ext4Error> {
    let entries = read_u16(node, 2)? as usize;
    if entries == 0 {
        return Err(Ext4Error::MetadataCorrupt);
    }

    let mut selected = None;
    let mut index = 0usize;
    while index < entries {
        let offset = EXT4_EXTENT_HEADER_SIZE + index * EXT4_EXTENT_INDEX_SIZE;
        if offset + EXT4_EXTENT_INDEX_SIZE > node.len() {
            return Err(Ext4Error::MetadataCorrupt);
        }
        let first = read_u32(node, offset)?;
        if first <= logical_block {
            let leaf_lo = read_u32(node, offset + 4)? as u64;
            let leaf_hi = read_u16(node, offset + 8)? as u64;
            selected = Some(leaf_lo | (leaf_hi << 32));
        } else {
            break;
        }
        index += 1;
    }

    selected.ok_or(Ext4Error::MetadataCorrupt)
}
