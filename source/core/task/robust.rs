use crate::core::mm::{copy_from_user, copy_to_user, UserMemoryReader, UserMemoryWriter};
use crate::core::scheduler;

use super::Pid;

// ROBUST_LIST_HEAD_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const ROBUST_LIST_HEAD_SIZE: usize = 24;
// ROBUST_LIST_NEXT_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const ROBUST_LIST_NEXT_OFFSET: usize = 0;
// ROBUST_LIST_FUTEX_OFFSET_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const ROBUST_LIST_FUTEX_OFFSET_OFFSET: usize = 8;
// ROBUST_LIST_PENDING_OFFSET 表示地址或页布局参数，底层地址计算必须和它保持一致。
const ROBUST_LIST_PENDING_OFFSET: usize = 16;
// ROBUST_LIST_ENTRY_LIMIT 固定长度或数量边界，相关检查统一引用这个约束。
const ROBUST_LIST_ENTRY_LIMIT: usize = 128;
// FUTEX_WORD_SIZE 固定长度或数量边界，相关检查统一引用这个约束。
const FUTEX_WORD_SIZE: usize = core::mem::size_of::<u32>();
// FUTEX_WAITERS 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const FUTEX_WAITERS: u32 = 0x8000_0000;
// FUTEX_OWNER_DIED 是任务模型依赖的固定常量，集中定义可以避免同一数值在多处漂移。
const FUTEX_OWNER_DIED: u32 = 0x4000_0000;
// FUTEX_TID_MASK 表示 ABI 标志位或掩码，解析用户选项时用它拆分权限和行为。
const FUTEX_TID_MASK: u32 = 0x3fff_ffff;

// cleanup_thread_exit_futexes 是 任务模型 的辅助函数，负责 cleanup thread exit futexes 相关的状态更新或结果计算。
pub fn cleanup_thread_exit_futexes<M: UserMemoryReader + UserMemoryWriter>(
    memory: &M,
    pid: Pid,
    clear_child_tid: usize,
    robust_list_head: usize,
    robust_list_len: usize,
) {
    clear_child_tid_and_wake(memory, clear_child_tid);
    cleanup_robust_list(memory, pid, robust_list_head, robust_list_len);
}

// clear_child_tid_and_wake 是 任务模型 的辅助函数，负责 clear child tid and wake 相关的状态更新或结果计算。
fn clear_child_tid_and_wake<W: UserMemoryWriter>(memory: &W, clear_child_tid: usize) {
    if !valid_futex_address(clear_child_tid) {
        return;
    }

    if copy_to_user(memory, clear_child_tid, &0u32.to_le_bytes()).is_ok() {
        let _ = scheduler::wake_futex_waiters(clear_child_tid, 1);
    }
}

// cleanup_robust_list 是 任务模型 的辅助函数，负责 cleanup robust list 相关的状态更新或结果计算。
fn cleanup_robust_list<M: UserMemoryReader + UserMemoryWriter>(
    memory: &M,
    pid: Pid,
    head: usize,
    len: usize,
) {
    if head == 0 || len != ROBUST_LIST_HEAD_SIZE {
        return;
    }

    let futex_offset =
        match read_isize(memory, field_address(head, ROBUST_LIST_FUTEX_OFFSET_OFFSET)) {
            Some(offset) => offset,
            None => return,
        };
    let pending = read_usize(memory, field_address(head, ROBUST_LIST_PENDING_OFFSET)).unwrap_or(0);
    if pending != 0 && pending != head {
        mark_robust_futex_owner_died(memory, pid, pending, futex_offset);
    }

    let mut current = match read_usize(memory, field_address(head, ROBUST_LIST_NEXT_OFFSET)) {
        Some(next) => next,
        None => return,
    };
    let mut walked = 0usize;
    while current != 0 && current != head && walked < ROBUST_LIST_ENTRY_LIMIT {
        let entry = current;
        current = match read_usize(memory, field_address(entry, ROBUST_LIST_NEXT_OFFSET)) {
            Some(next) => next,
            None => return,
        };
        if entry != pending {
            mark_robust_futex_owner_died(memory, pid, entry, futex_offset);
        }
        walked += 1;
    }
}

// mark_robust_futex_owner_died 是 任务模型 的辅助函数，负责 mark robust futex owner died 相关的状态更新或结果计算。
fn mark_robust_futex_owner_died<M: UserMemoryReader + UserMemoryWriter>(
    memory: &M,
    pid: Pid,
    entry: usize,
    futex_offset: isize,
) {
    let futex_addr = match robust_futex_address(entry, futex_offset) {
        Some(address) if valid_futex_address(address) => address,
        _ => return,
    };
    let value = match read_u32(memory, futex_addr) {
        Some(value) => value,
        None => return,
    };
    let owner_tid = pid.value() as u32 & FUTEX_TID_MASK;
    if value & FUTEX_TID_MASK != owner_tid {
        return;
    }

    let next_value = (value & FUTEX_WAITERS) | FUTEX_OWNER_DIED;
    if write_u32(memory, futex_addr, next_value) && value & FUTEX_WAITERS != 0 {
        let _ = scheduler::wake_futex_waiters(futex_addr, 1);
    }
}

// 计算或更新 robust futex address，保持页对齐、权限位和地址边界一致。
fn robust_futex_address(entry: usize, offset: isize) -> Option<usize> {
    if offset >= 0 {
        entry.checked_add(offset as usize)
    } else {
        entry.checked_sub(offset.checked_neg()? as usize)
    }
}

// 计算或更新 field address，保持页对齐、权限位和地址边界一致。
fn field_address(base: usize, offset: usize) -> Option<usize> {
    base.checked_add(offset)
}

// 计算或更新 valid futex address，保持页对齐、权限位和地址边界一致。
const fn valid_futex_address(address: usize) -> bool {
    address != 0 && address % FUTEX_WORD_SIZE == 0
}

// 读取 usize，并在结果进入任务模型前完成边界和格式检查。
fn read_usize<R: UserMemoryReader>(memory: &R, address: Option<usize>) -> Option<usize> {
    let mut raw = [0u8; core::mem::size_of::<usize>()];
    copy_from_user(memory, address?, &mut raw).ok()?;
    Some(usize::from_le_bytes(raw))
}

// 读取 isize，并在结果进入任务模型前完成边界和格式检查。
fn read_isize<R: UserMemoryReader>(memory: &R, address: Option<usize>) -> Option<isize> {
    read_usize(memory, address).map(|value| value as isize)
}

// 读取 u32，并在结果进入任务模型前完成边界和格式检查。
fn read_u32<R: UserMemoryReader>(memory: &R, address: usize) -> Option<u32> {
    let mut raw = [0u8; FUTEX_WORD_SIZE];
    copy_from_user(memory, address, &mut raw).ok()?;
    Some(u32::from_le_bytes(raw))
}

// 写入 u32，同时集中处理短写、地址错误或输出失败。
fn write_u32<W: UserMemoryWriter>(memory: &W, address: usize, value: u32) -> bool {
    copy_to_user(memory, address, &value.to_le_bytes()).is_ok()
}
