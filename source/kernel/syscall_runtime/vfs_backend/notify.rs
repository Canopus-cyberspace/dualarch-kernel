use super::*;

// notify_inotify_description 是 系统调用 VFS 后端 的辅助函数，负责 notify inotify description 相关的状态更新或结果计算。
pub(in crate::kernel::syscall_runtime) fn notify_inotify_description(
    description: OpenFileDescription,
    self_mask: u32,
    parent_mask: u32,
    cookie: u32,
) {
    if let Some(path) = description.path() {
        let linked = !active_overlay().owns_identity(description.identity())
            || active_overlay().is_linked_identity(description.identity());
        let wake_mask = active_inotify_table_mut().notify(
            path,
            self_mask,
            parent_mask,
            description.is_directory(),
            cookie,
            linked,
        );
        wake_inotify_mask(wake_mask);
    }
}

// 处理 notify inotify path 的路径语义，保证 VFS 命名空间和当前工作目录保持一致。
pub(super) fn notify_inotify_path(
    path: VfsPathBuffer,
    self_mask: u32,
    parent_mask: u32,
    is_directory: bool,
    cookie: u32,
) {
    let wake_mask =
        active_inotify_table_mut().notify(path, self_mask, parent_mask, is_directory, cookie, true);
    wake_inotify_mask(wake_mask);
}

// 维护 wake inotify mask 的信号状态，保证屏蔽字、挂起信号和递送顺序一致。
fn wake_inotify_mask(wake_mask: usize) {
    let mut remaining = wake_mask;
    while let Some((inotify_id, next_remaining)) = take_lowest_mask_bit(remaining) {
        let _ = scheduler::wake_inotify_readable_waiters(inotify_id);
        remaining = next_remaining;
    }
}

// 从当前状态中取出 lowest mask bit，并恢复缓冲区或队列的不变量。
fn take_lowest_mask_bit(mask: usize) -> Option<(usize, usize)> {
    if mask == 0 {
        return None;
    }
    let bit = mask & mask.wrapping_neg();
    Some((bit.trailing_zeros() as usize, mask & !bit))
}

// wake_socket_readable 是 系统调用 VFS 后端 的辅助函数，负责 wake socket readable 相关的状态更新或结果计算。
pub(super) fn wake_socket_readable(socket_id: usize) {
    let _ = scheduler::wake_socket_readable_waiters(socket_id);
}

// wake_socket_writable 是 系统调用 VFS 后端 的辅助函数，负责 wake socket writable 相关的状态更新或结果计算。
pub(super) fn wake_socket_writable(socket_id: usize) {
    let _ = scheduler::wake_socket_writable_waiters(socket_id);
}
