use super::*;

// 判断 is stdio fd 是否成立，让调用方在产生副作用前先做条件分支。
pub(in crate::core::syscall) const fn is_stdio_fd(fd: usize) -> bool {
    fd == STDOUT_FD || fd == STDERR_FD
}

// 返回两个 usize 的较小值，供无标准库路径复用。
pub(in crate::core::syscall) const fn min_usize(lhs: usize, rhs: usize) -> usize {
    if lhs < rhs {
        lhs
    } else {
        rhs
    }
}
