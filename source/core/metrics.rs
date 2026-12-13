//! Aggregate events, never syscall arguments, task IDs or user pointers.
//! Each counter is independent. A snapshot is not a global synchronization point.
use super::syscall::{SyscallError, SyscallOutcome};
use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};

pub(crate) struct Counter(AtomicUsize);

impl Counter {
    const fn new() -> Self {
        Self(AtomicUsize::new(0))
    }
    pub(crate) fn increment(&self) {
        self.0.fetch_add(1, Relaxed);
    }
    pub(crate) fn value(&self) -> usize {
        self.0.load(Relaxed)
    }
}

pub(crate) static CACHE_HITS: Counter = Counter::new();
pub(crate) static CACHE_FILLS: Counter = Counter::new();
pub(crate) static CACHE_EVICTIONS: Counter = Counter::new();
pub(crate) static BLOCK_ERRORS: Counter = Counter::new();

pub(crate) static SYSCALLS: Calls = Calls::new();
pub(crate) struct Calls {
    pub(crate) dispatched: Counter,
    pub(crate) negative_returns: Counter,
    pub(crate) unsupported: Counter,
    pub(crate) blocked: Counter,
    pub(crate) yields: Counter,
    pub(crate) forks: Counter,
    pub(crate) execs: Counter,
}

impl Calls {
    const fn new() -> Self {
        Self {
            dispatched: Counter::new(),
            negative_returns: Counter::new(),
            unsupported: Counter::new(),
            blocked: Counter::new(),
            yields: Counter::new(),
            forks: Counter::new(),
            execs: Counter::new(),
        }
    }

    pub(crate) fn record(&self, result: &SyscallOutcome) {
        self.dispatched.increment();
        match result {
            SyscallOutcome::Return(n) if *n < 0 => {
                self.negative_returns.increment();
                if *n == SyscallError::Unsupported.errno() {
                    self.unsupported.increment();
                }
            }
            SyscallOutcome::Blocked(_) => self.blocked.increment(),
            SyscallOutcome::Yield(_) => self.yields.increment(),
            SyscallOutcome::Fork(_) => self.forks.increment(),
            SyscallOutcome::Exec(_) => self.execs.increment(),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enosys_is_a_subset_of_negative_returns() {
        let calls = Calls::new();
        for value in [3, 0, -1, SyscallError::Unsupported.errno()] {
            calls.record(&SyscallOutcome::Return(value));
        }
        assert_eq!(calls.dispatched.value(), 4);
        assert_eq!(calls.negative_returns.value(), 2);
        assert_eq!(calls.unsupported.value(), 1);
        assert_eq!(calls.blocked.value(), 0);
    }
}
