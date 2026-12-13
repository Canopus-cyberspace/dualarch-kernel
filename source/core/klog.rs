//! Byte-oriented kernel log. Streaming reads and dmesg history have independent cursors.
//! No spinning: an interrupt preempting the owner must never wait on itself.
use core::sync::atomic::{
    AtomicBool, AtomicU8, AtomicUsize,
    Ordering::{Acquire, Relaxed, Release},
};

pub(crate) const CAPACITY: usize = 4096;
pub(crate) static LOG: Log<CAPACITY> = Log::new();

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Error {
    Busy,
    Fault,
}

#[derive(Clone, Copy)]
pub(crate) enum Read {
    Consume,
    Tail,
    TailAndClear,
}

pub(crate) struct Log<const N: usize> {
    held: AtomicBool,
    bytes: [AtomicU8; N],
    head: AtomicUsize,
    unread: AtomicUsize,
    history: AtomicUsize,
    pub(crate) dropped: AtomicUsize,
    pub(crate) overwritten: AtomicUsize,
}

struct Guard<'a>(&'a AtomicBool);
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Release);
    }
}

impl<const N: usize> Log<N> {
    pub(crate) const fn new() -> Self {
        assert!(N > 0);
        Self {
            held: AtomicBool::new(false),
            bytes: [const { AtomicU8::new(0) }; N],
            head: AtomicUsize::new(0),
            unread: AtomicUsize::new(0),
            history: AtomicUsize::new(0),
            dropped: AtomicUsize::new(0),
            overwritten: AtomicUsize::new(0),
        }
    }

    fn acquire(&self) -> Result<Guard<'_>, Error> {
        self.held
            .compare_exchange(false, true, Acquire, Relaxed)
            .map(|_| Guard(&self.held))
            .map_err(|_| Error::Busy)
    }

    pub(crate) fn append(&self, bytes: &[u8]) {
        let Ok(_guard) = self.acquire() else {
            self.dropped.fetch_add(1, Relaxed);
            return;
        };
        let mut head = self.head.load(Relaxed);
        for &byte in &bytes[bytes.len().saturating_sub(N)..] {
            self.bytes[head].store(byte, Relaxed);
            head = (head + 1) % N;
        }
        self.head.store(head, Relaxed);
        let unread = self.unread().saturating_add(bytes.len());
        self.overwritten
            .fetch_add(unread.saturating_sub(N), Relaxed);
        self.unread.store(unread.min(N), Relaxed);
        self.history.store(
            self.history
                .load(Relaxed)
                .saturating_add(bytes.len())
                .min(N),
            Relaxed,
        );
    }

    pub(crate) fn unread(&self) -> usize {
        self.unread.load(Relaxed)
    }

    pub(crate) fn clear(&self) -> Result<(), Error> {
        let _guard = self.acquire()?;
        self.history.store(0, Relaxed);
        Ok(())
    }

    // Copy in bounded chunks. Commit the cursor only after the entire copy
    // succeeds, so retrying a fault cannot silently skip log bytes.
    pub(crate) fn read(
        &self,
        mode: Read,
        max: usize,
        mut copy: impl FnMut(usize, &[u8]) -> Result<(), Error>,
    ) -> Result<usize, Error> {
        if max == 0 {
            return Ok(0);
        }
        let _guard = self.acquire()?;
        let available = match mode {
            Read::Consume => self.unread(),
            _ => self.history.load(Relaxed),
        };
        let count = available.min(max);
        let distance = if matches!(mode, Read::Consume) {
            available
        } else {
            count
        };
        let mut start = (self.head.load(Relaxed) + N - distance) % N;
        let mut chunk = [0; 128];
        let mut offset = 0;
        while offset < count {
            let n = (count - offset).min(chunk.len());
            for byte in &mut chunk[..n] {
                *byte = self.bytes[start].load(Relaxed);
                start = (start + 1) % N;
            }
            copy(offset, &chunk[..n])?;
            offset += n;
        }
        match mode {
            Read::Consume => self.unread.store(available - count, Relaxed),
            Read::TailAndClear => self.history.store(0, Relaxed),
            Read::Tail => {}
        }
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_and_history_are_independent_of_stream_reads() {
        let log = Log::<5>::new();
        log.append(b"abcd");
        assert_eq!(
            log.read(Read::Consume, 2, |_, b| {
                assert_eq!(b, b"ab");
                Ok(())
            }),
            Ok(2)
        );
        log.append(b"efgh");
        assert_eq!(log.overwritten.load(Relaxed), 1);
        assert_eq!(
            log.read(Read::TailAndClear, 3, |_, b| {
                assert_eq!(b, b"fgh");
                Ok(())
            }),
            Ok(3)
        );
        assert_eq!(log.read(Read::Tail, 5, |_, _| unreachable!()), Ok(0));
        assert_eq!(
            log.read(Read::Consume, 10, |_, b| {
                assert_eq!(b, b"defgh");
                Ok(())
            }),
            Ok(5)
        );
        log.append(b"123456789");
        assert_eq!(
            log.read(Read::Tail, 5, |_, b| {
                assert_eq!(b, b"56789");
                Ok(())
            }),
            Ok(5)
        );
    }

    #[test]
    fn nested_writer_never_spins_and_fault_keeps_stream_position() {
        let log = Log::<256>::new();
        log.append(&[7; 190]);
        let result = log.read(Read::Consume, 190, |offset, _| {
            if offset == 0 {
                log.append(b"nested");
                assert_eq!(log.clear(), Err(Error::Busy));
                Ok(())
            } else {
                Err(Error::Fault)
            }
        });
        assert_eq!(result, Err(Error::Fault));
        assert_eq!(log.dropped.load(Relaxed), 1);
        assert_eq!(log.unread(), 190);
        assert_eq!(log.read(Read::Consume, 190, |_, _| Ok(())), Ok(190));
    }
}
