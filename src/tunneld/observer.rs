//! Passive netlink observer for the validated IPsec session namespace.
//!
//! This module is read-only and passive: the socket belongs to the validated
//! namespace (never `NETLINK_LISTEN_ALL_NSID`, never `NETLINK_NO_ENOBUFS`), is
//! non-blocking and close-on-exec, and never interprets the payload of a
//! datagram. The only action on one is to mark invalidation by batch. The
//! bounded confirmation phase drains the batch, hands a plain [`DrainOutcome`]
//! to the caller and discards the events themselves.

use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
};

#[cfg(test)]
use std::os::fd::{AsFd, BorrowedFd};

/// Bit N in `nl_groups` corresponds to group N + 1.
/// Link group = 1 (bit 0), IPv4 interface address group = 5 (bit 4),
/// IPv4 route group = 7 (bit 6), IPv4 rule group = 8 (bit 7) and
/// Nexthop group = 32 (bit 31): the five groups the observer subscribes to,
/// nothing else. This is the mask the kernel assigns from the request.
const GROUPS_MASK: u32 = (1 << 0) | (1 << 4) | (1 << 6) | (1 << 7) | (1 << 31);

// The documented composition is exactly the five groups the observer needs.
const _: () = assert!(GROUPS_MASK == 0x8000_00D1);

/// Maximum datagrams consumed by one drain pass. A batch that reaches this
/// cap is reported as incomplete and must be treated as pending work, never as
/// a clean queue.
pub(super) const FRAMES_PER_PASS: u32 = 128;

/// One `recvmsg` buffer. Deliberately larger than a typical multicast
/// datagram so only genuinely oversized frames are marked truncated.
const BUFFER_SIZE: usize = 32 * 1024;

/// One drain pass, classified for the caller. No datagram text, attributes
/// or payload are read or stored; only the shape of the reception is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct DrainOutcome {
    /// Datagrams successfully received.
    pub(super) frames: u32,
    /// `Some` when the queue reported a loss; `None` otherwise.
    pub(super) loss: Option<DrainLoss>,
    /// Set when the frame cap was reached and the batch may still have more
    /// datagrams queued. The caller must treat it as pending, never as a clean
    /// queue.
    pub(super) capped: bool,
    /// Set when a read was interrupted by a signal (EINTR). The pass ends at
    /// the interruption: it is transient, still invalid and bounded. It is
    /// never a capacity loss and the queue is never observed quiet when this
    /// flag is set, so a pass carrying it must never confirm anything.
    pub(super) interrupted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DrainLoss {
    /// The kernel dropped datagrams (`ENOBUFS`, `EMSGSIZE`).
    Capacity,
    /// The datagram did not fit the buffer (`MSG_TRUNC`/`MSG_CTRUNC`).
    Truncated,
    /// Any other reception error. The descriptor must not be trusted.
    Other,
}

impl DrainOutcome {
    /// True when the pass saw anything the caller must not ignore: frames, a
    /// loss or an interruption. A signal-interrupted pass is still invalid —
    /// the queue was not observed and is not trusted — though it is never a
    /// persistent capacity loss.
    pub(super) fn invalidated(&self) -> bool {
        self.frames > 0 || self.loss.is_some() || self.interrupted
    }

    /// True when the queue was observed exhausted: no frames, no loss, no
    /// cap and no interruption — the batch went to an empty EAGAIN read.
    ///
    /// A pass is inconclusive — never a clean queue, never a basis for a
    /// stamp — whenever it ends by reaching the frame cap, by reporting a
    /// loss, by interruption, or by consuming any frame, including a zero-byte
    /// datagram: a zero-byte read is a datagram that was removed from the
    /// queue, not an end-of-queue signal. Only a zero-frame pass that reached
    /// EAGAIN with the queue empty is quiet.
    pub(super) fn quiet(&self) -> bool {
        self.frames == 0 && self.loss.is_none() && !self.capped && !self.interrupted
    }

    /// True when the loss is attributable to queue capacity, either on the
    /// kernel side or on the frame size. An interruption is never a capacity
    /// loss.
    #[cfg(test)]
    pub(super) fn capacity_loss(&self) -> bool {
        matches!(
            self.loss,
            Some(DrainLoss::Capacity) | Some(DrainLoss::Truncated)
        )
    }
}

trait Reader {
    fn recv(&mut self, buffer: &mut [u8]) -> io::Result<(u32, i32)>;
}

/// A 12-byte `struct sockaddr_nl` (sa_family_t family; unsigned short nl_pad;
/// int nl_pid; unsigned int nl_groups), stable kernel ABI.
#[repr(C)]
struct SockaddrNl {
    family: u16,
    pad: u16,
    pid: u32,
    groups: u32,
}

struct LiveReader {
    fd: OwnedFd,
}

impl Reader for LiveReader {
    fn recv(&mut self, buffer: &mut [u8]) -> io::Result<(u32, i32)> {
        let mut iov = libc::iovec {
            iov_base: buffer.as_mut_ptr() as *mut libc::c_void,
            iov_len: buffer.len(),
        };
        let mut msg = libc::msghdr {
            msg_name: std::ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: &mut iov,
            msg_iovlen: 1,
            msg_control: std::ptr::null_mut(),
            msg_controllen: 0,
            msg_flags: 0,
        };
        // SAFETY: msg is fully initialized, iov points at a live exclusive
        // buffer of at least `buffer.len()` bytes, and the descriptor is
        // owned and live. recvmsg writes into the buffer on success and sets
        // an errno on failure.
        let written = unsafe { libc::recvmsg(self.fd.as_raw_fd(), &mut msg, 0) };
        if written < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((written as u32, msg.msg_flags))
    }
}

fn drain_impl<R: Reader>(reader: &mut R, cap: u32) -> DrainOutcome {
    let mut outcome = DrainOutcome {
        frames: 0,
        loss: None,
        capped: false,
        interrupted: false,
    };
    let mut buffer = vec![0u8; BUFFER_SIZE];
    loop {
        if outcome.frames >= cap {
            outcome.capped = true;
            break;
        }
        match reader.recv(&mut buffer) {
            Ok((_bytes, flags)) => {
                // A zero-length datagram consumed this read: it is a frame
                // that left the queue, not an empty queue. Count it, keep the
                // existing flag semantics and continue past it.
                if flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
                    outcome.loss = Some(DrainLoss::Truncated);
                }
                outcome.frames += 1;
            }
            Err(error) => match error.raw_os_error() {
                Some(code) if code == libc::EINTR => {
                    // The pass was interrupted by a signal. Record it and end
                    // the pass here: the queue is not observed, the interruption
                    // is transient, and the pass must not burn further reads.
                    // The caller treats it as an invalid, bounded pass.
                    outcome.interrupted = true;
                    break;
                }
                Some(code) if code == libc::EAGAIN => break,
                Some(code) if code == libc::ENOBUFS || code == libc::EMSGSIZE => {
                    outcome.loss = Some(DrainLoss::Capacity);
                    break;
                }
                _ => {
                    outcome.loss = Some(DrainLoss::Other);
                    break;
                }
            },
        }
    }
    outcome
}

/// Confirm the kernel assigned the requested multicast membership: exactly
/// the five groups the mask names, no more and no less. `NETLINK_LIST_MEMBERSHIPS`
/// returns an array of u32 words, one per 32 group bits, and each word holds the
/// bits of the bitmap the kernel recorded for the socket.
fn verify_membership(fd: RawFd) -> io::Result<()> {
    let mut buffer = [0u8; 8];
    let mut len: libc::socklen_t = buffer.len() as _;
    // SAFETY: fd is a live descriptor owned by the caller; the buffer is live
    // and passes the requested length to the kernel.
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_NETLINK,
            libc::NETLINK_LIST_MEMBERSHIPS,
            buffer.as_mut_ptr() as *mut libc::c_void,
            &mut len,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    if len < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "NETLINK_LIST_MEMBERSHIPS returned no membership",
        ));
    }
    let word = |offset: usize| u32::from_ne_bytes(buffer[offset..offset + 4].try_into().unwrap());
    if word(0) != GROUPS_MASK {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "netlink membership differs from the requested mask",
        ));
    }
    if len >= 8 && word(4) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "netlink membership includes unaudited groups",
        ));
    }
    Ok(())
}

fn create_reader() -> io::Result<LiveReader> {
    // SAFETY: the arguments are valid; a successful call returns a descriptor
    // owned by this process; a failure returns -1 with an errno set.
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is a fresh descriptor owned by this process.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // Non-blocking: the read path must never stall the confirmation.
    // SAFETY: fd is a live, exclusively owned descriptor.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: same as above; flags were just read from this descriptor.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // Bind with the group mask. The kernel assigns the local pid; the address
    // space carries only the mask. `nl_groups` bit N covers group N + 1.
    let address = SockaddrNl {
        family: libc::AF_NETLINK as u16,
        pad: 0,
        pid: 0,
        groups: GROUPS_MASK,
    };
    // SAFETY: address is a fully initialized 12-byte sockaddr-like address,
    // cast to *const libc::sockaddr whose ABI accepts family + payload.
    let bound = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            &address as *const SockaddrNl as *const libc::sockaddr,
            std::mem::size_of::<SockaddrNl>() as libc::socklen_t,
        )
    };
    if bound < 0 {
        return Err(io::Error::last_os_error());
    }
    // The kernel silently caps an unsupported group, so verify the membership
    // instead of trusting the request: the socket must carry exactly the five
    // groups the mask names after the bind.
    verify_membership(fd.as_raw_fd())?;
    Ok(LiveReader { fd })
}

/// A passive netlink observer of the installed namespace, held only for the
/// confirmation that validates the deployment.
pub(super) struct Observer {
    reader: LiveReader,
    generation: String,
    /// Monotonic: one bump per batch that yields frames, a loss or an
    /// interruption. Never reset.
    sequence: u64,
}

impl Observer {
    /// Arm the socket for one validated generation. The caller already
    /// validated the receipt's generation and namespace before arming.
    pub(super) fn arm(generation: &str) -> io::Result<Self> {
        let reader = create_reader()?;
        Ok(Self {
            reader,
            generation: generation.to_owned(),
            sequence: 0,
        })
    }

    pub(super) fn generation(&self) -> &str {
        &self.generation
    }

    /// The socket descriptor, used by the namespace fixture to wait for
    /// readiness. The payload is never read or interpreted.
    #[cfg(test)]
    #[allow(dead_code)] // Used by the opt-in integration fixture.
    pub(super) fn watch_fd(&self) -> BorrowedFd<'_> {
        self.reader.fd.as_fd()
    }

    pub(super) fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Drain the queued datagrams. Bumps the sequence once per batch that
    /// yields frames, a loss or an interruption. Never reads or keeps
    /// payload text.
    pub(super) fn drain(&mut self) -> DrainOutcome {
        let outcome = drain_impl(&mut self.reader, FRAMES_PER_PASS);
        if outcome.invalidated() {
            self.sequence += 1;
        }
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// A fake reader: replays a fixed script of reads, then reports EAGAIN.
    struct FakeReader {
        script: VecDeque<io::Result<(u32, i32)>>,
        reads: usize,
    }

    impl Reader for FakeReader {
        fn recv(&mut self, _buffer: &mut [u8]) -> io::Result<(u32, i32)> {
            self.reads += 1;
            match self.script.pop_front() {
                Some(step) => step,
                None => Err(io::Error::from_raw_os_error(libc::EAGAIN)),
            }
        }
    }

    fn idle_reader() -> FakeReader {
        FakeReader {
            script: VecDeque::new(),
            reads: 0,
        }
    }

    fn framed(bytes: u32, flags: i32) -> io::Result<(u32, i32)> {
        Ok((bytes, flags))
    }

    #[test]
    fn quiet_queue_drains_to_nothing() {
        let mut reader = idle_reader();
        let outcome = drain_impl(&mut reader, FRAMES_PER_PASS);
        assert_eq!(outcome.frames, 0);
        assert_eq!(outcome.loss, None);
        assert!(!outcome.capped);
        assert!(!outcome.invalidated());
        assert!(!outcome.capacity_loss());
        assert!(outcome.quiet());
    }

    #[test]
    fn frames_are_counted_and_the_batch_is_invalidated() {
        let mut reader = FakeReader {
            script: VecDeque::from(vec![framed(8, 0), framed(12, 0)]),
            reads: 0,
        };
        let outcome = drain_impl(&mut reader, FRAMES_PER_PASS);
        assert_eq!(outcome.frames, 2);
        assert!(outcome.invalidated());
        assert!(!outcome.capacity_loss());
    }

    #[test]
    fn capped_batch_is_reported_as_pending() {
        let mut reader = FakeReader {
            script: VecDeque::from(vec![framed(4, 0), framed(4, 0), framed(4, 0)]),
            reads: 0,
        };
        let outcome = drain_impl(&mut reader, 2);
        assert_eq!(outcome.frames, 2);
        assert!(outcome.capped, "cap reached: batch is incomplete");
        assert_eq!(outcome.loss, None);
        assert!(outcome.invalidated());
    }

    #[test]
    fn eintr_ends_the_pass_as_transient_invalid_and_bounded() {
        let mut reader = FakeReader {
            script: VecDeque::from(vec![
                framed(6, 0),
                Err(io::Error::from_raw_os_error(libc::EINTR)),
                framed(8, 0),
            ]),
            reads: 0,
        };
        let outcome = drain_impl(&mut reader, FRAMES_PER_PASS);
        // The pass ended at the interruption: the scripted tail was never
        // read, frames kept before the interruption are still counted, and
        // the pass is not quiet, not a capacity loss and still invalid.
        assert_eq!(outcome.frames, 1);
        assert!(outcome.interrupted);
        assert!(!outcome.quiet(), "an interrupted pass never becomes Quiet");
        assert!(!outcome.capacity_loss());
        assert!(
            outcome.invalidated(),
            "an interrupted pass is still invalid"
        );
        assert_eq!(
            reader.reads, 2,
            "the pass is bounded: the tail is never read"
        );
    }

    #[test]
    fn eintr_immediately_ends_the_pass_even_when_nothing_was_read() {
        let mut reader = FakeReader {
            script: VecDeque::from(vec![Err(io::Error::from_raw_os_error(libc::EINTR))]),
            reads: 0,
        };
        let outcome = drain_impl(&mut reader, FRAMES_PER_PASS);
        assert_eq!(outcome.frames, 0);
        assert!(outcome.interrupted);
        assert!(!outcome.quiet());
        assert!(!outcome.capacity_loss());
        assert_eq!(reader.reads, 1, "the pass is bounded even at zero reads");
    }

    #[test]
    fn a_quiet_pass_is_quiet_and_not_invalidated() {
        let mut reader = idle_reader();
        let outcome = drain_impl(&mut reader, FRAMES_PER_PASS);
        assert!(outcome.quiet());
        assert!(!outcome.invalidated());
        assert!(!outcome.capacity_loss());
    }

    #[test]
    fn eno_bufs_is_a_capacity_loss_and_stops_the_drain() {
        let mut reader = FakeReader {
            script: VecDeque::from(vec![
                Err(io::Error::from_raw_os_error(libc::ENOBUFS)),
                framed(4, 0),
            ]),
            reads: 0,
        };
        let outcome = drain_impl(&mut reader, FRAMES_PER_PASS);
        assert_eq!(outcome.frames, 0);
        assert_eq!(outcome.loss, Some(DrainLoss::Capacity));
        assert!(outcome.capacity_loss());
        assert_eq!(reader.reads, 1, "loss stops the drain");
    }

    #[test]
    fn truncated_frames_are_capacity_losses_but_still_count_frames() {
        let mut reader = FakeReader {
            script: VecDeque::from(vec![
                framed(8, libc::MSG_TRUNC),
                framed(16, libc::MSG_CTRUNC),
            ]),
            reads: 0,
        };
        let outcome = drain_impl(&mut reader, FRAMES_PER_PASS);
        assert_eq!(outcome.frames, 2);
        assert_eq!(outcome.loss, Some(DrainLoss::Truncated));
        assert!(outcome.capacity_loss());
    }

    #[test]
    fn other_errors_are_not_capacity_losses() {
        let mut reader = FakeReader {
            script: VecDeque::from(vec![Err(io::Error::from_raw_os_error(libc::EBADF))]),
            reads: 0,
        };
        let outcome = drain_impl(&mut reader, FRAMES_PER_PASS);
        assert_eq!(outcome.loss, Some(DrainLoss::Other));
        assert!(!outcome.capacity_loss());
    }

    #[test]
    fn a_zero_byte_read_is_a_consumed_frame_not_an_empty_queue() {
        // A zero-length datagram already left the queue: it must be counted
        // and the pass must continue past it, never reported quiet.
        let mut reader = FakeReader {
            script: VecDeque::from(vec![framed(0, 0), framed(4, 0)]),
            reads: 0,
        };
        let outcome = drain_impl(&mut reader, FRAMES_PER_PASS);
        assert_eq!(outcome.frames, 2);
        assert_eq!(outcome.loss, None);
        assert!(!outcome.quiet(), "a zero-byte read is never a clean queue");
        assert!(outcome.invalidated());
        assert_eq!(
            reader.reads, 3,
            "the pass continues past the zero-byte frame"
        );
    }

    #[test]
    fn a_zero_byte_read_with_truncation_flags_is_a_truncation_loss() {
        // Existing flag semantics on a zero-length datagram: the frame counts
        // and reports the truncation loss.
        let mut reader = FakeReader {
            script: VecDeque::from(vec![framed(0, libc::MSG_TRUNC)]),
            reads: 0,
        };
        let outcome = drain_impl(&mut reader, FRAMES_PER_PASS);
        assert_eq!(outcome.frames, 1);
        assert_eq!(outcome.loss, Some(DrainLoss::Truncated));
        assert!(outcome.capacity_loss());
        assert!(!outcome.quiet());
    }

    #[test]
    fn groups_mask_covers_exactly_the_five_documented_groups() {
        // Link = 1 (bit 0), IPv4 address = 5 (bit 4), IPv4 route = 7 (bit 6),
        // IPv4 rule = 8 (bit 7) and Nexthop = 32 (bit 31).
        assert_eq!(GROUPS_MASK & (1 << 0), 1 << 0, "link");
        assert_eq!(GROUPS_MASK & (1 << 4), 1 << 4, "IPv4 address");
        assert_eq!(GROUPS_MASK & (1 << 6), 1 << 6, "IPv4 route");
        assert_eq!(GROUPS_MASK & (1 << 7), 1 << 7, "IPv4 rule");
        assert_eq!(GROUPS_MASK & (1 << 31), 1 << 31, "Nexthop");
        assert_eq!(
            GROUPS_MASK & !((1 << 0) | (1 << 4) | (1 << 6) | (1 << 7) | (1 << 31)),
            0,
            "no group beyond the five documented ones"
        );
        assert_eq!(GROUPS_MASK, 0x8000_00D1);
    }
}
