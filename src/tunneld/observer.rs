//! Passive netlink observer for the validated IPsec session namespace.
//!
//! This module is read-only and passive: the socket belongs to the validated
//! namespace (never `NETLINK_LISTEN_ALL_NSID`, never `NETLINK_NO_ENOBUFS`), is
//! non-blocking and close-on-exec, and never interprets the payload of a
//! datagram. The only action on one is to mark invalidation by batch. The
//! dialogue (the single owner of the socket) drains the batch, hands a plain
//! [`DrainOutcome`] to the caller and discards the events themselves.

#[cfg(test)]
use std::collections::VecDeque;
use std::os::fd::RawFd;
use std::{
    fs::File,
    io,
    os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
    os::unix::fs::MetadataExt,
    time::{Duration, Instant},
};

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

/// One drain pass, classified for the dialogue. No datagram text, attributes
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
    /// flag is set, so a pass carrying it must never be applied as proof.
    pub(super) interrupted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DrainLoss {
    /// The kernel dropped datagrams (`ENOBUFS`, `EMSGSIZE`).
    Capacity,
    /// The datagram did not fit the buffer (`MSG_TRUNC`/`MSG_CTRUNC`).
    Truncated,
    /// Any other reception error. The descriptor needs re-arming or teardown.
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
    /// cap and no interruption — the batch went to EAGAIN empty.
    pub(super) fn quiet(&self) -> bool {
        self.frames == 0 && self.loss.is_none() && !self.capped && !self.interrupted
    }

    /// True when the loss is attributable to queue capacity, either on the
    /// kernel side or on the frame size. An interruption is never a capacity
    /// loss, and never counts toward reopen or teardown pressure.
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

/// Scripted reader for the fixture unit tests: replays a fixed script of
/// reads and then reports EAGAIN, implementing the same `Reader` contract as
/// the live reader so `drain_impl` runs unchanged. The fixture keeps a
/// throwaway pipe as its descriptor, never a netlink socket.
#[cfg(test)]
mod fixture_reader {
    use super::*;

    pub(super) struct ScriptedReader {
        pub(super) fd: OwnedFd,
        _write: OwnedFd,
        script: VecDeque<io::Result<(u32, i32)>>,
    }

    impl ScriptedReader {
        pub(super) fn new(script: VecDeque<io::Result<(u32, i32)>>) -> io::Result<Self> {
            let mut fds = [-1; 2];
            // SAFETY: fds is an initialized pair of slots; pipe2 writes both
            // or fails with -1 and an errno set.
            if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: both slots are valid file descriptors for this process;
            // ownership is passed to the read descriptor and the write fd
            // exactly once each.
            let fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
            let write = unsafe { OwnedFd::from_raw_fd(fds[1]) };
            Ok(Self {
                fd,
                _write: write,
                script,
            })
        }
    }

    impl Reader for ScriptedReader {
        fn recv(&mut self, _buffer: &mut [u8]) -> io::Result<(u32, i32)> {
            match self.script.pop_front() {
                Some(step) => step,
                None => Err(io::Error::from_raw_os_error(libc::EAGAIN)),
            }
        }
    }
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
                // Count every datagram removed from the queue, even when it
                // carries no bytes. Only an empty EAGAIN establishes quiet.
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
    // Non-blocking: the read path must never stall the dialogue.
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

fn namespace_id() -> io::Result<(u64, u64)> {
    let fd = File::open("/proc/self/ns/net")?;
    let meta = fd.metadata()?;
    Ok((meta.dev(), meta.ino()))
}

/// The private reader type for the observer. Production uses the live
/// netlink reader; only `Observer::for_test` creates the scripted variant,
/// and only the reopen of that variant creates another fixture.
enum ObserverReader {
    Live(LiveReader),
    #[cfg(test)]
    Scripted(fixture_reader::ScriptedReader),
}

impl Reader for ObserverReader {
    fn recv(&mut self, buffer: &mut [u8]) -> io::Result<(u32, i32)> {
        match self {
            ObserverReader::Live(reader) => reader.recv(buffer),
            #[cfg(test)]
            ObserverReader::Scripted(reader) => reader.recv(buffer),
        }
    }
}

/// A passive netlink observer of one namespace, owned by one session.
pub(super) struct Observer {
    reader: ObserverReader,
    generation: String,
    namespace: (u64, u64),
    /// Monotonic: one bump per batch that yields frames, a loss or a reopen.
    /// Never reset; the proof tracker is the single source of truth for the
    /// period reopen count.
    sequence: u64,
}

impl Observer {
    /// Build an observer with a scripted in-memory queue for the fixture
    /// tests. The production path is `arm`, which creates a real reader.
    #[cfg(test)]
    pub(super) fn for_test(
        namespace: (u64, u64),
        generation: &str,
        sequence: u64,
        script: VecDeque<io::Result<(u32, i32)>>,
    ) -> io::Result<Self> {
        Ok(Self {
            reader: ObserverReader::Scripted(fixture_reader::ScriptedReader::new(script)?),
            generation: generation.to_owned(),
            namespace,
            sequence,
        })
    }

    /// Arm the socket for the generation. The namespace passed in is the one
    /// the caller already validated against the receipt.
    pub(super) fn arm(namespace: (u64, u64), generation: &str) -> io::Result<Self> {
        let reader = ObserverReader::Live(create_reader()?);
        Ok(Self {
            reader,
            generation: generation.to_owned(),
            namespace,
            sequence: 0,
        })
    }

    pub(super) fn generation(&self) -> &str {
        &self.generation
    }

    /// The socket descriptor, used in the dialogue's poll set.
    pub(super) fn watch_fd(&self) -> BorrowedFd<'_> {
        match &self.reader {
            ObserverReader::Live(reader) => reader.fd.as_fd(),
            #[cfg(test)]
            ObserverReader::Scripted(reader) => reader.fd.as_fd(),
        }
    }

    pub(super) fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Re-arm the socket in the same namespace with a fresh namespace check.
    /// The reopen count itself is owned by the proof tracker, the single
    /// source of truth for the no-proof period.
    pub(super) fn reopen(&mut self) -> io::Result<()> {
        let current = namespace_id()?;
        if current != self.namespace {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "observer namespace changed",
            ));
        }
        // The namespace guard ran before the reader choice: a mismatch never
        // re-creates a reader. The live variant recreates a live reader; only
        // the scripted fixture variant creates another scripted fixture.
        // Re-bind before dropping the old socket. The old fd is dropped only
        // after the new one is bound, so the namespace is never unwatched.
        let reader = match &self.reader {
            ObserverReader::Live(_) => ObserverReader::Live(create_reader()?),
            #[cfg(test)]
            ObserverReader::Scripted(_) => {
                ObserverReader::Scripted(fixture_reader::ScriptedReader::new(VecDeque::new())?)
            }
        };
        self.reader = reader;
        self.sequence += 1;
        Ok(())
    }

    /// Drain the queued datagrams. Bumps the sequence once per batch that
    /// yields frames or a loss. Never reads or keeps payload text.
    pub(super) fn drain(&mut self) -> DrainOutcome {
        let outcome = drain_impl(&mut self.reader, FRAMES_PER_PASS);
        if outcome.invalidated() {
            self.sequence += 1;
        }
        outcome
    }
}

/// Proof state machine, anchored at the last valid proof. Pure: every
/// decision is computed from the tracker's own state.
pub(super) struct ProofTracker {
    generation: String,
    last_valid_proof: Option<Instant>,
    /// Rounds that finished and proved the scope wrong, or whose process
    /// died without answering, since the last valid proof. Only these count
    /// toward `MAX_NONCONCLUSIVE_ROUNDS`.
    failed_rounds: u32,
    /// Rounds discarded without a verdict on the scope: crossed by a network
    /// event, by a loss or by an incomplete batch, for another generation,
    /// or completed after the window. They never count toward the cap and
    /// never renew the window.
    stale_rounds: u32,
    /// Capacity losses since the last valid proof.
    capacity_losses: u32,
    /// At most one reopen per no-proof period.
    reopen_used: bool,
    /// When the most recent round was launched, for the minimum spacing.
    last_launch: Option<Instant>,
    /// A stale round (or a launch deferred by the spacing) wants a fresh
    /// round as soon as the spacing allows, without waiting for the quiet
    /// fallback cadence.
    restart_pending: bool,
}

/// A bounded round gets this much absolute time.
pub(super) const ROUND_TIMEOUT: Duration = Duration::from_secs(2);
/// The window since the last valid proof is limited to this.
pub(super) const WINDOW: Duration = Duration::from_secs(30);
/// The fallback re-check while a proof is pending.
pub(super) const PEND_RECHECK: Duration = Duration::from_secs(2);
/// The fallback cadence in a quiet session.
pub(super) const QUIET_FALLBACK: Duration = Duration::from_secs(8);
/// At most this many negative (failed or unanswered) rounds per window.
/// Stale rounds never count toward this cap.
pub(super) const MAX_NONCONCLUSIVE_ROUNDS: u32 = 8;
/// Minimum spacing between two proof launches, however the launches are
/// triggered: a burst of network events may not open unbounded processes.
pub(super) const PROOF_MIN_INTERVAL: Duration = Duration::from_millis(250);

/// The absolute deadline of one proof round, bounded by the round timeout.
pub(super) fn round_deadline(now: Instant) -> Instant {
    now.checked_add(ROUND_TIMEOUT).unwrap_or(now)
}

impl ProofTracker {
    pub(super) fn new(generation: &str, now: Instant) -> Self {
        Self {
            generation: generation.to_owned(),
            last_valid_proof: Some(now),
            failed_rounds: 0,
            stale_rounds: 0,
            capacity_losses: 0,
            reopen_used: false,
            last_launch: None,
            restart_pending: false,
        }
    }

    pub(super) fn generation(&self) -> &str {
        &self.generation
    }

    #[cfg(test)]
    pub(super) fn failed_rounds(&self) -> u32 {
        self.failed_rounds
    }

    #[cfg(test)]
    pub(super) fn stale_rounds(&self) -> u32 {
        self.stale_rounds
    }

    /// Whether the negative-round cap has been reached.
    pub(super) fn cap_reached(&self) -> bool {
        self.failed_rounds >= MAX_NONCONCLUSIVE_ROUNDS
    }

    /// (failed, stale, seconds since the last valid proof) for the session
    /// ended line. The last valid proof always exists in practice; the
    /// fallback of 0 keeps the line total without inventing an anchor.
    pub(super) fn proof_counts(&self, now: Instant) -> (u32, u32, u64) {
        let since_valid = self
            .last_valid_proof
            .map(|last| now.saturating_duration_since(last).as_secs())
            .unwrap_or(0);
        (self.failed_rounds, self.stale_rounds, since_valid)
    }

    /// Whether a fresh round is wanted without waiting for the quiet
    /// fallback cadence: the last round was stale, or a launch was
    /// deferred by the minimum spacing.
    pub(super) fn restart_pending(&self) -> bool {
        self.restart_pending
    }

    /// Record a launch: it clears the restart request and anchors the
    /// minimum spacing for the next one.
    pub(super) fn record_launch(&mut self, now: Instant) {
        self.last_launch = Some(now);
        self.restart_pending = false;
    }

    /// When the most recent round was launched, if any.
    pub(super) fn last_launch(&self) -> Option<Instant> {
        self.last_launch
    }

    /// Whether launching now would break the minimum spacing since the
    /// most recent launch.
    pub(super) fn launch_too_soon(&self, now: Instant) -> bool {
        self.last_launch
            .is_some_and(|last| now.saturating_duration_since(last) < PROOF_MIN_INTERVAL)
    }

    /// Mark a launch deferred by the spacing as a restart request, so the
    /// dialogue schedules the retry instead of waiting for the quiet
    /// fallback cadence.
    pub(super) fn mark_restart_pending(&mut self) {
        self.restart_pending = true;
    }

    pub(super) fn capacity_losses(&self) -> u32 {
        self.capacity_losses
    }

    #[cfg(test)]
    pub(super) fn reopen_used(&self) -> bool {
        self.reopen_used
    }

    /// The window since the last valid proof expires → teardown.
    pub(super) fn window_expired(&self, now: Instant) -> bool {
        self.last_valid_proof
            .is_none_or(|last| now.saturating_duration_since(last) >= WINDOW)
    }

    /// Record a loss reported by a drain. Losses never renew the window or
    /// the counters.
    pub(super) fn note_loss(&mut self, capacity_loss: bool) {
        if capacity_loss {
            self.capacity_losses += 1;
        }
    }

    /// Record a valid proof: reset the no-proof period.
    pub(super) fn mark_valid_proof(&mut self, now: Instant) {
        self.last_valid_proof = Some(now);
        self.failed_rounds = 0;
        self.stale_rounds = 0;
        self.capacity_losses = 0;
        self.reopen_used = false;
        self.restart_pending = false;
    }

    /// Record one negative round: it finished and proved the scope wrong,
    /// or its process died without answering. Returns `true` when the
    /// negative-round cap or the window expired and teardown must follow.
    /// A negative round never renews the window.
    pub(super) fn note_negative(&mut self, now: Instant) -> bool {
        self.failed_rounds += 1;
        self.restart_pending = false;
        if self.cap_reached() {
            return true;
        }
        self.window_expired(now)
    }

    /// Record one stale round: discarded without a verdict on the scope
    /// (crossed by an event, by a loss or by an incomplete batch, for
    /// another generation, or completed after the window). It never counts
    /// toward the cap and never renews the window; it only asks for a fresh
    /// round. Returns `true` only when the window already expired.
    pub(super) fn note_stale(&mut self, now: Instant) -> bool {
        self.stale_rounds += 1;
        self.restart_pending = true;
        self.window_expired(now)
    }

    /// A verdict produced by the given round must be rejected unless the
    /// round's initial sequence still matches the observer's current one.
    /// This check is only the sequence half of the guard: the caller must
    /// also reject the round when the tracker's generation does not match
    /// the generation the round was launched for.
    pub(super) fn verdict_current(&self, sequence_at_spawn: u64, current_sequence: u64) -> bool {
        sequence_at_spawn == current_sequence
    }

    /// Another reopen is allowed at most once per period, after either an
    /// FD error or a second capacity loss in the same no-proof period.
    pub(super) fn can_reopen(&self, drain: &DrainOutcome, fd_error: bool) -> bool {
        if self.reopen_used {
            return false;
        }
        fd_error || (drain.capacity_loss() && self.capacity_losses >= 2)
    }

    /// Mark a reopen as used and reset the loss counter for the new attempt.
    pub(super) fn mark_reopened(&mut self) {
        self.reopen_used = true;
        self.capacity_losses = 0;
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

    fn now() -> Instant {
        Instant::now()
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
    fn second_invalidation_crossing_the_proof_discards_the_verdict() {
        // Only the sequence recorded at launch can be accepted.
        let tracker = ProofTracker::new("g", now());
        assert!(tracker.verdict_current(7, 7));
        assert!(!tracker.verdict_current(7, 8));
        assert!(!tracker.verdict_current(8, 7));
    }

    #[test]
    fn valid_proof_resets_the_no_proof_period() {
        let mut tracker = ProofTracker::new("g", now());
        tracker.note_loss(true);
        tracker.note_loss(true);
        tracker.note_negative(now());
        assert_eq!(tracker.capacity_losses(), 2);
        assert_eq!(tracker.failed_rounds(), 1);
        tracker.mark_valid_proof(now().checked_add(Duration::from_secs(1)).unwrap());
        assert_eq!(tracker.capacity_losses(), 0);
        assert_eq!(tracker.failed_rounds(), 0);
        assert!(!tracker.reopen_used());
    }

    #[test]
    fn window_expires_after_the_limit() {
        let tracker = ProofTracker::new("g", now());
        let now = now();
        assert!(!tracker.window_expired(now + WINDOW - Duration::from_secs(1)));
        assert!(tracker.window_expired(now + WINDOW + Duration::from_secs(1)));
        assert!(tracker.window_expired(now + WINDOW + Duration::from_secs(60)));
    }

    #[test]
    fn reopen_is_refused_twice_in_one_period() {
        let mut tracker = ProofTracker::new("g", now());
        let drain = DrainOutcome {
            frames: 1,
            loss: Some(DrainLoss::Capacity),
            capped: false,
            interrupted: false,
        };
        tracker.note_loss(true);
        tracker.note_loss(true);
        assert!(
            tracker.can_reopen(&drain, false),
            "second capacity loss allows one reopen"
        );
        tracker.mark_reopened();
        assert!(tracker.reopen_used());
        assert!(
            !tracker.can_reopen(&drain, false),
            "a second reopen in one period is refused"
        );
        let tracker = ProofTracker::new("g", now());
        assert!(
            tracker.can_reopen(&drain, true),
            "an FD error allows one reopen"
        );
    }

    #[test]
    fn nonconclusive_rounds_tear_down_at_the_cap() {
        let mut tracker = ProofTracker::new("g", now());
        let mut torn = false;
        for _ in 0..MAX_NONCONCLUSIVE_ROUNDS {
            torn = tracker.note_negative(now());
        }
        assert!(torn, "round cap must trigger teardown");
    }

    #[test]
    fn repro_vpt202_eight_event_crossed_rounds_must_not_tear_down() {
        // VPT-202 reproduction: every round below is crossed by a network
        // event, so its verdict is stale. Eight of them must not tear the
        // session down; only the 30 s window may do that.
        let anchor = now();
        let mut tracker = ProofTracker::new("g", anchor);
        for round in 1..=MAX_NONCONCLUSIVE_ROUNDS {
            assert!(
                !tracker.note_stale(anchor),
                "stale round {round} of {MAX_NONCONCLUSIVE_ROUNDS} must not tear down"
            );
        }
        assert_eq!(
            tracker.failed_rounds(),
            0,
            "stale rounds never count toward the negative cap"
        );
        assert_eq!(tracker.stale_rounds(), MAX_NONCONCLUSIVE_ROUNDS);
        assert!(
            tracker.restart_pending(),
            "stale rounds ask for a fresh round"
        );
        // The window is still anchored at the last valid proof.
        assert!(!tracker.window_expired(anchor + WINDOW - Duration::from_secs(1)));
        assert!(tracker.window_expired(anchor + WINDOW));
    }

    #[test]
    fn stale_rounds_neither_count_nor_reset_the_negative_cap() {
        // [E2] Seven negatives, many stale rounds in between, then one more
        // negative: the eighth negative tears down. Stale rounds neither
        // add to nor clear the negative count.
        let anchor = now();
        let mut tracker = ProofTracker::new("g", anchor);
        for _ in 0..7 {
            assert!(!tracker.note_negative(anchor));
            assert!(!tracker.note_stale(anchor));
        }
        assert_eq!(tracker.failed_rounds(), 7);
        assert_eq!(tracker.stale_rounds(), 7);
        assert!(
            tracker.note_negative(anchor),
            "the eighth negative must tear down despite the stale rounds"
        );
        // A valid proof clears both counters.
        tracker.mark_valid_proof(anchor);
        assert_eq!(tracker.failed_rounds(), 0);
        assert_eq!(tracker.stale_rounds(), 0);
        assert!(!tracker.restart_pending());
    }

    #[test]
    fn stale_verdict_is_discarded_and_never_resets_the_window() {
        let now = now();
        let mut tracker = ProofTracker::new("g", now);
        // A verdict from a round whose sequence changed is discarded; it
        // counts neither toward the negative cap nor as a renewal.
        assert!(!tracker.verdict_current(3, 4));
        assert!(!tracker.window_expired(now));
        let torn = tracker.note_stale(now);
        assert!(!torn, "one stale verdict is below every deadline");
        assert_eq!(tracker.failed_rounds(), 0);
        assert_eq!(tracker.stale_rounds(), 1);
        assert!(tracker.window_expired(now + WINDOW + Duration::from_secs(1)));
    }

    #[test]
    fn launches_are_spaced_by_the_minimum_interval() {
        // [E4] At most one launch per PROOF_MIN_INTERVAL, however triggered:
        // a launch deferred by the spacing asks for a restart instead.
        let anchor = now();
        let mut tracker = ProofTracker::new("g", anchor);
        assert!(!tracker.launch_too_soon(anchor));
        tracker.record_launch(anchor);
        assert!(
            tracker.launch_too_soon(anchor + PROOF_MIN_INTERVAL - Duration::from_millis(1)),
            "a launch inside the spacing must be deferred"
        );
        assert!(
            !tracker.launch_too_soon(anchor + PROOF_MIN_INTERVAL),
            "a launch exactly at the spacing is allowed"
        );
        tracker.mark_restart_pending();
        assert!(tracker.restart_pending());
        tracker.record_launch(anchor + PROOF_MIN_INTERVAL);
        assert!(
            !tracker.restart_pending(),
            "a recorded launch clears the restart request"
        );
        // proof_counts reports the counters the ended line carries.
        let _ = tracker.note_stale(anchor);
        assert_eq!(
            tracker.proof_counts(anchor + Duration::from_secs(7)),
            (0, 1, 7)
        );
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

    #[test]
    fn a_round_deadline_is_bounded_by_the_round_timeout() {
        let now = now();
        let deadline = round_deadline(now);
        assert!(deadline > now);
        assert!(deadline - now <= ROUND_TIMEOUT);
        assert!(deadline - now >= ROUND_TIMEOUT - Duration::from_millis(1));
    }

    #[test]
    fn a_reopen_refuses_a_changed_namespace() {
        let live = namespace_id().unwrap();
        let mut observer = Observer::for_test(
            (live.0, live.1.wrapping_add(1)),
            "generation",
            0,
            VecDeque::new(),
        )
        .unwrap();
        let error = observer.reopen().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert_eq!(
            observer.sequence(),
            0,
            "a refused reopen leaves the sequence unchanged"
        );
    }

    /// Generated sequences of events, rounds and time against a simple
    /// independent model: only eight negatives since the last valid proof
    /// end the session for the cap, and only 30 s without a valid proof
    /// end it for the window. Stale rounds do neither.
    mod tear {
        use super::*;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tear_pbt::{gens, prop_assert, prop_assert_eq, property};

        static MIXED_SEQUENCES: AtomicUsize = AtomicUsize::new(0);

        fn steps() -> tear_pbt::gens::Gen<Vec<(u8, u8)>> {
            // (advance in seconds, kind): 0 valid, 1 negative, 2 stale.
            gens::vec(
                gens::tuple((gens::u8_range(0..=12), gens::u8_range(0..=2))),
                1..=40,
            )
        }

        #[tear_pbt::test]
        fn tear_proof_tracker_ends_only_on_eight_negatives_or_the_window() {
            property(steps(), |_cx, steps| {
                let has_negative = steps.iter().any(|(_, kind)| *kind == 1);
                let has_stale = steps.iter().any(|(_, kind)| *kind == 2);
                if has_negative && has_stale {
                    MIXED_SEQUENCES.fetch_add(1, Ordering::SeqCst);
                }
                let anchor = now();
                let mut tracker = ProofTracker::new("g", anchor);
                let mut at = anchor;
                let mut last_valid = anchor;
                let mut failed = 0u32;
                let mut stale = 0u32;
                for (advance, kind) in steps {
                    at += Duration::from_secs(u64::from(advance));
                    let window_expired = at.saturating_duration_since(last_valid) >= WINDOW;
                    match kind {
                        0 => {
                            tracker.mark_valid_proof(at);
                            last_valid = at;
                            failed = 0;
                            stale = 0;
                            prop_assert_eq!(tracker.failed_rounds(), 0, "valid-clears-failed");
                            prop_assert_eq!(tracker.stale_rounds(), 0, "valid-clears-stale");
                        }
                        1 => {
                            let torn = tracker.note_negative(at);
                            failed += 1;
                            let expected = failed >= MAX_NONCONCLUSIVE_ROUNDS || window_expired;
                            prop_assert_eq!(torn, expected, "negative-teardown");
                            prop_assert_eq!(tracker.failed_rounds(), failed, "negative-count");
                            prop_assert_eq!(tracker.stale_rounds(), stale, "negative-keeps-stale");
                            if torn {
                                break;
                            }
                        }
                        _ => {
                            let torn = tracker.note_stale(at);
                            stale += 1;
                            prop_assert_eq!(torn, window_expired, "stale-teardown");
                            prop_assert_eq!(tracker.failed_rounds(), failed, "stale-keeps-failed");
                            prop_assert_eq!(tracker.stale_rounds(), stale, "stale-count");
                            if torn {
                                break;
                            }
                        }
                    }
                    prop_assert_eq!(
                        tracker.window_expired(at),
                        at.saturating_duration_since(last_valid) >= WINDOW,
                        "window-from-last-valid"
                    );
                    prop_assert!(
                        !tracker.cap_reached() || failed >= MAX_NONCONCLUSIVE_ROUNDS,
                        "cap-only-on-negatives"
                    );
                }
            })
            .check();
            let mixed = MIXED_SEQUENCES.load(Ordering::SeqCst);
            eprintln!("tear proof sequences with stale and negatives together: {mixed}");
            assert!(
                mixed > 0,
                "the generator must produce stale+negative sequences"
            );
        }
    }
}
