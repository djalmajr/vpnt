//! Boot identity, shared by IPsec claim recovery and fence retirement.
//! All reads are unprivileged. A failed read is an error, never a guess:
//! callers keep the record they cannot prove is from another boot.
use super::process::Process;
use crate::connection::fence::{Fence, ProcessIdentity};
use std::io;

/// Canonical UUID text (`8-4-4-4-12` hex digits, either case), the form the
/// kernel reports for `kern.bootsessionuuid`.
pub(crate) fn valid(value: &str) -> bool {
    crate::connection::fence::boot_session_valid(value)
}

/// The current `kern.bootsessionuuid`, read without privileges. Only the
/// canonical UUID form is accepted.
pub(crate) fn boot_session() -> io::Result<String> {
    let mut bytes = [0u8; 64];
    let mut size = bytes.len();
    // SAFETY: the name is NUL-terminated and the buffer is valid for `size`
    // bytes; the kernel reports the length it wrote.
    let result = unsafe {
        libc::sysctlbyname(
            c"kern.bootsessionuuid".as_ptr(),
            bytes.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if result != 0 || size > bytes.len() {
        return Err(io::Error::from(io::ErrorKind::Other));
    }
    let text = std::ffi::CStr::from_bytes_until_nul(&bytes[..size])
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?
        .to_str()
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    if !valid(text) {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    Ok(text.to_owned())
}

/// `kern.boottime` as `(seconds, microseconds)`, the same wall clock as a
/// recorded `written_unix_ms`. The kernel shifts it by every wall-clock
/// step, so it never decides a legacy record alone.
pub(crate) fn boottime() -> io::Result<(u64, u64)> {
    let mut mib = [libc::CTL_KERN, libc::KERN_BOOTTIME];
    let mut value = std::mem::MaybeUninit::<libc::timeval>::zeroed();
    let mut size = std::mem::size_of::<libc::timeval>();
    // SAFETY: the MIB and the output buffer are valid for the sizes given;
    // the result is used only when the kernel filled the whole timeval.
    let result = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            value.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if result != 0 || size != std::mem::size_of::<libc::timeval>() {
        return Err(io::Error::from(io::ErrorKind::Other));
    }
    // SAFETY: the kernel wrote a complete timeval (checked above).
    let value = unsafe { value.assume_init() };
    Ok((
        u64::try_from(value.tv_sec).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?,
        u64::try_from(value.tv_usec).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?,
    ))
}

/// Start of PID 1 (launchd), fixed at its fork like a recorded process
/// start; a later clock step does not move it.
pub(crate) fn launchd_start() -> io::Result<(u64, u64)> {
    Process::read(1).map(|process| process.identity.start)
}

/// Read-only views a retirement proof needs. Production reads the kernel;
/// tests inject each one, failures included, without root.
pub(crate) trait BootReads {
    fn boot_session(&mut self) -> Result<String, ()>;
    fn boottime(&mut self) -> Result<(u64, u64), ()>;
    fn launchd_start(&mut self) -> Result<(u64, u64), ()>;
}

/// A boot reader plus the read-only process-absence check a legacy proof
/// needs. The process check never signals: it only observes identity.
pub(crate) trait BootAndProcess: BootReads {
    fn process_absent(&mut self, process: &ProcessIdentity) -> Result<bool, ()>;
}

pub(crate) struct NativeBootReads;

impl BootReads for NativeBootReads {
    fn boot_session(&mut self) -> Result<String, ()> {
        boot_session().map_err(|_| ())
    }
    fn boottime(&mut self) -> Result<(u64, u64), ()> {
        boottime().map_err(|_| ())
    }
    fn launchd_start(&mut self) -> Result<(u64, u64), ()> {
        launchd_start().map_err(|_| ())
    }
}

/// Whether a record was written before the current boot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BootVerdict {
    /// Proof of a different boot.
    Prior,
    /// No proof of a different boot; the caller uses its ordinary rule.
    Current,
    /// A read failed; the record must be kept.
    Unknown,
}

/// Retirement proof. A record that stamped its boot session is decided by
/// that UUID alone: a different current session proves a reboot, the same
/// one denies it, and no clock or process is read. A legacy record (no
/// stamp) retires only when `written_unix_ms` is strictly before the
/// earlier of `kern.boottime` and launchd's start and every recorded
/// process is absent: a forward clock step moves the boottime but not
/// launchd's start, and a backward step only delays the proof. A failed
/// legacy read is [`BootVerdict::Unknown`], which keeps the record; a
/// failed current-session read falls back to the ordinary rule.
pub(crate) fn prior_boot(record: &Fence, reads: &mut dyn BootAndProcess) -> BootVerdict {
    if let Some(recorded) = &record.boot_session {
        return match reads.boot_session() {
            Ok(current) => {
                if current != *recorded {
                    BootVerdict::Prior
                } else {
                    BootVerdict::Current
                }
            }
            Err(()) => BootVerdict::Current,
        };
    }
    let Ok(boot) = reads.boottime() else {
        return BootVerdict::Unknown;
    };
    if !written_before(record.written_unix_ms, boot) {
        return BootVerdict::Current;
    }
    let Ok(launchd) = reads.launchd_start() else {
        return BootVerdict::Unknown;
    };
    if !written_before(record.written_unix_ms, boot.min(launchd)) {
        return BootVerdict::Current;
    }
    for process in &record.processes {
        match reads.process_absent(process) {
            Ok(true) => {}
            Ok(false) => return BootVerdict::Current,
            Err(()) => return BootVerdict::Unknown,
        }
    }
    BootVerdict::Prior
}

/// Strict comparison of a millisecond wall-clock stamp with a
/// `(seconds, microseconds)` instant, in microseconds so the fractional
/// part decides exactly and a stamp equal to the instant is not before it.
fn written_before(written_unix_ms: u64, instant: (u64, u64)) -> bool {
    (written_unix_ms as u128) * 1_000 < (instant.0 as u128) * 1_000_000 + instant.1 as u128
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::fence::{Kind, ProcessIdentity};

    struct Fake {
        session: Result<&'static str, ()>,
        boot: Result<(u64, u64), ()>,
        launchd: Result<(u64, u64), ()>,
        process: Result<bool, ()>,
        log: Vec<&'static str>,
    }
    impl BootReads for Fake {
        fn boot_session(&mut self) -> Result<String, ()> {
            self.log.push("boot_session");
            self.session.map(str::to_owned)
        }
        fn boottime(&mut self) -> Result<(u64, u64), ()> {
            self.log.push("boottime");
            self.boot
        }
        fn launchd_start(&mut self) -> Result<(u64, u64), ()> {
            self.log.push("launchd");
            self.launchd
        }
    }
    impl BootAndProcess for Fake {
        fn process_absent(&mut self, _: &ProcessIdentity) -> Result<bool, ()> {
            self.process
        }
    }

    const SESSION: &str = "CE2DD70F-0000-4000-8000-000000000001";
    const OTHER: &str = "CE2DD70F-0000-4000-8000-000000000002";

    fn record(written_unix_ms: u64, boot_session: Option<&str>) -> Fence {
        Fence {
            version: 1,
            uid: 501,
            profile: "one".into(),
            generation: 1,
            kind: Kind::Ssl,
            reason: "fixture".into(),
            incomplete: true,
            written_unix_ms,
            service_id: None,
            dns_key: None,
            session_dir: None,
            boot_session: boot_session.map(str::to_owned),
            processes: vec![ProcessIdentity {
                pid: 42,
                start_sec: 1,
                start_usec: 2,
                program: "fixture".into(),
            }],
            interface: None,
            sink: None,
            retired: Vec::new(),
            routes: Vec::new(),
        }
    }

    fn fake() -> Fake {
        Fake {
            session: Ok(SESSION),
            boot: Ok((2_000, 0)),
            launchd: Ok((1_999, 0)),
            process: Ok(true),
            log: Vec::new(),
        }
    }

    #[test]
    fn stamped_record_is_decided_by_the_uuid_alone() {
        let mut reads = fake();
        assert_eq!(
            prior_boot(&record(1, Some(OTHER)), &mut reads),
            BootVerdict::Prior
        );
        assert_eq!(reads.log, ["boot_session"]);
        let mut reads = fake();
        assert_eq!(
            prior_boot(&record(1, Some(SESSION)), &mut reads),
            BootVerdict::Current
        );
        // A same session denies a reboot even when the clocks say otherwise.
        let mut reads = Fake {
            boot: Ok((500, 0)),
            ..fake()
        };
        assert_eq!(
            prior_boot(&record(1, Some(SESSION)), &mut reads),
            BootVerdict::Current
        );
        // An unreadable current session is today's rule, never a retirement.
        let mut reads = Fake {
            session: Err(()),
            ..fake()
        };
        assert_eq!(
            prior_boot(&record(1, Some(OTHER)), &mut reads),
            BootVerdict::Current
        );
    }

    #[test]
    fn legacy_record_needs_both_anchors_and_absent_processes() {
        // Written at 1.5 s, boot at 2 s and launchd at 1.9 s: strictly
        // before the earlier anchor, process absent.
        let mut reads = Fake {
            boot: Ok((2, 0)),
            launchd: Ok((1, 900_000)),
            ..fake()
        };
        assert_eq!(
            prior_boot(&record(1500, None), &mut reads),
            BootVerdict::Prior
        );
        // Equal to the earlier anchor is not before it.
        let mut reads = Fake {
            boot: Ok((2, 0)),
            launchd: Ok((1, 500_000)),
            ..fake()
        };
        assert_eq!(
            prior_boot(&record(1500, None), &mut reads),
            BootVerdict::Current
        );
        // A forward clock step moved only the boottime; launchd decides.
        let mut reads = Fake {
            boot: Ok((3, 0)),
            launchd: Ok((1, 0)),
            ..fake()
        };
        assert_eq!(
            prior_boot(&record(1500, None), &mut reads),
            BootVerdict::Current
        );
        // A live recorded process keeps the record even with both anchors.
        let mut reads = Fake {
            process: Ok(false),
            ..fake()
        };
        assert_eq!(
            prior_boot(&record(1, None), &mut reads),
            BootVerdict::Current
        );
        // Every failed read keeps the record.
        for reads in [
            Fake {
                boot: Err(()),
                ..fake()
            },
            Fake {
                launchd: Err(()),
                ..fake()
            },
        ] {
            let mut reads = reads;
            assert_eq!(
                prior_boot(&record(1, None), &mut reads),
                BootVerdict::Unknown
            );
        }
        let mut reads = Fake {
            process: Err(()),
            ..fake()
        };
        assert_eq!(
            prior_boot(&record(1, None), &mut reads),
            BootVerdict::Unknown
        );
    }
}
