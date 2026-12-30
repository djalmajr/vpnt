//! Startup cleanup under the global controller lock.
use crate::{
    connection::{
        fence::{self, Fence, Interface, Kind, ProcessIdentity},
        macos::{
            boot::{self, BootAndProcess, BootReads, BootVerdict, NativeBootReads},
            fence_recovery::ovpn_network_absent,
            process::Process,
        },
    },
    helper::{
        controller_lock::ControllerLock,
        paths,
        runtime::{Program, Runtime},
    },
};
use std::{
    collections::BTreeSet,
    ffi::{CStr, CString},
    fs::{self, File, OpenOptions},
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Component, Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

const DIRECTORY: i32 = libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
const EXIT_WAIT: Duration = Duration::from_secs(5);
const KILL_WAIT: Duration = Duration::from_secs(2);

pub(super) fn has_user_fence(
    controller: &ControllerLock,
    uid: u32,
    deadline: Instant,
    reads: &mut dyn BootReads,
) -> bool {
    controller.validate().is_ok() && has_ovpn_fence(controller.directory(), 0, uid, deadline, reads)
}

fn has_ovpn_fence(
    state: &Path,
    owner: u32,
    uid: u32,
    deadline: Instant,
    reads: &mut dyn BootReads,
) -> bool {
    let Ok(Some(entries)) = Sessions::user_fence_entries(state, owner, uid) else {
        return false;
    };
    for entry in entries.take_while(|_| Instant::now() < deadline) {
        let Ok(fence) = entry
            .and_then(|entry| Sessions::read_user_fence(state, owner, uid, &entry.file_name()))
        else {
            continue;
        };
        if fence.kind != Kind::Ovpn {
            continue;
        }
        // A fence from a previous boot retires without spending the
        // process and network waits or the 30-second startup budget.
        if boot::prior_boot(&fence, &mut NativeBootAndProcess { reads }) == BootVerdict::Prior {
            continue;
        }
        return true;
    }
    false
}

/// Boot reads with the read-only process-absence check a legacy proof
/// needs; never signals a recorded process.
struct NativeBootAndProcess<'a> {
    reads: &'a mut dyn BootReads,
}
impl BootReads for NativeBootAndProcess<'_> {
    fn boot_session(&mut self) -> Result<String, ()> {
        self.reads.boot_session()
    }
    fn boottime(&mut self) -> Result<(u64, u64), ()> {
        self.reads.boottime()
    }
    fn launchd_start(&mut self) -> Result<(u64, u64), ()> {
        self.reads.launchd_start()
    }
}
impl BootAndProcess for NativeBootAndProcess<'_> {
    fn process_absent(&mut self, expected: &ProcessIdentity) -> Result<bool, ()> {
        process_absent_readonly(expected)
    }
}

fn process_absent_readonly(expected: &ProcessIdentity) -> Result<bool, ()> {
    match read_process(expected.pid) {
        Ok(None) => Ok(true),
        Ok(Some(process)) => Ok(!process.running
            || process.identity.pid != expected.pid
            || process.identity.start != (expected.start_sec as u64, expected.start_usec as u64)
            || process.executable != Path::new(&expected.program)),
        Err(_) => Err(()),
    }
}

/// One privacy-safe line per retired fence: no profile, server or path.
fn log_retired() {
    // SAFETY: fixed format with no conversion specifiers.
    unsafe {
        libc::syslog(
            libc::LOG_INFO,
            c"vpnt: ovpn fence retired after reboot".as_ptr(),
        )
    };
}

pub(super) fn recover(controller: &ControllerLock, uid: u32, deadline: Instant) {
    recover_at(
        controller,
        controller.directory(),
        &paths::ovpn_sessions_directory(),
        0,
        uid,
        deadline,
    );
}

/// The same startup recovery, for a state root and session base other than
/// the production paths. Callers pass the state the controller lock guards
/// and the owner that root carries, so fixtures exercise this exact path
/// without touching installed state. An expired deadline returns before
/// any validation or removal.
pub(crate) fn recover_at(
    controller: &ControllerLock,
    state: &Path,
    base: &Path,
    owner: u32,
    uid: u32,
    deadline: Instant,
) {
    if check_deadline(deadline).is_err() {
        return;
    }
    if controller.validate().is_err() {
        warn(c"controller", io::ErrorKind::PermissionDenied.into());
        return;
    }
    let result = Sessions::open(state, base, owner);
    let sessions = match result {
        Ok(sessions) => sessions,
        Err(error) => {
            warn(c"open_base", error);
            return;
        }
    };
    sessions.recover_user(
        uid,
        deadline,
        &mut NativeBootReads,
        |process| process_absent(process, deadline),
        |interface| network_absent(interface, deadline),
        warn,
    );
}

type Failure = (&'static CStr, io::Error);

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn fence_error(error: fence::Error) -> io::Error {
    match error {
        fence::Error::Invalid => invalid(),
        fence::Error::Untrusted => io::ErrorKind::PermissionDenied.into(),
        fence::Error::Io(error) => error,
    }
}

fn warn(stage: &CStr, error: io::Error) {
    let kind = CString::new(format!("{:?}", error.kind())).expect("fixed error-kind names");
    // SAFETY: both arguments match the fixed format and are live NUL-terminated strings.
    unsafe {
        libc::syslog(
            libc::LOG_WARNING,
            c"vpnt: ovpn recovery %s: %s".as_ptr(),
            stage.as_ptr(),
            kind.as_ptr(),
        );
    }
}

fn check_deadline(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(())
}

fn wait_until(expires: Instant, mut absent: impl FnMut() -> io::Result<bool>) -> io::Result<()> {
    loop {
        check_deadline(expires)?;
        if absent()? {
            return check_deadline(expires);
        }
        let remaining = expires.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        thread::sleep(remaining.min(Duration::from_millis(25)));
    }
}

fn read_process(pid: u32) -> io::Result<Option<Process>> {
    match Process::read(pid) {
        Ok(current) => Ok(Some(current)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            // proc_pidpath can fail for a process whose PID still exists.
            // Signal zero gives an independent absence check.
            if unsafe { libc::kill(pid as i32, 0) } == 0 {
                return Err(error);
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ESRCH) {
                Ok(None)
            } else {
                Err(error)
            }
        }
        Err(error) => Err(error),
    }
}

fn stop_process(
    expected: &ProcessIdentity,
    deadline: Instant,
    mut read: impl FnMut(u32) -> io::Result<Option<Process>>,
    verify_runtime: impl FnOnce() -> io::Result<PathBuf>,
    mut signal: impl FnMut(u32, libc::c_int) -> io::Result<()>,
    mut wait: impl FnMut(Instant, &mut dyn FnMut() -> io::Result<bool>) -> io::Result<()>,
) -> io::Result<()> {
    let mut current = || -> io::Result<bool> {
        let Some(process) = read(expected.pid)? else {
            return Ok(false);
        };
        if !process.running
            || process.identity.pid != expected.pid
            || process.identity.start != (expected.start_sec as u64, expected.start_usec as u64)
            || process.executable != Path::new(&expected.program)
        {
            return Ok(false);
        }
        if process.uid != 0 || process.real_uid != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(true)
    };
    check_deadline(deadline)?;
    if !current()? {
        return Ok(());
    }
    if verify_runtime()? != Path::new(&expected.program) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    for (sig, timeout) in [(libc::SIGTERM, EXIT_WAIT), (libc::SIGKILL, KILL_WAIT)] {
        check_deadline(deadline)?;
        if !current()? {
            return Ok(());
        }
        check_deadline(deadline)?;
        if let Err(error) = signal(expected.pid, sig) {
            if error.raw_os_error() == Some(libc::ESRCH) {
                return Ok(());
            }
            return Err(error);
        }
        let expires = deadline.min(Instant::now() + timeout);
        match wait(expires, &mut || match current() {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            outcome => outcome.map(|running| !running),
        }) {
            Err(error)
                if sig == libc::SIGTERM
                    && expires < deadline
                    && error.kind() == io::ErrorKind::TimedOut => {}
            result => return result,
        }
    }
    Err(io::ErrorKind::TimedOut.into())
}

fn process_absent(expected: &ProcessIdentity, deadline: Instant) -> io::Result<()> {
    stop_process(
        expected,
        deadline,
        read_process,
        || {
            Runtime::installed()
                .map(|runtime| runtime.program(Program::Openvpn))
                .map_err(|_| io::Error::from(io::ErrorKind::PermissionDenied))
        },
        |pid, signal| {
            // Recovery relies on XNU's sequential allocation: reusing this PID
            // requires wrapping the PID space between the immediate identity
            // check and kill. The numeric-PID syscall itself is not atomic with
            // the identity check.
            // SAFETY: the journal PID is positive and matched immediately above.
            if unsafe { libc::kill(pid as i32, signal) } == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        },
        |expires, absent| wait_until(expires, absent),
    )
}

fn network_absent(interface: &Interface, deadline: Instant) -> io::Result<()> {
    wait_until(deadline.min(Instant::now() + EXIT_WAIT), || {
        ovpn_network_absent(interface)
    })
}

fn private(file: &File, owner: u32) -> io::Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_dir()
        || metadata.uid() != owner
        || metadata.mode() & 0o7777 != 0o700
        || crate::fs_permissions::check_file(file, true).is_err()
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

fn open_at(directory: &File, name: &CStr, flags: i32) -> io::Result<File> {
    // SAFETY: name is a single component and the descriptor is live.
    let fd = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful openat transfers ownership of the new descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn open_base(path: &Path) -> io::Result<File> {
    use std::os::unix::ffi::OsStrExt;

    let mut components = path.components();
    if components.next() != Some(Component::RootDir) {
        return Err(invalid());
    }
    let mut directory = OpenOptions::new()
        .read(true)
        .custom_flags(DIRECTORY)
        .open("/")?;
    for component in components {
        let Component::Normal(name) = component else {
            return Err(invalid());
        };
        let name = CString::new(name.as_bytes()).map_err(|_| invalid())?;
        directory = open_at(&directory, &name, DIRECTORY)?;
    }
    Ok(directory)
}

fn unlink(directory: &File, name: &CStr, flags: i32) -> io::Result<()> {
    // SAFETY: name is a single component below a live directory descriptor.
    if unsafe { libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), flags) } == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.kind() == io::ErrorKind::NotFound {
        Ok(())
    } else {
        Err(error)
    }
}

struct Sessions<'a> {
    state: &'a Path,
    base: &'a Path,
    owner: u32,
    directory: File,
}

impl<'a> Sessions<'a> {
    fn open(state: &'a Path, base: &'a Path, owner: u32) -> io::Result<Self> {
        let directory = open_base(base)?;
        private(&directory, owner)?;
        Ok(Self {
            state,
            base,
            owner,
            directory,
        })
    }

    fn recover_user(
        &self,
        uid: u32,
        deadline: Instant,
        reads: &mut dyn BootReads,
        mut await_process: impl FnMut(&ProcessIdentity) -> io::Result<()>,
        mut await_network: impl FnMut(&Interface) -> io::Result<()>,
        mut report: impl FnMut(&CStr, io::Error),
    ) {
        match Self::user_fence_entries(self.state, self.owner, uid) {
            Ok(Some(entries)) => {
                // Snapshot the names before removing any entries from this directory.
                let entries: Vec<_> = entries.take_while(|_| Instant::now() < deadline).collect();
                for entry in entries {
                    if Instant::now() >= deadline {
                        break;
                    }
                    let record = entry.and_then(|entry| {
                        Self::read_user_fence(self.state, self.owner, uid, &entry.file_name())
                    });
                    match record {
                        Ok(record) if record.kind == Kind::Ovpn => {
                            if let Err((stage, error)) = self.recover_fence(
                                &record,
                                deadline,
                                reads,
                                &mut await_process,
                                &mut await_network,
                            ) {
                                report(stage, error);
                            }
                        }
                        Ok(_) => {}
                        Err(error) => report(c"read_fence", error),
                    }
                }
            }
            Ok(None) => {}
            Err(error) => report(c"scan_fences", error),
        }
        if Instant::now() >= deadline {
            return;
        }
        // Recover the current user before scanning the global inventory.
        // Directed recovery removes a directory before its fence, so any
        // remaining reference still protects that directory from the sweep.
        match self.referenced_sessions(deadline) {
            Ok(referenced) => {
                if let Err(error) = self.sweep(&referenced, deadline, &mut report) {
                    report(c"sweep", error);
                }
            }
            Err(error) => report(c"session_inventory", error),
        }
    }

    fn fence_directory(path: &Path, owner: u32) -> io::Result<Option<File>> {
        match OpenOptions::new()
            .read(true)
            .custom_flags(DIRECTORY)
            .open(path)
        {
            Ok(directory) => {
                private(&directory, owner)?;
                Ok(Some(directory))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn user_fence_entries(state: &Path, owner: u32, uid: u32) -> io::Result<Option<fs::ReadDir>> {
        let path = state.join("fences");
        let Some(directory) = Self::fence_directory(&path, owner)? else {
            return Ok(None);
        };
        let name = CString::new(uid.to_string()).expect("decimal UID");
        let directory = match open_at(&directory, &name, DIRECTORY) {
            Ok(directory) => directory,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        private(&directory, owner)?;
        fs::read_dir(path.join(uid.to_string())).map(Some)
    }

    fn read_user_fence(
        state: &Path,
        owner: u32,
        uid: u32,
        name: &std::ffi::OsStr,
    ) -> io::Result<Fence> {
        let name = name.to_str().ok_or_else(invalid)?;
        let (profile, generation) = name
            .strip_suffix(".json")
            .and_then(|stem| stem.rsplit_once('-'))
            .ok_or_else(invalid)?;
        let generation = generation.parse::<u64>().map_err(|_| invalid())?;
        if name != format!("{profile}-{generation}.json") {
            return Err(invalid());
        }
        fence::read(state, owner, uid, profile, generation)
            .map_err(fence_error)?
            .ok_or_else(invalid)
    }

    fn recover_fence(
        &self,
        record: &Fence,
        deadline: Instant,
        reads: &mut dyn BootReads,
        mut await_process: impl FnMut(&ProcessIdentity) -> io::Result<()>,
        await_network: impl FnOnce(&Interface) -> io::Result<()>,
    ) -> Result<(), Failure> {
        check_deadline(deadline).map_err(|error| (c"deadline", error))?;
        // A fence from a previous boot retires without the process and
        // network waits: the recorded process and interface died with
        // that boot. The session directory still goes before the fence.
        match boot::prior_boot(record, &mut NativeBootAndProcess { reads }) {
            BootVerdict::Prior => {
                let name = Self::checked_session_name(record)
                    .map_err(|error| (c"validate_fence", error))?;
                self.remove(name).map_err(|error| (c"session_dir", error))?;
                fence::remove(
                    self.state,
                    self.owner,
                    record.uid,
                    &record.profile,
                    record.generation,
                )
                .map_err(|error| (c"remove_fence", fence_error(error)))?;
                log_retired();
                return Ok(());
            }
            BootVerdict::Unknown if record.boot_session.is_none() => {
                return Err((c"boot", io::ErrorKind::Other.into()));
            }
            _ => {}
        }
        let name =
            Self::checked_session_name(record).map_err(|error| (c"validate_fence", error))?;
        for process in &record.processes {
            check_deadline(deadline).map_err(|error| (c"deadline", error))?;
            await_process(process).map_err(|error| (c"process", error))?;
        }
        if let Some(interface) = &record.interface {
            check_deadline(deadline).map_err(|error| (c"deadline", error))?;
            await_network(interface).map_err(|error| (c"interface", error))?;
        }
        check_deadline(deadline).map_err(|error| (c"deadline", error))?;
        self.remove(name).map_err(|error| (c"session_dir", error))?;
        fence::remove(
            self.state,
            self.owner,
            record.uid,
            &record.profile,
            record.generation,
        )
        .map_err(|error| (c"remove_fence", fence_error(error)))
    }

    fn checked_session_name(record: &Fence) -> io::Result<&str> {
        let name = record
            .session_dir
            .as_deref()
            .and_then(fence::ovpn_session_dir_name)
            .ok_or_else(invalid)?;
        if record.processes.is_empty()
            || record.processes.iter().any(|process| {
                process.pid == 0
                    || i32::try_from(process.pid).is_err()
                    || process.start_sec <= 0
                    || !(0..1_000_000).contains(&process.start_usec)
                    || !Path::new(&process.program).is_absolute()
            })
            || record.sink.is_some()
            || !record.retired.is_empty()
        {
            return Err(invalid());
        }
        if let Some(interface) = &record.interface {
            if !interface
                .name
                .strip_prefix("utun")
                .is_some_and(|unit| unit.parse::<u32>().is_ok())
                || interface.index == 0
                || record
                    .routes
                    .iter()
                    .any(|route| u32::from(route.route.interface) != interface.index)
            {
                return Err(invalid());
            }
        } else if !record.routes.is_empty() {
            return Err(invalid());
        }
        Ok(name)
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        if !fence::is_ovpn_session_name(name) {
            return Err(invalid());
        }
        let name = CString::new(name).map_err(|_| invalid())?;
        let directory = match open_at(
            &self.directory,
            &name,
            libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        ) {
            Ok(directory) => directory,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        private(&directory, self.owner)?;
        // Session creates only these entries. An unexpected entry prevents
        // rmdir instead of giving recovery authority over another tree.
        for entry in [c"management", c"config", c"openssl.cnf"] {
            unlink(&directory, entry, 0)?;
        }
        unlink(&self.directory, &name, libc::AT_REMOVEDIR)?;
        self.directory.sync_all()
    }

    fn referenced_sessions(&self, deadline: Instant) -> io::Result<BTreeSet<String>> {
        check_deadline(deadline)?;
        let path = self.state.join("fences");
        let Some(_directory) = Self::fence_directory(&path, self.owner)? else {
            return Ok(BTreeSet::new());
        };
        let mut names = BTreeSet::new();
        // The base is shared by all UIDs. The controller lock and private
        // root prevent another controller from changing this inventory.
        for user in fs::read_dir(path)? {
            check_deadline(deadline)?;
            let name = user?.file_name();
            let name = name.to_str().ok_or_else(invalid)?;
            let uid = name
                .parse::<u32>()
                .ok()
                .filter(|uid| *uid != 0 && uid.to_string() == name)
                .ok_or_else(invalid)?;
            if let Some(entries) = Self::user_fence_entries(self.state, self.owner, uid)? {
                for entry in entries {
                    check_deadline(deadline)?;
                    let record =
                        Self::read_user_fence(self.state, self.owner, uid, &entry?.file_name())?;
                    if record.kind == Kind::Ovpn {
                        // A legacy or invalid record leaves the global inventory incomplete.
                        names.insert(Self::checked_session_name(&record)?.to_owned());
                    }
                }
            }
        }
        Ok(names)
    }

    fn sweep(
        &self,
        referenced: &BTreeSet<String>,
        deadline: Instant,
        mut report: impl FnMut(&CStr, io::Error),
    ) -> io::Result<()> {
        check_deadline(deadline)?;
        for entry in fs::read_dir(self.base)? {
            check_deadline(deadline)?;
            let name = entry?.file_name();
            match name.to_str() {
                Some(name) if referenced.contains(name) => {}
                Some(name) if fence::is_ovpn_session_name(name) => {
                    if let Err(error) = self.remove(name) {
                        report(c"orphan_session_dir", error);
                    }
                }
                _ => report(c"orphan_name", invalid()),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helper::protocol::{self, Message, Request};
    use std::{
        io::BufReader,
        os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
        os::unix::net::UnixStream,
        path::PathBuf,
        sync::atomic::{AtomicU32, Ordering},
    };

    const PROTECTED: &str = "vpnt-ovpn-234-1a-0";
    const ORPHAN: &str = "vpnt-ovpn-234-1a-1";
    const RUNTIME: &str = "/fixture/runtime/bin/openvpn";
    const SESSION: &str = "CE2DD70F-0000-4000-8000-000000000001";

    struct FakeBoot {
        session: Result<&'static str, ()>,
        boot: Result<(u64, u64), ()>,
        launchd: Result<(u64, u64), ()>,
    }
    impl BootReads for FakeBoot {
        fn boot_session(&mut self) -> Result<String, ()> {
            self.session.map(str::to_owned)
        }
        fn boottime(&mut self) -> Result<(u64, u64), ()> {
            self.boot
        }
        fn launchd_start(&mut self) -> Result<(u64, u64), ()> {
            self.launchd
        }
    }
    fn fake_boot() -> FakeBoot {
        FakeBoot {
            session: Ok(SESSION),
            boot: Ok((0, 0)),
            launchd: Ok((0, 0)),
        }
    }

    #[test]
    fn a_recorded_process_counts_as_absent_only_when_it_is_gone_or_another() {
        // A real child, so the kernel is the one that answers.
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let live = Process::read(child.id()).unwrap();
        let recorded = ProcessIdentity {
            pid: child.id(),
            start_sec: live.identity.start.0 as _,
            start_usec: live.identity.start.1 as _,
            program: live.executable.to_str().unwrap().into(),
        };
        let mut other_start = recorded.clone();
        other_start.start_usec = if recorded.start_usec == 0 { 1 } else { 0 };
        let mut other_program = recorded.clone();
        other_program.program = RUNTIME.into();
        let answers = [&recorded, &other_start, &other_program].map(process_absent_readonly);
        // Not reaped yet: the system still lists the pid but no longer says
        // what it ran, so there is no answer and the record is kept.
        child.kill().unwrap();
        let until = Instant::now() + Duration::from_secs(10);
        let mut exited = process_absent_readonly(&recorded);
        while exited != Err(()) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
            exited = process_absent_readonly(&recorded);
        }
        child.wait().unwrap();
        assert_eq!(answers, [Ok(false), Ok(true), Ok(true)]);
        assert_eq!(exited, Err(()), "an exited process still not reaped");
        assert_eq!(process_absent_readonly(&recorded), Ok(true), "a reaped one");
    }

    fn ample_deadline() -> Instant {
        Instant::now() + Duration::from_secs(30)
    }

    fn expected_process() -> ProcessIdentity {
        ProcessIdentity {
            pid: 123,
            start_sec: 1,
            start_usec: 2,
            program: RUNTIME.into(),
        }
    }

    fn live_process(pid: u32, start: (u64, u64), program: &str) -> Option<Process> {
        Some(Process {
            identity: crate::connection::macos::process::Identity { pid, start },
            parent: 1,
            uid: 0,
            real_uid: 0,
            running: true,
            executable: program.into(),
        })
    }

    #[test]
    fn active_recovery_never_signals_reused_pid_or_changed_executable() {
        let expected = expected_process();
        for (start, program) in [((1, 3), RUNTIME), ((1, 2), "/fixture/unrelated")] {
            stop_process(
                &expected,
                ample_deadline(),
                |pid| Ok(live_process(pid, start, program)),
                || Ok(RUNTIME.into()),
                |_, _| panic!("signaled a different process identity"),
                |_, _| panic!("waited for a different process identity"),
            )
            .unwrap();
        }
    }

    #[test]
    fn active_recovery_requires_the_verified_runtime_executable() {
        let mut expected = expected_process();
        expected.program = "/fixture/other/bin/openvpn".into();
        let error = stop_process(
            &expected,
            ample_deadline(),
            |pid| Ok(live_process(pid, (1, 2), &expected.program)),
            || Ok(RUNTIME.into()),
            |_, _| panic!("signaled an executable outside the verified runtime"),
            |_, _| panic!("waited after an unauthorized signal"),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn active_recovery_rereads_before_term_and_kill() {
        let expected = expected_process();
        for reused_on_read in [2, 4] {
            let mut reads = 0;
            let mut signals = Vec::new();
            stop_process(
                &expected,
                ample_deadline(),
                |pid| {
                    reads += 1;
                    let start = if reads < reused_on_read {
                        (1, 2)
                    } else {
                        (1, 3)
                    };
                    Ok(live_process(pid, start, RUNTIME))
                },
                || Ok(RUNTIME.into()),
                |pid, signal| {
                    signals.push((pid, signal));
                    Ok(())
                },
                |expires, observe| {
                    assert!(expires <= Instant::now() + EXIT_WAIT);
                    assert!(expires > Instant::now());
                    assert!(!observe()?);
                    Err(io::ErrorKind::TimedOut.into())
                },
            )
            .unwrap();
            let permitted = [(expected.pid, libc::SIGTERM)];
            assert_eq!(signals, &permitted[..usize::from(reused_on_read == 4)]);
            assert_eq!(reads, reused_on_read);
        }
    }

    #[test]
    fn active_recovery_escalates_only_after_term_deadline_and_requires_exit() {
        let expected = expected_process();
        let mut signals = Vec::new();
        let mut deadlines = Vec::new();
        let started = Instant::now();
        let result = stop_process(
            &expected,
            ample_deadline(),
            |pid| Ok(live_process(pid, (1, 2), RUNTIME)),
            || Ok(RUNTIME.into()),
            |pid, signal| {
                assert_eq!(pid, expected.pid);
                signals.push(signal);
                Ok(())
            },
            |expires, observe| {
                let now = Instant::now();
                deadlines.push((expires, now));
                assert!(!observe()?);
                Err(io::ErrorKind::TimedOut.into())
            },
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(signals, [libc::SIGTERM, libc::SIGKILL]);
        assert_eq!(deadlines.len(), 2);
        for ((expires, observed), duration) in deadlines.into_iter().zip([EXIT_WAIT, KILL_WAIT]) {
            assert!((started + duration..=observed + duration).contains(&expires));
        }
    }

    struct Fixture {
        root: PathBuf,
        base: PathBuf,
        owner: u32,
        uid: u32,
    }

    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
                "vpnt-ovpn-recovery-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed),
            ));
            let owner = unsafe { libc::geteuid() };
            let base = root.join("ovpn");
            for path in [&root, &base] {
                fs::DirBuilder::new().mode(0o700).create(path).unwrap();
            }
            Self {
                root,
                base,
                owner,
                uid: owner.max(501),
            }
        }

        fn item(&self, uid: u32) -> Fence {
            Fence {
                version: 1,
                uid,
                profile: "ovpn-fixture".into(),
                generation: 1,
                kind: Kind::Ovpn,
                reason: "fixture".into(),
                written_unix_ms: 1,
                incomplete: true,
                boot_session: None,
                service_id: None,
                dns_key: None,
                session_dir: Some(
                    paths::ovpn_sessions_directory()
                        .join(PROTECTED)
                        .to_str()
                        .unwrap()
                        .into(),
                ),
                processes: vec![ProcessIdentity {
                    pid: 123,
                    start_sec: 1,
                    start_usec: 2,
                    program: RUNTIME.into(),
                }],
                interface: Some(Interface {
                    name: "utun12".into(),
                    index: 12,
                }),
                sink: None,
                retired: Vec::new(),
                routes: Vec::new(),
            }
        }

        fn save(&self, uid: u32) -> Fence {
            let item = self.item(uid);
            fence::write(&self.root, self.owner, &item).unwrap();
            item
        }

        fn fence_path(&self, uid: u32) -> PathBuf {
            self.root
                .join("fences")
                .join(uid.to_string())
                .join("ovpn-fixture-1.json")
        }

        fn directory(&self, path: &Path) {
            fs::DirBuilder::new().mode(0o700).create(path).unwrap();
            fs::write(path.join("config"), b"fixture").unwrap();
        }

        fn sessions(&self) -> Sessions<'_> {
            Sessions::open(&self.root, &self.base, self.owner).unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn preflight_only_counts_current_users_ovpn_fences() {
        let fixture = Fixture::new();
        let has = || {
            has_ovpn_fence(
                &fixture.root,
                fixture.owner,
                fixture.uid,
                ample_deadline(),
                &mut fake_boot(),
            )
        };
        fixture.save(fixture.uid + 1);
        assert!(!has());
        let record = fixture.save(fixture.uid);
        let unexpected = fixture.fence_path(fixture.uid).with_file_name("unexpected");
        fs::write(unexpected, b"{").unwrap();
        assert!(has());
        let other_kind = Fence {
            kind: Kind::Ssl,
            session_dir: None,
            ..record
        };
        fence::write(&fixture.root, fixture.owner, &other_kind).unwrap();
        assert!(!has());
    }

    #[test]
    fn ovpn_fence_notifies_before_recovery_without_consuming_snapshot() {
        use super::super::{recover_ovpn_startup, supports_wait_notice};

        let fixture = Fixture::new();
        fixture.save(fixture.uid);
        fixture.directory(&fixture.base.join(PROTECTED));
        let sessions = fixture.sessions();
        let (mut helper, mut peer) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        protocol::write_request(
            &mut peer,
            &Request {
                id: protocol::WAIT_CAPABILITY_SNAPSHOT_ID.into(),
                command: protocol::Command::Snapshot {},
            },
        )
        .unwrap();
        let mut notice = None;
        let mut recovery_deadline = None;
        recover_ovpn_startup(
            &mut helper,
            &mut notice,
            |deadline| has_ovpn_fence(&fixture.root, fixture.owner, fixture.uid, deadline, &mut fake_boot()),
            |deadline| {
                assert!(matches!(
                    protocol::read_message(&mut BufReader::new(peer)),
                    Ok(Some(Message::PreviousSessionFinishing { protocol_version, version }))
                        if protocol_version == protocol::VERSION && version == crate::identifiers::COMPONENT_VERSION
                ));
                assert!(fixture.fence_path(fixture.uid).exists());
                recovery_deadline = Some(deadline);
                sessions.recover_user(
                    fixture.uid,
                    deadline,
                    &mut fake_boot(),
                    |_| Ok(()),
                    |_| Ok(()),
                    |stage, error| panic!("{stage:?}: {error}"),
                );
            },
        )
        .unwrap();
        assert_eq!(
            recovery_deadline,
            Some(notice.unwrap() + Duration::from_secs(30))
        );
        assert!(!fixture.fence_path(fixture.uid).exists());
        assert!(supports_wait_notice(
            &helper,
            Instant::now() + Duration::from_secs(1)
        ));
    }

    #[test]
    fn startup_cuts_a_permanently_live_process_at_the_batch_deadline() {
        let fixture = Fixture::new();
        fixture.save(fixture.uid);
        let directory = fixture.base.join(PROTECTED);
        fixture.directory(&directory);
        let sessions = fixture.sessions();
        let mut signals = Vec::new();
        let mut failures = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(2);
        sessions.recover_user(
            fixture.uid,
            deadline,
            &mut fake_boot(),
            |process| {
                stop_process(
                    process,
                    deadline,
                    |pid| Ok(live_process(pid, (1, 2), RUNTIME)),
                    || Ok(RUNTIME.into()),
                    |_, signal| {
                        signals.push(signal);
                        Ok(())
                    },
                    |expires, absent| {
                        assert_eq!(expires, deadline, "TERM wait exceeds the remaining batch");
                        assert!(!absent()?);
                        Err(io::ErrorKind::TimedOut.into())
                    },
                )
            },
            |_| panic!("network observation started before the process proof closed"),
            |stage, error| failures.push((stage.to_owned(), error.kind())),
        );
        assert_eq!(signals, [libc::SIGTERM]);
        assert_eq!(failures, [(c"process".to_owned(), io::ErrorKind::TimedOut)]);
        assert!(fixture.fence_path(fixture.uid).exists());
        assert!(directory.join("config").exists());
    }

    #[test]
    fn startup_preserves_fence_when_network_proof_returns_after_deadline() {
        let fixture = Fixture::new();
        fixture.save(fixture.uid);
        let directory = fixture.base.join(PROTECTED);
        fixture.directory(&directory);
        let sessions = fixture.sessions();
        let item = fixture.item(fixture.uid);
        let deadline = Instant::now() + Duration::from_millis(500);
        let failure = sessions
            .recover_fence(
                &item,
                deadline,
                &mut fake_boot(),
                |_| Ok(()),
                |_| {
                    while Instant::now() < deadline {
                        thread::sleep(deadline.saturating_duration_since(Instant::now()));
                    }
                    Ok(())
                },
            )
            .unwrap_err();
        assert_eq!(failure.0, c"deadline");
        assert_eq!(failure.1.kind(), io::ErrorKind::TimedOut);
        assert!(fixture.fence_path(fixture.uid).exists());
        assert!(directory.join("config").exists());
        sessions
            .recover_fence(
                &item,
                ample_deadline(),
                &mut fake_boot(),
                |_| Ok(()),
                |_| Ok(()),
            )
            .unwrap();
        assert!(!fixture.fence_path(fixture.uid).exists());
    }

    #[test]
    fn active_recovery_cuts_the_kill_wait_at_the_same_batch_deadline() {
        let expected = expected_process();
        let deadline = Instant::now() + EXIT_WAIT + KILL_WAIT / 2;
        let mut waits = Vec::new();
        let mut signals = Vec::new();
        let result = stop_process(
            &expected,
            deadline,
            |pid| Ok(live_process(pid, (1, 2), RUNTIME)),
            || Ok(RUNTIME.into()),
            |_, signal| {
                signals.push(signal);
                Ok(())
            },
            |expires, absent| {
                waits.push(expires);
                if waits.len() == 1 {
                    return wait_until(expires, absent);
                }
                assert!(!absent()?);
                Err(io::ErrorKind::TimedOut.into())
            },
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(signals, [libc::SIGTERM, libc::SIGKILL]);
        assert!(waits[0] < deadline);
        assert_eq!(waits[1], deadline);
    }

    #[test]
    fn orphan_sweep_leaves_directories_when_the_batch_is_expired() {
        let fixture = Fixture::new();
        fixture.save(fixture.uid);
        let orphan = fixture.base.join(ORPHAN);
        fixture.directory(&orphan);
        let sessions = fixture.sessions();
        let referenced = sessions.referenced_sessions(ample_deadline()).unwrap();
        let expired = Instant::now();
        sessions.recover_user(
            fixture.uid,
            expired,
            &mut fake_boot(),
            |_| panic!("process observation after deadline"),
            |_| panic!("network observation after deadline"),
            |stage, error| panic!("{stage:?} after deadline: {error}"),
        );
        let failure = sessions
            .sweep(&referenced, expired, |stage, error| {
                panic!("{stage:?} after deadline: {error}")
            })
            .unwrap_err();
        assert_eq!(failure.kind(), io::ErrorKind::TimedOut);
        assert!(fixture.fence_path(fixture.uid).exists());
        assert!(orphan.join("config").exists());
        let missing = fixture.base.join("missing");
        let unavailable_base = Sessions {
            base: &missing,
            directory: sessions.directory.try_clone().unwrap(),
            ..sessions
        };
        let failure = unavailable_base
            .sweep(&referenced, expired, |stage, error| {
                panic!("{stage:?} after deadline: {error}")
            })
            .unwrap_err();
        assert_eq!(failure.kind(), io::ErrorKind::TimedOut);
        sessions
            .sweep(&referenced, ample_deadline(), |stage, error| {
                panic!("{stage:?}: {error}")
            })
            .unwrap();
        assert!(!orphan.exists());
    }

    #[test]
    fn recovery_refuses_outside_and_parent_session_dirs_and_keeps_fence() {
        let fixture = Fixture::new();
        let outside = fixture.root.join(PROTECTED);
        fixture.directory(&outside);
        fixture.directory(&fixture.base.join(PROTECTED));
        let item = fixture.save(fixture.uid);
        let sessions = fixture.sessions();
        for path in [
            outside.clone(),
            paths::ovpn_sessions_directory().join("..").join(PROTECTED),
        ] {
            let mut bad = item.clone();
            bad.session_dir = Some(path.to_str().unwrap().to_owned());
            let fence_path = fixture.fence_path(fixture.uid);
            let contents = serde_json::to_vec(&bad).unwrap();
            fs::write(&fence_path, &contents).unwrap();
            assert!(matches!(
                fence::read(&fixture.root, fixture.owner, fixture.uid, &item.profile, 1),
                Err(fence::Error::Invalid)
            ));
            let error = sessions
                .recover_fence(
                    &bad,
                    ample_deadline(),
                    &mut fake_boot(),
                    |_| panic!("observed process"),
                    |_| panic!("observed network"),
                )
                .unwrap_err();
            assert_eq!(error.0, c"validate_fence");
            assert!(sessions.referenced_sessions(ample_deadline()).is_err());
            assert_eq!(fs::read(fence_path).unwrap(), contents);
            assert_eq!(fs::read(outside.join("config")).unwrap(), b"fixture");
            assert_eq!(
                fs::read(fixture.base.join(PROTECTED).join("config")).unwrap(),
                b"fixture"
            );
        }
    }

    #[test]
    fn recovery_refuses_session_symlink_to_outside_and_keeps_fence() {
        let fixture = Fixture::new();
        let outside = fixture.root.join(PROTECTED);
        fixture.directory(&outside);
        let link = fixture.base.join(PROTECTED);
        symlink(&outside, &link).unwrap();
        let item = fixture.save(fixture.uid);
        let sessions = fixture.sessions();
        let failure = sessions
            .recover_fence(
                &item,
                ample_deadline(),
                &mut fake_boot(),
                |_| Ok(()),
                |_| Ok(()),
            )
            .unwrap_err();
        assert_eq!(failure.0, c"session_dir");
        sessions
            .sweep(
                &sessions.referenced_sessions(ample_deadline()).unwrap(),
                ample_deadline(),
                |_, _| panic!("fenced name reached sweep"),
            )
            .unwrap();
        assert_eq!(fs::read_link(link).unwrap(), outside);
        assert_eq!(fs::read(outside.join("config")).unwrap(), b"fixture");
        assert!(fixture.fence_path(fixture.uid).exists());
    }

    #[test]
    fn recovery_requires_process_and_network_absence_before_removal() {
        let fixture = Fixture::new();
        let directory = fixture.base.join(PROTECTED);
        fixture.directory(&directory);
        let item = fixture.save(fixture.uid);
        let sessions = fixture.sessions();
        let uncertain = || Err(io::ErrorKind::TimedOut.into());
        let failure = sessions
            .recover_fence(
                &item,
                ample_deadline(),
                &mut fake_boot(),
                |_| uncertain(),
                |_| panic!("observed network before process exit"),
            )
            .unwrap_err();
        assert_eq!(failure.0, c"process");
        assert!(directory.join("config").exists());
        assert!(fixture.fence_path(fixture.uid).exists());
        let failure = sessions
            .recover_fence(
                &item,
                ample_deadline(),
                &mut fake_boot(),
                |_| Ok(()),
                |_| uncertain(),
            )
            .unwrap_err();
        assert_eq!(failure.0, c"interface");
        assert!(directory.join("config").exists());
        assert!(fixture.fence_path(fixture.uid).exists());
        sessions
            .recover_fence(
                &item,
                ample_deadline(),
                &mut fake_boot(),
                |_| Ok(()),
                |_| Ok(()),
            )
            .unwrap();
        assert!(!directory.exists());
        assert!(!fixture.fence_path(fixture.uid).exists());
    }

    #[test]
    fn sweep_preserves_other_users_fences_and_refuses_untrusted_directories() {
        let fixture = Fixture::new();
        fixture.save(fixture.uid + 1);
        let referenced = fixture.base.join(PROTECTED);
        let orphan = fixture.base.join(ORPHAN);
        let wide = fixture.base.join("vpnt-ovpn-234-1a-2");
        let unexpected = fixture.base.join("unexpected");
        for dir in [&referenced, &orphan, &wide, &unexpected] {
            fixture.directory(dir);
        }
        fs::set_permissions(&wide, fs::Permissions::from_mode(0o755)).unwrap();
        let mut warnings = Vec::new();
        let sessions = fixture.sessions();
        sessions
            .sweep(
                &sessions.referenced_sessions(ample_deadline()).unwrap(),
                ample_deadline(),
                |stage, error| warnings.push((stage.to_owned(), error.kind())),
            )
            .unwrap();
        assert!(!orphan.exists());
        assert!(referenced.join("config").exists());
        assert!(wide.join("config").exists());
        assert!(unexpected.join("config").exists());
        assert!(warnings.contains(&(
            c"orphan_session_dir".to_owned(),
            io::ErrorKind::PermissionDenied
        )));
        assert!(warnings.contains(&(c"orphan_name".to_owned(), io::ErrorKind::InvalidData)));
    }

    #[test]
    fn recovery_does_not_follow_symlink_in_base_ancestor() {
        let fixture = Fixture::new();
        let alias = fixture.root.join("alias");
        symlink(&fixture.root, &alias).unwrap();
        assert!(Sessions::open(&fixture.root, &alias.join("ovpn"), fixture.owner).is_err());
    }

    #[test]
    fn sweep_preserves_duplicate_references_without_suspending_other_cleanup() {
        let fixture = Fixture::new();
        fixture.save(fixture.uid);
        fixture.save(fixture.uid + 1);
        fixture.directory(&fixture.base.join(PROTECTED));
        let orphan = fixture.base.join(ORPHAN);
        fixture.directory(&orphan);
        let sessions = fixture.sessions();
        let referenced = sessions.referenced_sessions(ample_deadline()).unwrap();
        sessions
            .sweep(&referenced, ample_deadline(), |stage, error| {
                panic!("{stage:?}: {error}")
            })
            .unwrap();
        assert!(fixture.base.join(PROTECTED).join("config").exists());
        assert!(!orphan.exists());
    }
    #[test]
    fn startup_recovers_valid_fence_and_suspends_sweep_on_incomplete_inventory() {
        for invalid_other in [false, true] {
            let fixture = Fixture::new();
            let valid = fixture.save(fixture.uid);
            let legacy = Fence {
                profile: "legacy".into(),
                session_dir: None,
                ..valid
            };
            fence::write(&fixture.root, fixture.owner, &legacy).unwrap();
            if invalid_other {
                let other_uid = fixture.uid + 1;
                fixture.save(other_uid);
                fs::write(fixture.fence_path(other_uid), b"{").unwrap();
            }
            let active = fixture.base.join(PROTECTED);
            let orphan = fixture.base.join(ORPHAN);
            fixture.directory(&active);
            fixture.directory(&orphan);
            let mut warnings = Vec::new();
            fixture.sessions().recover_user(
                fixture.uid,
                ample_deadline(),
                &mut fake_boot(),
                |_| Ok(()),
                |_| Ok(()),
                |stage, error| warnings.push((stage.to_owned(), error.kind())),
            );
            assert!(
                !fixture.fence_path(fixture.uid).exists(),
                "valid fence remains"
            );
            assert!(!active.exists());
            assert!(
                orphan.join("config").exists(),
                "incomplete sweep deleted an orphan"
            );
            assert_eq!(
                fence::read(&fixture.root, fixture.owner, fixture.uid, "legacy", 1).unwrap(),
                Some(legacy)
            );
            if invalid_other {
                assert_eq!(fs::read(fixture.fence_path(fixture.uid + 1)).unwrap(), b"{");
            }
            assert!(warnings.contains(&(c"validate_fence".to_owned(), io::ErrorKind::InvalidData)));
        }
    }

    #[test]
    fn startup_recovers_when_only_another_users_fence_is_invalid() {
        let fixture = Fixture::new();
        fixture.save(fixture.uid);
        fixture.save(fixture.uid + 1);
        fs::write(fixture.fence_path(fixture.uid + 1), b"{").unwrap();
        fixture.directory(&fixture.base.join(PROTECTED));
        fixture.sessions().recover_user(
            fixture.uid,
            ample_deadline(),
            &mut fake_boot(),
            |_| Ok(()),
            |_| Ok(()),
            |_, _| {},
        );
        assert!(!fixture.fence_path(fixture.uid).exists());
    }

    #[test]
    fn startup_recovers_past_an_unexpected_current_user_fence_filename() {
        let fixture = Fixture::new();
        fixture.save(fixture.uid);
        let unknown = fixture.fence_path(fixture.uid).with_file_name("unexpected");
        fs::write(&unknown, b"{").unwrap();
        fixture.directory(&fixture.base.join(PROTECTED));
        let orphan = fixture.base.join(ORPHAN);
        fixture.directory(&orphan);
        fixture.sessions().recover_user(
            fixture.uid,
            ample_deadline(),
            &mut fake_boot(),
            |_| Ok(()),
            |_| Ok(()),
            |_, _| {},
        );
        assert!(!fixture.fence_path(fixture.uid).exists());
        assert_eq!(fs::read(unknown).unwrap(), b"{");
        assert!(orphan.join("config").exists());
    }

    #[test]
    fn startup_recovers_reused_utun_name_only_after_recorded_index_routes_disappear() {
        use crate::connection::{
            macos::{
                fence_recovery::ovpn_network_absent_with,
                routing::{Record, Snapshot},
                vip::ovpn_link::fixture_interfaces,
            },
            routes::Key,
        };

        let fixture = Fixture::new();
        let item = fixture.save(fixture.uid);
        let directory = fixture.base.join(PROTECTED);
        fixture.directory(&directory);
        let sessions = fixture.sessions();
        let observe = |interface: &Interface, name, index, route_index| {
            let absent = ovpn_network_absent_with(
                interface,
                || Ok(fixture_interfaces(&[(name, index)])),
                || {
                    Ok(Snapshot {
                        records: vec![Record {
                            key: Key {
                                network: "192.0.2.0/24".parse().unwrap(),
                                scope: 0,
                            },
                            interface: route_index,
                            flags: 0,
                            gateway: None,
                            source: None,
                        }],
                    })
                },
            )?;
            if absent {
                Ok(())
            } else {
                Err(io::ErrorKind::WouldBlock.into())
            }
        };
        for (name, index, route_index) in
            [("utun12", 12, 44), ("utun12", 44, 12), ("utun44", 12, 12)]
        {
            let error = sessions
                .recover_fence(
                    &item,
                    ample_deadline(),
                    &mut fake_boot(),
                    |_| Ok(()),
                    |interface| observe(interface, name, index, route_index),
                )
                .unwrap_err();
            assert_eq!(error.0, c"interface");
            assert!(fixture.fence_path(fixture.uid).exists());
            assert!(directory.join("config").exists());
        }
        sessions.recover_user(
            fixture.uid,
            ample_deadline(),
            &mut fake_boot(),
            |_| Ok(()),
            |interface| observe(interface, "utun12", 44, 44),
            |stage, error| panic!("{stage:?}: {error}"),
        );
        assert!(!directory.exists());
        assert!(!fixture.fence_path(fixture.uid).exists());
        assert!(observe(item.interface.as_ref().unwrap(), "utun44", 12, 44).is_ok());
    }

    const OTHER: &str = "CE2DD70F-0000-4000-8000-000000000002";

    fn stamped(item: &Fence) -> Fence {
        Fence {
            boot_session: Some(SESSION.into()),
            ..item.clone()
        }
    }

    #[test]
    fn prior_boot_fence_retires_without_process_or_network_waits() {
        let fixture = Fixture::new();
        let mut item = fixture.save(fixture.uid);
        item = stamped(&item);
        fence::write(&fixture.root, fixture.owner, &item).unwrap();
        let directory = fixture.base.join(PROTECTED);
        fixture.directory(&directory);
        let sessions = fixture.sessions();
        let mut reads = FakeBoot {
            session: Ok(OTHER),
            ..fake_boot()
        };
        sessions
            .recover_fence(
                &item,
                ample_deadline(),
                &mut reads,
                |_| panic!("prior-boot fence waited on a process"),
                |_| panic!("prior-boot fence waited on the network"),
            )
            .unwrap();
        assert!(!directory.exists());
        assert!(!fixture.fence_path(fixture.uid).exists());
    }

    #[test]
    fn prior_boot_fence_keeps_when_the_session_directory_cannot_be_removed() {
        let fixture = Fixture::new();
        let outside = fixture.root.join(PROTECTED);
        fixture.directory(&outside);
        symlink(&outside, fixture.base.join(PROTECTED)).unwrap();
        let item = stamped(&fixture.save(fixture.uid));
        fence::write(&fixture.root, fixture.owner, &item).unwrap();
        let sessions = fixture.sessions();
        let mut reads = FakeBoot {
            session: Ok(OTHER),
            ..fake_boot()
        };
        let failure = sessions
            .recover_fence(
                &item,
                ample_deadline(),
                &mut reads,
                |_| panic!("prior-boot fence waited on a process"),
                |_| panic!("prior-boot fence waited on the network"),
            )
            .unwrap_err();
        assert_eq!(failure.0, c"session_dir");
        assert!(fixture.fence_path(fixture.uid).exists());
        assert_eq!(fs::read(outside.join("config")).unwrap(), b"fixture");
    }

    #[test]
    fn legacy_fence_with_an_unreadable_boot_read_keeps_the_fence() {
        let fixture = Fixture::new();
        let item = fixture.save(fixture.uid);
        let directory = fixture.base.join(PROTECTED);
        fixture.directory(&directory);
        let sessions = fixture.sessions();
        let mut reads = FakeBoot {
            boot: Err(()),
            ..fake_boot()
        };
        let failure = sessions
            .recover_fence(
                &item,
                ample_deadline(),
                &mut reads,
                |_| panic!("boot read failed but a process was waited on"),
                |_| panic!("boot read failed but the network was waited on"),
            )
            .unwrap_err();
        assert_eq!(failure.0, c"boot");
        assert!(fixture.fence_path(fixture.uid).exists());
        assert!(directory.join("config").exists());
    }

    #[test]
    fn preflight_ignores_prior_boot_fences_but_counts_current_ones() {
        let fixture = Fixture::new();
        let item = stamped(&fixture.save(fixture.uid));
        fence::write(&fixture.root, fixture.owner, &item).unwrap();
        assert!(!has_ovpn_fence(
            &fixture.root,
            fixture.owner,
            fixture.uid,
            ample_deadline(),
            &mut FakeBoot {
                session: Ok(OTHER),
                ..fake_boot()
            }
        ));
        assert!(has_ovpn_fence(
            &fixture.root,
            fixture.owner,
            fixture.uid,
            ample_deadline(),
            &mut fake_boot()
        ));
    }
}
