use super::{
    super::{Reason, download::Source},
    fixture::*,
};
use crate::{test_support::write_script, update::Package};
use std::{
    fs,
    io::Cursor,
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use tiny_http::{Header, Response, StatusCode};

const SECOND: Duration = Duration::from_secs(1);
const BODY: &[u8] = b"the bytes of an image";

fn fetch(source: &Source, file: &Path) -> (Result<(), Reason>, Vec<u64>) {
    let mut arrived = Vec::new();
    let mut progress = |bytes| arrived.push(bytes);
    let package = package_of(NEW, BODY);
    let found = source.fetch(
        package.version(),
        &Package::file_name(package.version()),
        package.size(),
        file,
        &mut progress,
        &AtomicBool::new(false),
    );
    (found, arrived)
}

fn source(site: &Site) -> Source {
    Source {
        address: super::super::download::downloads(Some(&site.feed())),
        ..Source::default()
    }
}

/// A zombie still answers signal 0, so this is false until the reap.
fn is_gone(pid: i32) -> bool {
    // SAFETY: signal 0 only checks whether the process exists.
    unsafe { libc::kill(pid, 0) != 0 }
}

/// The real curl, after writing down its process.
fn traced(folder: &Folder) -> std::path::PathBuf {
    let program = folder.path("curl");
    let script = "#!/bin/sh\necho $$ > \"$0.pid\"\nexec /usr/bin/curl \"$@\"\n";
    write_script(&program, script);
    program
}

fn pid(folder: &Folder) -> i32 {
    let text = fs::read_to_string(folder.path("curl.pid")).unwrap();
    text.trim().parse().unwrap()
}

#[test]
fn curl_gets_fixed_arguments_and_an_empty_environment() {
    let folder = Folder::new();
    let program = folder.path("curl");
    write_script(
        &program,
        "#!/bin/sh\n/usr/bin/env > \"$0.env\"\nprintf '%s\\n' \"$@\" > \"$0.args\"\nprintf 'the bytes of an image'\n",
    );
    // The limits and the address are the ones of the running app.
    let source = Source {
        program,
        ..Source::default()
    };
    assert_eq!(fetch(&source, &folder.path("file")).0, Ok(()));
    let arguments = fs::read_to_string(folder.path("curl.args")).unwrap();
    let agent = format!("vpnt/{}", env!("CARGO_PKG_VERSION"));
    assert_eq!(
        arguments.lines().collect::<Vec<_>>(),
        [
            "-q",
            "--silent",
            "--globoff",
            "--fail",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--location",
            "--max-redirs",
            "3",
            "--connect-timeout",
            "10",
            "--max-time",
            "900",
            "--speed-limit",
            "1024",
            "--speed-time",
            "30",
            "--user-agent",
            &agent,
            "--url",
            "https://github.com/djalmajr/vpnt/releases/download/v9.8.7/VPN-Tray-v9.8.7.dmg",
        ]
    );
    // The shell adds these by itself.
    let environment = fs::read_to_string(folder.path("curl.env")).unwrap();
    for line in environment.lines() {
        let name = line.split('=').next().unwrap();
        assert!(matches!(name, "PWD" | "OLDPWD" | "SHLVL" | "_"), "{line}");
    }
}

#[test]
fn the_bytes_arrive_in_a_private_file_and_are_counted() {
    let folder = Folder::new();
    let site = Site::bytes(BODY);
    let file = folder.path("file");
    let (found, arrived) = fetch(&source(&site), &file);
    assert_eq!(found, Ok(()));
    assert_eq!(arrived.last(), Some(&21));
    assert_eq!(fs::read(&file).unwrap(), BODY);
    let mode = fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(site.asked(), ["/download/v9.8.7/VPN-Tray-v9.8.7.dmg"]);
    // What is already there is not written over.
    assert_eq!(fetch(&source(&site), &file).0, Err(Reason::Download));
    assert_eq!(site.asked().len(), 1);
}

#[test]
fn three_redirects_are_followed_and_a_failed_answer_is_not_a_file() {
    let redirects = |count: usize| {
        Site::new(move |url| {
            let step = url.strip_prefix("/step/").map_or(0, |n| n.parse().unwrap());
            if step == count {
                return Response::from_data(BODY).boxed();
            }
            let next = format!("/step/{}", step + 1);
            let location = Header::from_bytes("Location", next).unwrap();
            Response::empty(302).with_header(location).boxed()
        })
    };
    let folder = Folder::new();
    let site = redirects(3);
    assert_eq!(fetch(&source(&site), &folder.path("three")).0, Ok(()));
    assert_eq!(fs::read(folder.path("three")).unwrap(), BODY);
    let site = redirects(4);
    let (found, arrived) = fetch(&source(&site), &folder.path("four"));
    assert_eq!((found, arrived), (Err(Reason::Download), vec![]));
    for status in [403, 404, 500] {
        // The body has the right bytes, so only the status refuses it.
        let site = Site::new(move |_| Response::from_data(BODY).with_status_code(status).boxed());
        let (found, _) = fetch(&source(&site), &folder.path(&status.to_string()));
        assert_eq!(found, Err(Reason::Download), "{status}");
    }
}

#[test]
fn one_byte_more_than_announced_ends_the_download() {
    let endless = || {
        let body = Cursor::new(BODY).chain_endless();
        Response::new(StatusCode(200), vec![], body, None, None).boxed()
    };
    let folder = Folder::new();
    let site = Site::new(move |_| endless());
    let start = Instant::now();
    let (found, _) = fetch(&source(&site), &folder.path("file"));
    assert_eq!(found, Err(Reason::Damaged));
    assert!(start.elapsed() < 20 * SECOND);
    // Nothing past the size was written.
    assert!(fs::metadata(folder.path("file")).unwrap().len() <= 21);
}

trait ChainEndless: std::io::Read + Sized {
    fn chain_endless(self) -> std::io::Chain<Self, Endless> {
        self.chain(Endless(Duration::from_millis(1)))
    }
}

impl<R: std::io::Read> ChainEndless for R {}

#[test]
fn a_stalled_download_ends_and_leaves_no_curl() {
    let folder = Folder::new();
    // It says that 21 bytes come, and sends none.
    let site = Site::new(|_| {
        let body = Endless(Duration::from_secs(3600));
        Response::new(StatusCode(200), vec![], body, Some(21), None).boxed()
    });
    let stalled = Source {
        program: traced(&folder),
        stall: SECOND,
        ..source(&site)
    };
    let start = Instant::now();
    assert_eq!(
        fetch(&stalled, &folder.path("one")).0,
        Err(Reason::Download)
    );
    assert!(start.elapsed() < 15 * SECOND, "the stall ends it");
    assert!(is_gone(pid(&folder)));

    let late = Source {
        total: SECOND,
        stall: Duration::from_secs(600),
        ..stalled
    };
    let start = Instant::now();
    assert_eq!(fetch(&late, &folder.path("two")).0, Err(Reason::Download));
    assert!(start.elapsed() < 15 * SECOND, "the total ends it");
    assert!(is_gone(pid(&folder)));
}

#[test]
fn a_program_that_ignores_its_limits_is_killed() {
    // A busy machine may need longer than the limit to start the script. That
    // proves nothing, so the next limit is twice as long.
    let mut total = SECOND;
    let folder = loop {
        let folder = Folder::new();
        let program = folder.path("curl");
        let script = "#!/bin/sh\necho $$ > \"$0.pid\"\nexec /bin/sleep 600\n";
        write_script(&program, script);
        let source = Source {
            program,
            total,
            ..Source::default()
        };
        let start = Instant::now();
        assert_eq!(
            fetch(&source, &folder.path("file")).0,
            Err(Reason::Download)
        );
        // The program alone would take 600 s.
        assert!(start.elapsed() < total + 300 * SECOND);
        let written = fs::read_to_string(folder.path("curl.pid"));
        if written.is_ok_and(|text| text.ends_with('\n')) {
            break folder;
        }
        total *= 2;
    };
    assert!(is_gone(pid(&folder)));
}

#[test]
fn a_stop_ends_the_download_soon_and_leaves_no_curl() {
    let folder = Folder::new();
    let site = Site::new(|_| {
        let body = Endless(SECOND / 100);
        let size = Some(100 * 1024 * 1024);
        Response::new(StatusCode(200), vec![], body, size, None).boxed()
    });
    let source = Source {
        program: traced(&folder),
        ..source(&site)
    };
    let big = vec![b' '; 100 * 1024 * 1024];
    let package = package_of(NEW, &big);
    let stop = AtomicBool::new(false);
    let mut asked = None;
    let mut progress = |_| {
        stop.store(true, Ordering::Release);
        asked.get_or_insert_with(Instant::now);
    };
    let found = source.fetch(
        package.version(),
        &Package::file_name(package.version()),
        package.size(),
        &folder.path("file"),
        &mut progress,
        &stop,
    );
    assert_eq!(found, Err(Reason::Stopped));
    assert!(asked.unwrap().elapsed() < 2 * SECOND);
    assert!(is_gone(pid(&folder)));
}

#[test]
fn a_missing_curl_or_a_feed_without_a_package_is_a_failed_download() {
    let folder = Folder::new();
    let missing = Source {
        program: "/nonexistent/curl".into(),
        ..Source::default()
    };
    let refused = Source {
        address: None,
        ..Source::default()
    };
    for source in [missing, refused] {
        let (found, _) = fetch(&source, &folder.path("file"));
        assert_eq!(found, Err(Reason::Download));
        let _ = fs::remove_file(folder.path("file"));
    }
}
