//! The passage with the real `NSWorkspace` and a small app made here. That app
//! has an identifier of its own, no icon and no window, and it is taken out of
//! the list of apps of macOS at the end.
use super::*;
use crate::ctl::Pending;
use std::{
    ffi::OsStr,
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::Path,
    process::Command,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

pub(in crate::desktop) struct NoHost;
impl Host for NoHost {
    fn give_way(&mut self) -> bool {
        unreachable!()
    }
    fn come_back(&mut self) {
        unreachable!()
    }
}

const FORMER: &str = "0.5.0";
const NEW: &str = "0.6.0";
const SECOND: Duration = Duration::from_secs(1);

/// What the new app does is in its folder: `kind`, `version`, `at` (when it
/// opens the socket, in milliseconds) and `socket`. It writes `pid`, and `asked`
/// when macOS tells it to quit.
const PROGRAM: &str = r#"
#import <Cocoa/Cocoa.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/time.h>
static NSString *folder;
static NSString *text(NSString *name) {
    return [NSString stringWithContentsOfFile:[folder stringByAppendingPathComponent:name]
        encoding:NSUTF8StringEncoding error:nil];
}
static void note(NSString *name, NSString *value) {
    [value writeToFile:[folder stringByAppendingPathComponent:name] atomically:YES
        encoding:NSUTF8StringEncoding error:nil];
}
static void serve(void) {
    struct timeval now; gettimeofday(&now, NULL);
    double left = [text(@"at") doubleValue] / 1000.0 - now.tv_sec - now.tv_usec / 1e6;
    if (left > 0) usleep((useconds_t)(left * 1e6));
    const char *path = [text(@"socket") fileSystemRepresentation];
    struct sockaddr_un address = { .sun_family = AF_UNIX };
    strlcpy(address.sun_path, path, sizeof address.sun_path);
    int listener = socket(AF_UNIX, SOCK_STREAM, 0);
    bind(listener, (struct sockaddr *)&address, sizeof address);
    listen(listener, 8);
    NSString *answer = [NSString stringWithFormat:
        @"{\"protocol\":1,\"reply\":{\"id\":\"x\",\"snapshot\":{\"version\":\"%@\"}}}\n", text(@"version")];
    for (;;) {
        int peer = accept(listener, NULL, NULL);
        char byte;
        while (read(peer, &byte, 1) == 1 && byte != '\n') {}
        write(peer, answer.UTF8String, strlen(answer.UTF8String));
        close(peer);
    }
}
@interface Delegate : NSObject <NSApplicationDelegate>
@end
@implementation Delegate
- (NSApplicationTerminateReply)applicationShouldTerminate:(NSApplication *)app {
    note(@"asked", @"yes");
    return [text(@"kind") isEqual:@"stubborn"] ? NSTerminateCancel : NSTerminateNow;
}
@end
int main(void) {
    signal(SIGPIPE, SIG_IGN);
    @autoreleasepool {
        folder = NSBundle.mainBundle.resourcePath;
        note(@"pid", [NSString stringWithFormat:@"%d", getpid()]);
        NSString *kind = text(@"kind");
        if ([kind isEqual:@"ends"]) return 0;
        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:NSApplicationActivationPolicyProhibited];
        Delegate *delegate = [Delegate new];
        [NSApp setDelegate:delegate];
        if ([kind isEqual:@"serves"])
            [NSThread detachNewThreadWithBlock:^{ serve(); }];
        [NSApp run];
    }
    return 0;
}
"#;

fn succeeds(command: &mut Command) {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{command:?}: {output:?}");
}

fn folder(name: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let count = NEXT.fetch_add(1, Ordering::Relaxed);
    // Short, because of the limit of a socket path, and without links.
    let path = PathBuf::from(format!(
        "/private/tmp/vho{}-{count}{name}",
        std::process::id()
    ));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    path
}

/// The bytes of the program, built once.
fn program() -> &'static [u8] {
    static PROGRAM_BYTES: OnceLock<Vec<u8>> = OnceLock::new();
    PROGRAM_BYTES.get_or_init(|| {
        let folder = folder("c");
        let (source, program) = (folder.join("new.m"), folder.join("new"));
        fs::write(&source, PROGRAM).unwrap();
        let mut compiler = Command::new("/usr/bin/cc");
        compiler.args(["-w", "-fblocks", "-framework", "Cocoa", "-o"]);
        succeeds(compiler.arg(&program).arg(&source));
        let bytes = fs::read(&program).unwrap();
        fs::remove_dir_all(&folder).unwrap();
        bytes
    })
}

fn milliseconds() -> u128 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    now.as_millis()
}

type Events = Arc<Mutex<Vec<(Instant, String)>>>;

/// The place of the app, with the new one already there.
struct Place {
    folder: PathBuf,
    identifier: String,
    events: Events,
}

impl Place {
    fn new(kind: &str) -> Self {
        let folder = folder("p");
        let name = folder.file_name().and_then(OsStr::to_str).unwrap();
        let identifier = format!("test.hand-over.{name}");
        let place = Self {
            identifier,
            events: Events::default(),
            folder,
        };
        let contents = place.app().join("Contents");
        fs::create_dir_all(contents.join("MacOS")).unwrap();
        fs::create_dir_all(contents.join("Resources")).unwrap();
        let entries = [
            ("CFBundleIdentifier", place.identifier.as_str()),
            ("CFBundleExecutable", "new"),
            ("CFBundleName", "Hand-over stand-in"),
            ("CFBundlePackageType", "APPL"),
        ];
        let entries: String = entries
            .iter()
            .map(|(key, value)| format!("<key>{key}</key><string>{value}</string>"))
            .collect();
        let plist = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict>{entries}\
             <key>LSUIElement</key><true/></dict></plist>"
        );
        fs::write(contents.join("Info.plist"), plist).unwrap();
        let program_file = contents.join("MacOS/new");
        fs::write(&program_file, program()).unwrap();
        fs::set_permissions(&program_file, fs::Permissions::from_mode(0o755)).unwrap();
        place.set("kind", kind);
        place.set("version", NEW);
        place.set("at", "0");
        place.set("socket", place.socket().to_str().unwrap());
        place
    }

    fn app(&self) -> PathBuf {
        self.folder.join("New.app")
    }

    fn socket(&self) -> PathBuf {
        self.folder.join("ctl.sock")
    }

    fn file(&self, name: &str) -> PathBuf {
        self.app().join("Contents/Resources").join(name)
    }

    fn set(&self, name: &str, value: &str) {
        fs::write(self.file(name), value).unwrap();
    }

    fn passage(&self) -> Passage<Former> {
        self.passage_with(Former {
            listener: Some(former(&self.socket())),
            socket: self.socket(),
            events: self.events.clone(),
        })
    }

    fn passage_with<H: Host>(&self, host: H) -> Passage<H> {
        let events = self.events.clone();
        let log = move |line: String| events.lock().unwrap().push((Instant::now(), line));
        let mut passage = Passage::new(self.app(), self.socket(), host, Box::new(log));
        passage.expect(Version::parse(NEW).unwrap());
        passage
    }

    fn names(&self) -> Vec<String> {
        let events = self.events.lock().unwrap();
        let names = events.iter().map(|(_, name)| name);
        names
            .map(|name| name.trim_start_matches("vpnt: update: step=").to_owned())
            .collect()
    }

    /// The time of each event, for the report.
    fn print(&self, name: &str, started: Instant) {
        let names = self.names();
        for ((at, _), event) in self.events.lock().unwrap().iter().zip(names) {
            let after = at.saturating_duration_since(started).as_millis();
            println!("{name}: {after:>6} ms {event}");
        }
    }

    fn pid(&self) -> Option<i32> {
        fs::read_to_string(self.file("pid")).ok()?.parse().ok()
    }

    fn runs(&self) -> bool {
        // SAFETY: the signal zero only asks whether the process exists.
        self.pid()
            .is_some_and(|pid| unsafe { libc::kill(pid, 0) } == 0)
    }

    fn answers(&self) -> Found {
        running_version(&self.socket(), SECOND * 5, |_| true)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        // An app is never taken away while macOS may still be opening it: a
        // test that failed waits for the program to say its number.
        let until = Instant::now() + SECOND * 10;
        while std::thread::panicking() && self.pid().is_none() && Instant::now() < until {
            std::thread::sleep(SECOND / 50);
        }
        // The program of this folder, when a test left it running.
        if let Some(pid) = self.pid().filter(|_| self.runs()) {
            let output = Command::new("/bin/ps")
                .args(["-o", "comm=", "-p", &pid.to_string()])
                .output();
            let path = output.map(|output| String::from_utf8_lossy(&output.stdout).into_owned());
            if path.is_ok_and(|path| path.contains(self.folder.to_str().unwrap())) {
                // SAFETY: the process was just seen to be the one of this test.
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
        }
        while self.runs() && Instant::now() < until {
            std::thread::sleep(SECOND / 50);
        }
        if self.runs() {
            eprintln!("left behind: {}", self.folder.display());
            return;
        }
        const REGISTER: &str = "/System/Library/Frameworks/CoreServices.framework/Frameworks/\
            LaunchServices.framework/Support/lsregister";
        let _ = Command::new(REGISTER).arg("-u").arg(self.app()).output();
        let _ = fs::remove_dir_all(&self.folder);
    }
}

/// The control socket of an app with `version`, in this process.
fn socket_of(path: &Path, version: &'static str) -> Listener {
    Listener::spawn(path, move |pending: Pending| {
        let id = pending.id;
        let reply = format!(r#"{{"id":"{id}","snapshot":{{"version":"{version}"}}}}"#);
        let _ = pending.reply.send(reply);
    })
    .unwrap()
}

fn former(path: &Path) -> Listener {
    socket_of(path, FORMER)
}

/// The main loop of the former app.
struct Former {
    listener: Option<Listener>,
    socket: PathBuf,
    events: Events,
}

impl Host for Former {
    fn give_way(&mut self) -> bool {
        self.listener = None;
        let event = (Instant::now(), "(host gives way)".into());
        self.events.lock().unwrap().push(event);
        true
    }
    fn come_back(&mut self) {
        let event = (Instant::now(), "(host comes back)".into());
        self.events.lock().unwrap().push(event);
        self.listener = Some(former(&self.socket));
    }
}

/// The former app is back, and nothing else runs.
fn assert_back(place: &Place, reason: &str) {
    let names = place.names();
    assert_eq!(names[..2], ["(host gives way)", "gave_way"]);
    let last = format!("did_not_open reason={reason}");
    assert_eq!(names[names.len() - 2..], ["(host comes back)", &last]);
    assert!(!place.runs(), "the new app still runs");
    assert_eq!(place.answers(), Found::Version(FORMER.into()));
}

#[test]
fn hand_over_ends_when_the_new_app_answers_and_leaves_its_socket_alone() {
    let place = Place::new("serves");
    let mut passage = place.passage();
    let started = Instant::now();
    assert_eq!(passage.run(), Opened::Up);
    place.print("up", started);
    assert_eq!(
        place.names(),
        ["(host gives way)", "gave_way", "opened", "up"]
    );
    // The former app leaves.
    drop(passage);
    assert!(place.runs());
    assert_eq!(place.answers(), Found::Version(NEW.into()));
    assert!(!place.file("asked").exists());
}

fn comes_back_soon(place: &Place, passage: &mut Passage<Former>, reasons: &[&str]) {
    let started = Instant::now();
    assert_eq!(passage.run(), Opened::DidNotOpen);
    place.print(reasons[0], started);
    assert!(started.elapsed() < SECOND * 15, "it did not wait for more");
    let names = place.names();
    let reason = names.last().unwrap().rsplit('=').next().unwrap();
    assert!(reasons.contains(&reason), "{reason}");
    assert_back(place, reason);
}

#[test]
fn hand_over_comes_back_when_the_new_app_does_not_start() {
    // The answer of macOS is a stand-in: opening an app that is not complete
    // can show an alert on the screen of whoever runs the tests.
    let place = Place::new("ends");
    let mut passage = place.passage();
    passage.open = |_, _| Err("refused");
    comes_back_soon(&place, &mut passage, &["refused"]);
    assert_eq!(place.pid(), None);
}

#[test]
fn hand_over_comes_back_when_the_new_app_ends_at_once() {
    // macOS may see the end of the process before it gives the process.
    let place = Place::new("ends");
    let mut passage = place.passage();
    comes_back_soon(&place, &mut passage, &["ended", "refused"]);
}

/// A process that is ending still holds what it had, its socket too. A child
/// that nobody waited for stays in that state.
#[test]
fn hand_over_takes_a_process_that_is_ending_for_running() {
    let mut child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
    let pid = child.id() as i32;
    let then = launched::born(pid);
    assert!(then.is_some());
    child.kill().unwrap();
    let until = Instant::now() + SECOND * 5;
    while launched::born(pid).is_some() {
        assert!(Instant::now() < until);
        std::thread::sleep(SECOND / 100);
    }
    assert!(launched::is_same_process(pid, then));
    child.wait().unwrap();
    assert!(!launched::is_same_process(pid, then));
    // Nor is a process that has the number and began at another time.
    let other = std::process::id() as i32;
    assert!(launched::is_same_process(other, launched::born(other)));
    assert!(!launched::is_same_process(other, then));
    // The number of an app that ended before macOS gave it.
    for none in [-1, 0] {
        assert!(!launched::is_same_process(none, launched::born(none)));
    }
}

#[test]
fn hand_over_refuses_another_version_and_ends_that_app() {
    let place = Place::new("serves");
    place.set("version", "0.5.9");
    let mut passage = place.passage();
    let started = Instant::now();
    assert_eq!(passage.run(), Opened::DidNotOpen);
    place.print("another version", started);
    assert_back(&place, "another_version");
    assert!(place.file("asked").exists(), "asked before anything else");
}

/// The cases that take the whole limit, all at once.
#[test]
fn hand_over_waits_twenty_seconds_for_the_process_it_opened() {
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let place = Place::new("serves");
            let mut passage = place.passage();
            let at = milliseconds() + 19_000;
            place.set("at", &at.to_string());
            let started = Instant::now();
            assert_eq!(passage.run(), Opened::Up);
            place.print("after 19 s", started);
            // By the clock that the app reads: writing `at` takes time too.
            assert!(milliseconds() >= at);
        });
        scope.spawn(|| {
            let place = Place::new("silent");
            let mut passage = place.passage();
            let started = Instant::now();
            assert_eq!(passage.run(), Opened::DidNotOpen);
            place.print("silent", started);
            assert!(started.elapsed() >= SECOND * 20);
            assert!(started.elapsed() < SECOND * 28);
            assert_back(&place, "silent");
        });
        scope.spawn(|| {
            // It does not obey, so it is forced 3 s later.
            let place = Place::new("stubborn");
            let mut passage = place.passage();
            let started = Instant::now();
            assert_eq!(passage.run(), Opened::DidNotOpen);
            place.print("stubborn", started);
            assert!(place.file("asked").exists());
            assert!(started.elapsed() >= SECOND * 23);
            assert!(started.elapsed() < SECOND * 30);
            assert_back(&place, "silent");
        });
        scope.spawn(|| {
            // Someone else has the socket, with the right version.
            let place = Place::new("silent");
            let host = Taken {
                stranger: None,
                socket: place.socket(),
            };
            let mut passage = place.passage_with(host);
            let started = Instant::now();
            assert_eq!(passage.run(), Opened::DidNotOpen);
            place.print("another process", started);
            let names = place.names();
            assert_eq!(names.last().unwrap(), "did_not_open reason=another_process");
            assert!(!place.runs());
            assert_eq!(place.answers(), Found::Version(NEW.into()), "it stays");
        });
    });
}

/// When the former app gives way, a stranger takes the socket.
struct Taken {
    stranger: Option<Listener>,
    socket: PathBuf,
}
impl Host for Taken {
    fn give_way(&mut self) -> bool {
        self.stranger = Some(socket_of(&self.socket, NEW));
        true
    }
    fn come_back(&mut self) {}
}

#[test]
fn hand_over_opens_nothing_without_the_answer_of_the_main_loop() {
    // The event loop is gone.
    let place = Place::new("serves");
    let mut passage = place.passage_with(MainLoop(|_| false));
    assert_eq!(passage.run(), Opened::DidNotOpen);
    assert_eq!(place.names(), ["did_not_open reason=host"]);
    assert_eq!(place.pid(), None);

    // It takes the requests and does not answer in time.
    let place = Place::new("serves");
    let (send, requests) = mpsc::channel();
    let mut passage = place.passage_with(MainLoop(move |request| send.send(request).is_ok()));
    let started = Instant::now();
    assert_eq!(passage.run(), Opened::DidNotOpen);
    assert!(started.elapsed() >= SECOND * 5);
    assert!(started.elapsed() < SECOND * 14);
    assert_eq!(place.names(), ["did_not_open reason=host"]);
    assert_eq!(place.pid(), None);
    // When it gets to them, the socket comes back to it, and then the request
    // that undoes everything.
    let Request::GiveWay(answer) = requests.recv().unwrap() else {
        panic!("the first request");
    };
    let returned = answer.send(Some(former(&place.socket()))).unwrap_err();
    assert!(returned.0.is_some());
    assert_eq!(place.answers(), Found::Version(FORMER.into()));
    assert!(matches!(requests.recv().unwrap(), Request::ComeBack(_)));
}

#[test]
fn hand_over_stops_the_socket_away_from_the_main_loop() {
    let place = Place::new("serves");
    let (send, requests) = mpsc::channel();
    let (answered, answers) = mpsc::channel();
    let socket = place.socket();
    let main_loop = std::thread::spawn(move || {
        let Request::GiveWay(answer) = requests.recv().unwrap() else {
            panic!("the first request");
        };
        let mut listener = Some(former(&socket));
        // A peer that says nothing holds the end of the listener for a while.
        let _peer = std::os::unix::net::UnixStream::connect(&socket).unwrap();
        std::thread::sleep(SECOND / 5);
        let started = Instant::now();
        answer.send(listener.take()).unwrap();
        answered.send(started.elapsed()).unwrap();
        // Up: no other request comes.
        assert!(requests.recv().is_err());
    });
    let mut passage = place.passage_with(MainLoop(move |request| send.send(request).is_ok()));
    assert_eq!(passage.run(), Opened::Up);
    drop(passage);
    assert!(answers.recv().unwrap() < SECOND / 2);
    main_loop.join().unwrap();
}

#[test]
fn hand_over_opens_a_new_instance_without_taking_the_focus() {
    let configuration = launched::configuration();
    assert!(!configuration.activates());
    assert!(configuration.createsNewApplicationInstance());
    // No alert of macOS on the screen of the person.
    assert!(!configuration.promptsUserIfNeeded());
}

#[test]
fn hand_over_never_opens_without_a_version_to_expect() {
    let place = Place::new("serves");
    let mut passage = place.passage();
    passage.to = None;
    assert_eq!(passage.run(), Opened::DidNotOpen);
    assert_eq!(place.names(), ["did_not_open reason=version"]);
    assert_eq!(place.answers(), Found::Version(FORMER.into()));
}

#[test]
fn hand_over_ends_only_the_process_it_opened() {
    let place = Place::new("silent");
    let new = launched::open(&place.app(), Instant::now() + SECOND * 20).unwrap();
    // The same app opened by the person: another process.
    let other = launched::open(&place.app(), Instant::now() + SECOND * 20).unwrap();
    assert!(new.is_running() && other.is_running());
    assert!(new.end());
    assert!(!new.is_running());
    assert!(other.is_running());
    // The number of a process that ended belongs to someone else now.
    let reused = new.with_number_of(&other);
    assert!(!reused.is_running());
    assert!(reused.end(), "it is already gone");
    assert!(other.is_running());
    assert!(other.end());
}

#[test]
fn hand_over_ends_a_process_that_comes_too_late() {
    let place = Place::new("silent");
    assert_eq!(
        launched::open(&place.app(), Instant::now()).err(),
        Some("not_opened")
    );
    let until = Instant::now() + SECOND * 20;
    while !place.file("asked").exists() || place.runs() {
        assert!(Instant::now() < until, "pid {:?}", place.pid());
        std::thread::sleep(SECOND / 50);
    }
}

#[test]
fn hand_over_tests_leave_no_app_in_the_list_of_macos() {
    use objc2_app_kit::NSWorkspace;
    use objc2_foundation::NSString;
    let find = |identifier: &str| {
        let identifier = NSString::from_str(identifier);
        NSWorkspace::sharedWorkspace().URLForApplicationWithBundleIdentifier(&identifier)
    };
    let place = Place::new("ends");
    let _ = place.passage().run();
    let (identifier, folder) = (place.identifier.clone(), place.folder.clone());
    drop(place);
    let until = Instant::now() + SECOND * 10;
    while find(&identifier).is_some() {
        assert!(Instant::now() < until);
        std::thread::sleep(SECOND / 10);
    }
    assert!(!folder.exists());
}
