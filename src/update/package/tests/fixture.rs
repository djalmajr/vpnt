use super::super::{Installer, Signature};
use crate::{
    test_support::write_script,
    update::{Package, Version, release::parse_release},
};
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tiny_http::{Response, ResponseBox, Server};

pub const OLD: &str = "1.0.0";
pub const NEW: &str = "9.8.7";
pub const NEXT: &str = "9.8.8";

/// Runs a tool of the system and gives what it printed.
pub fn tool(program: &str, arguments: &[&str]) -> String {
    let output = Command::new(program).args(arguments).output().unwrap();
    assert!(
        output.status.success(),
        "{program} {arguments:?} {output:?}"
    );
    String::from_utf8(output.stdout).unwrap()
}

pub fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

/// A folder of its own. When it goes, no image inside it may be attached.
pub struct Folder(pub PathBuf);

impl Folder {
    pub fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let name = format!(
            "vpnt-package-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let path = fs::canonicalize(std::env::temp_dir()).unwrap().join(name);
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// The images attached from this folder, as hdiutil lists them. One answer
    /// can lack an image while hdiutil works for another program, so it takes
    /// two equal ones.
    pub fn attached(&self) -> Vec<String> {
        let mut images = self.images();
        loop {
            std::thread::sleep(Duration::from_millis(100));
            let again = self.images();
            if again == images {
                return images.into_iter().map(|(path, _)| path).collect();
            }
            images = again;
        }
    }

    /// The same, each with its device.
    fn images(&self) -> Vec<(String, String)> {
        let inside = format!("{}/", text(&self.0));
        let list = tool("/usr/bin/hdiutil", &["info"]);
        let mut images = Vec::new();
        let mut path = None;
        for line in list.lines() {
            if line.starts_with("image-path") {
                let found = line.split_once(':').unwrap().1.trim();
                path = found.starts_with(&inside).then(|| found.to_owned());
            } else if line.starts_with("/dev/") {
                // The first device is the whole image.
                let device = line.split_whitespace().next().unwrap();
                images.extend(path.take().map(|path| (path, device.to_owned())));
            }
        }
        images
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let left = self.images();
        for (_, device) in &left {
            let _ = Command::new("/usr/bin/hdiutil")
                .args(["detach", "-force", device])
                .output();
        }
        let _ = Command::new("/bin/chmod")
            .args(["-R", "u+w"])
            .arg(&self.0)
            .status();
        let _ = fs::remove_dir_all(&self.0);
        if !std::thread::panicking() {
            assert!(left.is_empty(), "still attached: {left:?}");
        }
    }
}

pub fn plist(entries: &[(&str, &str)]) -> String {
    let entries: String = entries
        .iter()
        .map(|(key, value)| format!("<key>{key}</key><string>{value}</string>"))
        .collect();
    format!("<?xml version=\"1.0\"?><plist version=\"1.0\"><dict>{entries}</dict></plist>")
}

/// An app with our identifier whose files name its version.
pub fn make_app(app: &Path, version: &str) {
    fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
    fs::create_dir_all(app.join("Contents/Resources/Component")).unwrap();
    let info = plist(&[
        ("CFBundleIdentifier", crate::identifiers::APP),
        ("CFBundleShortVersionString", version),
        ("LSMinimumSystemVersion", "10.15"),
    ]);
    fs::write(app.join("Contents/Info.plist"), info).unwrap();
    let executable = app.join("Contents/MacOS/vpnt");
    fs::write(&executable, format!("executable of {version}")).unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
    let part = app.join("Contents/Resources/Component/component.pkg");
    fs::write(part, version.repeat(50_000)).unwrap();
    symlink("Component", app.join("Contents/Resources/Current")).unwrap();
}

pub type Tree = BTreeMap<PathBuf, (u32, Vec<u8>)>;

/// Everything in a folder: the mode and the bytes, or the target of a link.
pub fn tree(folder: &Path) -> Tree {
    fn walk(root: &Path, folder: &Path, found: &mut Tree) {
        for entry in fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            let metadata = fs::symlink_metadata(&path).unwrap();
            let bytes = if metadata.is_dir() {
                walk(root, &path, found);
                Vec::new()
            } else if metadata.is_symlink() {
                text(&fs::read_link(&path).unwrap()).into()
            } else {
                fs::read(&path).unwrap()
            };
            let name = path.strip_prefix(root).unwrap().to_owned();
            found.insert(name, (metadata.permissions().mode(), bytes));
        }
    }
    let mut found = BTreeMap::new();
    walk(folder, folder, &mut found);
    found
}

/// The version of a whole app: every file is the one [`make_app`] writes.
pub fn whole(app: &Path) -> &'static str {
    static TREES: OnceLock<[(&str, Tree); 3]> = OnceLock::new();
    let trees = TREES.get_or_init(|| {
        [OLD, NEW, NEXT].map(|version| {
            let folder = Folder::new();
            make_app(&folder.path("whole.app"), version);
            (version, tree(&folder.path("whole.app")))
        })
    });
    let found = tree(app);
    trees
        .iter()
        .find(|(_, tree)| *tree == found)
        .unwrap_or_else(|| panic!("no whole app in {}", app.display()))
        .0
}

/// A compressed image with what `fill` puts in it.
pub fn make_image(fill: impl Fn(&Path)) -> Vec<u8> {
    let folder = Folder::new();
    let content = folder.path("content");
    fs::create_dir(&content).unwrap();
    symlink("/Applications", content.join("Applications")).unwrap();
    fill(&content);
    let image = folder.path("image.dmg");
    tool(
        "/usr/bin/hdiutil",
        &[
            "create",
            "-quiet",
            "-volname",
            "VPN Tray",
            "-srcfolder",
            text(&content),
            // Twice as fast to create as the default one.
            "-fs",
            "HFS+",
            "-format",
            "UDZO",
            text(&image),
        ],
    );
    fs::read(image).unwrap()
}

pub fn new_image() -> &'static [u8] {
    static IMAGE: OnceLock<Vec<u8>> = OnceLock::new();
    IMAGE.get_or_init(|| make_image(|content| make_app(&content.join("VPN Tray.app"), NEW)))
}

pub fn next_image() -> &'static [u8] {
    static IMAGE: OnceLock<Vec<u8>> = OnceLock::new();
    IMAGE.get_or_init(|| make_image(|content| make_app(&content.join("VPN Tray.app"), NEXT)))
}

/// Attaches `image` on `mount`, which is created.
pub fn attach(image: &Path, mount: &Path) {
    fs::create_dir(mount).unwrap();
    let place = ["-readonly", "-nobrowse", "-mountpoint", text(mount)];
    let attach = [&["attach"], &place[..], &[text(image)]].concat();
    tool("/usr/bin/hdiutil", &attach);
}

/// A stand-in for hdiutil that opens any file as an image with the new app: it
/// copies a ready folder. It remembers one image, in the file `state`.
pub fn quick_hdiutil(folder: &Folder) -> PathBuf {
    make_app(&folder.path("volume/VPN Tray.app"), NEW);
    let program = folder.path("hdiutil");
    let script = r#"#!/bin/sh
D=${0%/*}
case $1 in
attach)
  [ ! -f "$D/state" ] && /usr/bin/ditto "$D/volume" "$6" &&
    printf '%s\n%s\n' "$6" "$7" > "$D/state";;
info)
  printf '<plist version="1.0"><dict><key>images</key><array>'
  if [ -f "$D/state" ]; then
    { read -r M; read -r F; } < "$D/state"
    printf '<dict><key>image-path</key><string>%s</string>' "$F"
    printf '<key>system-entities</key><array><dict>'
    printf '<key>mount-point</key><string>%s</string></dict></array></dict>' "$M"
  fi
  printf '</array></dict></plist>';;
detach) /bin/rm -r "$3"/* && /bin/rm "$D/state";;
*) exit 1;;
esac
"#;
    write_script(&program, script);
    program
}

/// The package as the release announces it.
pub fn package_of(version: &str, bytes: &[u8]) -> Package {
    let folder = Folder::new();
    fs::write(folder.path("bytes"), bytes).unwrap();
    let digest = tool(
        "/usr/bin/shasum",
        &["-a", "256", text(&folder.path("bytes"))],
    );
    let answer = serde_json::json!({
        "tag_name": format!("v{version}"), "draft": false, "prerelease": false,
        "assets": [{
            "name": format!("VPN-Tray-v{version}.dmg"),
            "size": bytes.len(),
            "digest": format!("sha256:{}", digest.split(' ').next().unwrap()),
        }],
    });
    let release = parse_release(answer.to_string().as_bytes()).unwrap();
    release.package.unwrap()
}

/// A local server that remembers the paths it was asked for.
pub struct Site {
    server: Arc<Server>,
    asked: Arc<Mutex<Vec<String>>>,
}

impl Site {
    pub fn new(answer: impl Fn(&str) -> ResponseBox + Send + 'static) -> Self {
        let server = Arc::new(Server::http("127.0.0.1:0").unwrap());
        let asked = Arc::new(Mutex::new(Vec::new()));
        let (site, log) = (server.clone(), asked.clone());
        std::thread::spawn(move || {
            for request in site.incoming_requests() {
                log.lock().unwrap().push(request.url().to_owned());
                let response = answer(request.url());
                // The client may leave in the middle of the body.
                let _ = request.respond(response);
            }
        });
        Self { server, asked }
    }

    pub fn bytes(bytes: &'static [u8]) -> Self {
        Self::new(move |_| Response::from_data(bytes).boxed())
    }

    pub fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }

    pub fn feed(&self) -> String {
        let port = self.server.server_addr().to_ip().unwrap().port();
        format!("http://127.0.0.1:{port}/latest")
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        self.server.unblock();
    }
}

/// Bytes without end, one block per `pause`.
pub struct Endless(pub Duration);

impl Read for Endless {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        std::thread::sleep(self.0);
        buffer.fill(b' ');
        Ok(buffer.len())
    }
}

type Answer = Box<dyn FnMut(&str, &Path) -> bool + Send>;

/// The stand-in for the system: it writes down each question, and `answer`
/// may also act in the middle of the work.
pub struct Fake {
    pub team: bool,
    pub asked: Mutex<Vec<String>>,
    pub answer: Mutex<Answer>,
}

impl Fake {
    pub fn new(answer: impl FnMut(&str, &Path) -> bool + Send + 'static) -> Arc<Self> {
        Arc::new(Self {
            team: true,
            asked: Mutex::default(),
            answer: Mutex::new(Box::new(answer)),
        })
    }

    fn ask(&self, kind: &str, path: &Path) -> bool {
        // The app is in the image, or in the hidden folder.
        let place = path.parent().unwrap().file_name().unwrap();
        let question = match kind {
            "app" if place == "mount" => "app in the image",
            "app" => "copy",
            kind => kind,
        };
        self.asked.lock().unwrap().push(question.to_owned());
        (self.answer.lock().unwrap())(question, path)
    }

    pub fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

impl Signature for Fake {
    fn has_team(&self) -> bool {
        self.team
    }

    fn image(&self, file: &Path) -> bool {
        self.ask("image", file)
    }

    fn app(&self, app: &Path) -> bool {
        self.ask("app", app)
    }
}

/// The old app in a folder like `/Applications`, under a name the user chose.
pub struct Desk {
    pub folder: Folder,
    pub signature: Arc<Fake>,
    pub installer: Installer,
}

impl Desk {
    pub fn new(site: &Site, signature: Arc<Fake>) -> Self {
        let folder = Folder::new();
        fs::create_dir(folder.path("Caches")).unwrap();
        make_app(&folder.path("Apps/My VPN.app"), OLD);
        let installer = installer(&folder, site, signature.clone());
        Self {
            folder,
            signature,
            installer,
        }
    }

    pub fn app(&self) -> PathBuf {
        self.folder.path("Apps/My VPN.app")
    }

    pub fn hidden(&self) -> PathBuf {
        let name = format!("Apps/.{}.update", crate::identifiers::APP);
        self.folder.path(&name)
    }

    pub fn cache(&self) -> PathBuf {
        let name = format!("Caches/{}/update", crate::identifiers::APP);
        self.folder.path(&name)
    }

    /// The names in the folder of the downloads.
    pub fn cached(&self) -> Vec<String> {
        let entries = fs::read_dir(self.cache()).into_iter().flatten();
        let mut names: Vec<_> = entries
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// The old app is whole, nothing stands beside it and nothing is attached.
    pub fn assert_untouched(&self) {
        assert_eq!(whole(&self.app()), OLD);
        assert!(!self.hidden().exists());
        assert_eq!(self.folder.attached(), [""; 0]);
    }
}

pub fn installer(folder: &Folder, site: &Site, signature: Arc<dyn Signature>) -> Installer {
    let app = folder.path("Apps/My VPN.app");
    // Asked in another way than the product does.
    let user = fs::metadata(&folder.0).unwrap().uid();
    let running = Version::parse(OLD).unwrap();
    let caches = folder.path("Caches");
    let mut installer = Installer::at(&app, &caches, user, running, signature).unwrap();
    installer.source.address = super::super::download::downloads(Some(&site.feed()));
    installer
}
