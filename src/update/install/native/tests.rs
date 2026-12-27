//! The record on the disk: whole or absent, at any moment. `write` is what
//! `Native::write_record` calls with the private folder.
use super::{RECORD, write};
use crate::update::{Swap, Version};
use std::{
    fs,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

struct Folder(PathBuf);

impl Folder {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let name = format!(
            "vpnt-record-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().join(name);
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn big_swap(at: u64) -> Swap {
    Swap {
        from: Version::current(),
        to: Version::current().next_patch(),
        process: 1,
        at,
        again: (0..2000).map(|n| format!("vpn-{at}-{n}")).collect(),
        component: false,
    }
}

#[test]
fn a_reader_of_the_record_always_finds_a_whole_one() {
    let folder = Folder::new();
    let record = folder.0.join(RECORD);
    write(&folder.0, &big_swap(0)).unwrap();
    let is_over = Arc::new(AtomicBool::new(false));
    let over = is_over.clone();
    let reader = std::thread::spawn(move || {
        while !over.load(Ordering::Acquire) {
            let text = fs::read(&record).expect("a record at any moment");
            let swap: Swap = serde_json::from_slice(&text).expect("a whole record");
            assert_eq!(swap, big_swap(swap.at));
        }
    });
    for at in 1..=100 {
        write(&folder.0, &big_swap(at)).unwrap();
    }
    is_over.store(true, Ordering::Release);
    reader.join().unwrap();
}

/// The limit on the size of a file belongs to the whole process, so this test
/// runs again in a process of its own.
#[test]
fn a_write_that_fails_in_the_middle_leaves_the_former_record() {
    const ALONE: &str = "VPNT_TEST_RECORD_ALONE";
    if std::env::var_os(ALONE).is_none() {
        let module = module_path!().split_once("::").unwrap().1;
        let name = format!("{module}::a_write_that_fails_in_the_middle_leaves_the_former_record");
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([&name, "--exact", "--nocapture"])
            .env(ALONE, "1")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&output.stdout);
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{text}{errors}");
        assert!(text.contains("1 passed"), "{text}");
        return;
    }
    let folder = Folder::new();
    let record = folder.0.join(RECORD);
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let mut is_written_with_1000_bytes = |swap: &Swap| {
        // SAFETY: this process runs only this test, and `limit` is valid for
        // each call. Without the signal, the write past the limit fails.
        unsafe {
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
            assert_eq!(libc::getrlimit(libc::RLIMIT_FSIZE, &mut limit), 0);
            let small = libc::rlimit {
                rlim_cur: 1000,
                ..limit
            };
            assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &small), 0);
            let found = write(&folder.0, swap).is_ok();
            assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
            found
        }
    };
    // Without a former one there is none.
    assert!(!is_written_with_1000_bytes(&big_swap(1)));
    assert!(!record.exists());
    let small = Swap {
        again: vec!["office".into()],
        ..big_swap(2)
    };
    assert!(is_written_with_1000_bytes(&small));
    assert!(!is_written_with_1000_bytes(&big_swap(3)));
    let left: Swap = serde_json::from_slice(&fs::read(&record).unwrap()).unwrap();
    assert_eq!(left, small);
}
