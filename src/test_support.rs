// Helpers shared by unit tests. The fixture-script writer lives in
// test_support/writer.rs so that the integration-test helper can include it
// without this file's fork-concurrency oracle: the oracle forks continuously
// for its whole run and only needs to run once, here, against the same
// source the integration binaries include.
mod writer;

pub(crate) use writer::{write_script, write_script_with_mode};

#[cfg(test)]
mod oracle_tests {
    use super::write_script;
    use std::{
        fs, io,
        path::PathBuf,
        process::Command,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        thread,
    };

    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct Forkers {
        stop: Arc<AtomicBool>,
        threads: Vec<thread::JoinHandle<()>>,
    }
    impl Drop for Forkers {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            for thread in self.threads.drain(..) {
                let _ = thread.join();
            }
        }
    }

    /// Guards the reason `write_script` exists: a concurrent `fork` must not
    /// inherit a write descriptor that keeps the new script busy at exec time.
    #[test]
    fn write_script_survives_concurrent_forks() {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "vpnt-write-script-oracle-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        // Declared after the directory so the forkers stop before its cleanup.
        let scratch = Scratch(root.clone());
        let stop = Arc::new(AtomicBool::new(false));
        // The guard exists before the first thread: if a later spawn panics,
        // its Drop still stops and joins the threads already started.
        let mut forkers = Forkers {
            stop: stop.clone(),
            threads: Vec::with_capacity(4),
        };
        for _ in 0..4 {
            let stop = Arc::clone(&stop);
            forkers.threads.push(thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let _ = Command::new("/bin/true").status();
                }
            }));
        }

        let mut busy = 0;
        for round in 0..200 {
            let path = scratch.0.join(format!("script-{round}"));
            write_script(&path, "#!/bin/sh\nexit 0\n");
            match Command::new(&path).status() {
                Err(error) if error.kind() == io::ErrorKind::ExecutableFileBusy => busy += 1,
                other => assert!(other.unwrap().success(), "round {round}"),
            }
        }
        assert_eq!(busy, 0, "executions hit ETXTBSY");
        drop(forkers);
        drop(scratch);
    }
}
