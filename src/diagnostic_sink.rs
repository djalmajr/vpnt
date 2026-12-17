use std::{
    io::Write,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc::{Receiver, SyncSender, TrySendError, sync_channel},
    },
    thread,
};

const CAPACITY: usize = 64;
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) static BROKER: StderrSink = StderrSink::new("vpnt");
pub(crate) static ENGINE: StderrSink = StderrSink::new("vpnt-helper");

pub(crate) trait Sink: Send {
    fn record(&mut self, line: String);
}

pub(crate) struct StderrSink {
    label: &'static str,
    queue: Mutex<Queue>,
    dropped: AtomicUsize,
}

enum Queue {
    Pending,
    Active(SyncSender<Line>),
    Disabled,
}

struct Line {
    text: String,
    dropped: usize,
}

impl StderrSink {
    pub(crate) const fn new(label: &'static str) -> Self {
        Self {
            label,
            queue: Mutex::new(Queue::Pending),
            dropped: AtomicUsize::new(0),
        }
    }

    /// Create the queue and its writer during startup, before handling requests.
    /// Serialize preparation with producers without waiting for the writer.
    /// A spawn failure disables the sink.
    pub(crate) fn prepare<W: Write + Send + 'static>(
        &self,
        writer: impl FnOnce() -> W + Send + 'static,
    ) {
        let Ok(mut queue) = self.queue.lock() else {
            return;
        };
        if matches!(*queue, Queue::Pending) {
            let (sender, receiver) = sync_channel(CAPACITY);
            let label = self.label;
            *queue = if thread::Builder::new()
                .name("vpnt-diagnostics".into())
                .spawn(move || drain(receiver, writer(), label))
                .is_ok()
            {
                Queue::Active(sender)
            } else {
                Queue::Disabled
            };
        }
    }

    /// True once startup has settled the queue: either the writer thread
    /// is draining (`Active`) or spawning it failed (`Disabled`). A later
    /// `prepare` is a no-op in both states, so callers must not perform
    /// per-preparation side effects (file rotation, reopening) when this
    /// holds — the live writer still owns the original destination.
    #[cfg(any(target_os = "macos", target_os = "linux", test))]
    pub(crate) fn is_prepared(&self) -> bool {
        matches!(
            *self.queue.lock().unwrap_or_else(|error| error.into_inner()),
            Queue::Active(_) | Queue::Disabled
        )
    }

    /// Offers one line to the prepared sink. Never blocks the caller and
    /// never creates anything: no queue allocation, no thread spawn, no join.
    /// A line that cannot be admitted is lost; when a prepare is still
    /// possible the loss is counted so a later admitted line reports it.
    fn record_line(&self, text: String) {
        let Ok(mut queue) = self.queue.try_lock() else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if let Queue::Active(sender) = &*queue {
            // Attach the count to the next admitted line, behind older entries.
            let dropped = self.dropped.swap(0, Ordering::Relaxed);
            let line = Line { text, dropped };
            match sender.try_send(line) {
                Ok(()) => {}
                Err(TrySendError::Full(line)) => {
                    self.dropped.fetch_add(line.dropped + 1, Ordering::Relaxed);
                }
                Err(TrySendError::Disconnected(_)) => *queue = Queue::Disabled,
            }
        } else if matches!(*queue, Queue::Pending) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl Sink for &StderrSink {
    fn record(&mut self, line: String) {
        self.record_line(line);
    }
}

fn drain(input: Receiver<Line>, mut writer: impl Write, label: &str) {
    for mut line in input {
        if line.dropped != 0 {
            let _ = writer
                .write_all(format!("{label}: diagnostics: dropped={}\n", line.dropped).as_bytes());
        }
        line.text.push('\n');
        let _ = writer.write_all(line.text.as_bytes());
    }
}

#[cfg(test)]
pub(crate) struct Memory<W>(pub W);

#[cfg(test)]
impl<W: Write + Send> Sink for Memory<W> {
    fn record(&mut self, line: String) {
        writeln!(self.0, "{line}").unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::sync::Arc;

    /// Holds the queue lock while a producer tries to record and a prepare
    /// waits: the producer must return and count the miss, the prepare must
    /// complete after the lock is released, and the queue must go Active.
    /// The writer is an inert sink: nothing here reads the written line.
    #[test]
    fn prepare_waits_for_a_held_lock_and_keeps_the_producer_nonblocking() {
        const DEADLINE: Duration = Duration::from_secs(3);
        let sink = Arc::new(StderrSink::new("vpnt-helper"));
        let guard = sink.queue.lock().unwrap();
        let (starting, started) = mpsc::channel();
        let (prepared, preparation) = mpsc::channel();
        let prepare = thread::spawn({
            let sink = Arc::clone(&sink);
            move || {
                starting.send(()).unwrap();
                sink.prepare(io::sink);
                let _ = prepared.send(());
            }
        });
        started.recv_timeout(DEADLINE).unwrap();
        let (done, completion) = mpsc::channel();
        let producer = thread::spawn({
            let sink = Arc::clone(&sink);
            move || {
                sink.record_line("event".into());
                let _ = done.send(());
            }
        });
        let result = completion.recv_timeout(DEADLINE);
        let while_locked = preparation.recv_timeout(Duration::from_millis(250));
        drop(guard);
        assert!(
            result.is_ok(),
            "producer blocked while the queue lock was held"
        );
        producer.join().unwrap();
        assert_eq!(sink.dropped.load(Ordering::Relaxed), 1);
        assert!(
            matches!(while_locked, Err(RecvTimeoutError::Timeout)),
            "prepare returned while the queue lock was held"
        );
        preparation.recv_timeout(DEADLINE).unwrap();
        prepare.join().unwrap();
        assert!(
            sink.is_prepared(),
            "queue must be active once the lock is released"
        );
    }
    use std::{
        sync::mpsc::{self, RecvTimeoutError, Sender},
        time::Duration,
    };

    struct BlockedWriter {
        entered: Option<Sender<()>>,
        release: Receiver<()>,
        output: Sender<Vec<u8>>,
    }

    impl Write for BlockedWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if let Some(entered) = self.entered.take() {
                let _ = entered.send(());
                if self.release.recv().is_err() {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
            }
            self.output
                .send(bytes.to_vec())
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn is_prepared_is_false_only_while_pending() {
        let sink = StderrSink::new("vpnt-helper");
        assert!(!sink.is_prepared(), "a fresh sink is not prepared");
        sink.prepare(io::sink);
        assert!(sink.is_prepared(), "an active sink is prepared");
        drop(sink);
        // A disabled sink (writer spawn failed) is also settled: a later
        // prepare is a no-op there too, so callers must treat it as done.
        let disabled = StderrSink::new("vpnt-helper");
        *disabled.queue.lock().unwrap() = Queue::Disabled;
        assert!(disabled.is_prepared(), "a disabled sink is prepared");
    }

    #[test]
    fn broker_and_engine_diagnostics_bound_blocked_writes_and_report_drops_in_order() {
        const EVENTS: usize = 1000;
        const DEADLINE: Duration = Duration::from_secs(1);
        let sink = StderrSink::new("vpnt-helper");
        let (entered, started) = mpsc::channel();
        let (unblock, release) = mpsc::channel();
        let (output, lines) = mpsc::channel();
        sink.prepare(|| BlockedWriter {
            entered: Some(entered),
            release,
            output,
        });
        sink.record_line("first".into());
        started.recv_timeout(DEADLINE).unwrap();

        let enqueue = |line| {
            sink.record_line(line);
        };
        thread::scope(|scope| {
            let (done, completion) = mpsc::channel();
            let enqueue = &enqueue;
            let producer = scope.spawn(move || {
                for index in 0..EVENTS {
                    enqueue(index.to_string());
                }
                let _ = done.send(());
            });
            let result = completion.recv_timeout(DEADLINE);
            // Release the writer before any assertion, including on the blocking mutant.
            unblock.send(()).unwrap();
            producer.join().unwrap();
            assert_eq!(result, Ok(()), "producer blocked on the diagnostic writer");
        });

        assert_eq!(lines.recv_timeout(DEADLINE).unwrap(), b"first\n");
        for index in 0..CAPACITY {
            assert_eq!(
                lines.recv_timeout(DEADLINE).unwrap(),
                format!("{index}\n").as_bytes()
            );
        }
        sink.record_line("after".into());
        assert_eq!(
            lines.recv_timeout(DEADLINE).unwrap(),
            format!("vpnt-helper: diagnostics: dropped={}\n", EVENTS - CAPACITY).as_bytes()
        );
        assert_eq!(lines.recv_timeout(DEADLINE).unwrap(), b"after\n");
        drop(sink);
        assert_eq!(
            lines.recv_timeout(DEADLINE),
            Err(RecvTimeoutError::Disconnected)
        );
    }

    #[test]
    fn record_before_prepare_does_not_initialize_and_only_the_prepared_event_reaches() {
        const DEADLINE: Duration = Duration::from_secs(1);
        let sink = StderrSink::new("vpnt-helper");
        sink.record_line("before".into());
        assert!(matches!(*sink.queue.lock().unwrap(), Queue::Pending));
        assert_eq!(sink.dropped.load(Ordering::Relaxed), 1);

        let (entered, started) = mpsc::channel();
        let (unblock, release) = mpsc::channel();
        let (output, lines) = mpsc::channel();
        sink.prepare(|| BlockedWriter {
            entered: Some(entered),
            release,
            output,
        });
        // A repeated prepare must not recreate the writer.
        sink.prepare(|| -> BlockedWriter { panic!("a second writer was started") });
        sink.record_line("after".into());
        started.recv_timeout(DEADLINE).unwrap();

        unblock.send(()).unwrap();

        assert_eq!(
            lines.recv_timeout(DEADLINE).unwrap(),
            b"vpnt-helper: diagnostics: dropped=1\n"
        );
        assert_eq!(lines.recv_timeout(DEADLINE).unwrap(), b"after\n");
        drop(sink);
    }
}
