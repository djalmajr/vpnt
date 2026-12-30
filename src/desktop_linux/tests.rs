use super::{
    Route, TrayRoutes, backend::Backend, dispatch_reply_to_tray, icon, is_show_panel_request,
    navigation_decision, note_ipc_quit_dialog_closed, note_navigation_for_menu,
    note_reply_for_menu, placement, replace_process, restart_command_args, restart_decision,
    tray_menu,
};
use crate::bridge::{Command, QuitResult, Reply, Request};
use std::{
    collections::HashMap,
    sync::{Arc, mpsc},
    time::{Duration, Instant},
};

#[test]
fn show_panel_request_is_detected_only_in_its_exact_shape() {
    assert!(is_show_panel_request(
        r#"{"id":"ctl-show-1-1","command":{"type":"show_panel"}}"#
    ));
    assert!(!is_show_panel_request(
        r#"{"id":"ctl-1","command":{"type":"get_snapshot"}}"#
    ));
    assert!(!is_show_panel_request(
        r#"{"id":"ctl-show-1-1","command":{"type":"show_panel","extra":1}}"#
    ));
    assert!(!is_show_panel_request("not a request"));
}

#[test]
fn lua_targets_only_valid_lowercase_hex_addresses() {
    let frame = placement::Frame {
        x: -12,
        y: 26,
        height: 300,
    };
    assert_eq!(
        placement::lua_for_frame("0x12ab", &frame).as_deref(),
        Some(concat!(
            "hl.dispatch(hl.dsp.window.float({ action = \"on\", window = \"address:0x12ab\" })); ",
            "hl.dispatch(hl.dsp.window.resize({ x = 320, y = 300, relative = false, window = \"address:0x12ab\" })); ",
            "hl.dispatch(hl.dsp.window.move({ x = -12, y = 26, relative = false, window = \"address:0x12ab\" }))"
        ))
    );
    for invalid in [
        "0x12;os.exit()",
        "12",
        "",
        "0x",
        "0x1A",
        "0x1\"})",
        "0x12\n",
    ] {
        assert!(
            placement::lua_for_frame(invalid, &frame).is_none(),
            "{invalid:?}"
        );
    }
}

#[test]
fn eval_accepts_only_ok_with_whitespace() {
    assert!(placement::eval_response(" \nok \t").is_ok());
    for response in ["", "error: bad", "ok\nerror: bad", "okay"] {
        assert!(placement::eval_response(response).is_err(), "{response:?}");
    }
}

#[test]
fn generation_invalidates_older_open_and_hidden_panel() {
    let generation = placement::Generation::default();
    let first = placement::advance(&generation);
    // Interleave a new opening after the worker's earlier generation check.
    assert!(placement::is_current(&generation, first));
    let second = placement::advance(&generation);
    let mut effects = Vec::new();
    placement::dispatch_if_current(&generation, first, || {
        effects.push("first");
        Ok(())
    })
    .unwrap();
    placement::dispatch_if_current(&generation, second, || {
        effects.push("second");
        Ok(())
    })
    .unwrap();
    assert_eq!(effects, ["second"]);
    assert!(placement::is_current(&generation, second));
    // Hiding between the earlier read and the effect invalidates that opening.
    placement::advance(&generation);
    placement::dispatch_if_current(&generation, second, || {
        effects.push("hidden");
        Ok(())
    })
    .unwrap();
    assert_eq!(effects, ["second"]);
    assert!(!placement::is_current(&generation, first));
    assert!(!placement::is_current(&generation, second));
}

fn exit_reply(id: &str) -> Reply {
    Reply {
        id: id.into(),
        quit: Some(QuitResult::Exit {}),
        ..Reply::default()
    }
}

#[test]
fn only_the_update_exit_reopens_the_app() {
    assert!(restart_decision(&exit_reply(
        crate::desktop_actor::UPDATE_EXIT
    )));
    // A quit the person asked for, by any other id, never reopens.
    assert!(!restart_decision(&exit_reply("quit-1")));
    // An exit mark carried with an error authorizes nothing.
    let mut failed = exit_reply(crate::desktop_actor::UPDATE_EXIT);
    failed.error = Some("backend_unavailable".into());
    assert!(!restart_decision(&failed));
    // A confirm is not an exit.
    assert!(!restart_decision(&Reply {
        id: crate::desktop_actor::UPDATE_EXIT.into(),
        quit: Some(QuitResult::Confirm { targets: vec![] }),
        ..Reply::default()
    }));
}

/// The change is of the whole process, so it happens in one of its own.
#[test]
fn the_reopening_process_gets_no_open_file() {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "--ignored", "--nocapture"])
        .arg("desktop::tests::replaced_with_a_file_left_open")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("new process: closed"), "{text}");
}

#[test]
#[ignore = "run by the_reopening_process_gets_no_open_file"]
fn replaced_with_a_file_left_open() {
    use std::os::fd::AsRawFd;
    let file = std::fs::File::open("/dev/null").unwrap();
    // SAFETY: a copy of a live descriptor, without the mark that closes it.
    let left = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD, 100) };
    assert!(left >= 100);
    let script = format!(
        "if [ -e /proc/$$/fd/{left} ]; then echo new process: open; else echo new process: closed; fi"
    );
    let error = replace_process("/bin/sh", &["-c".to_owned(), script]);
    panic!("{error}");
}

#[test]
fn the_reopening_process_keeps_the_other_arguments_without_show() {
    assert_eq!(
        restart_command_args(&["vpnt".into(), "--demo".into(), "--show".into()]),
        ["/usr/bin/vpnt", "--demo"]
    );
    assert_eq!(restart_command_args(&["vpnt".into()]), ["/usr/bin/vpnt"]);
    assert_eq!(
        restart_command_args(&["vpnt".into(), "--show".into()]),
        ["/usr/bin/vpnt"]
    );
}

#[test]
fn stale_dispatch_is_rejected_when_open_or_hide_interleaves() {
    for reopen in [true, false] {
        let generation = placement::Generation::default();
        let first = placement::advance(&generation);
        let (ready_tx, ready_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        let (effect_tx, effect_rx) = mpsc::channel();
        std::thread::scope(|scope| {
            let generation_ref = &generation;
            let worker_effect_tx = effect_tx.clone();
            let worker = scope.spawn(move || {
                let _ = ready_tx.send(placement::is_current(generation_ref, first));
                let _ = resume_rx.recv_timeout(Duration::from_secs(2));
                placement::dispatch_if_current(generation_ref, first, || {
                    let _ = worker_effect_tx.send("stale");
                    Ok(())
                })
                .unwrap();
            });
            assert!(ready_rx.recv_timeout(Duration::from_secs(2)).unwrap());
            let next = placement::advance(&generation);
            resume_tx.send(()).unwrap();
            worker.join().unwrap();
            if reopen {
                placement::dispatch_if_current(&generation, next, || {
                    let _ = effect_tx.send("current");
                    Ok(())
                })
                .unwrap();
            }
        });
        drop(effect_tx);
        let effects: Vec<_> = effect_rx.into_iter().collect();
        assert_eq!(effects, if reopen { vec!["current"] } else { vec![] });
    }
}

#[test]
fn timeout_kills_and_reaps_the_fake_executable() {
    struct TempRoot(std::path::PathBuf);
    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let path = std::env::temp_dir().join(format!(
        "vpnt-placement-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::create_dir(&path).unwrap();
    let root = TempRoot(path);
    let script = root.0.join("fake hyprctl");
    let pid_file = root.0.join("pid file");
    crate::test_support::write_script(
        &script,
        "#!/bin/sh\nprintf '%s' \"$$\" > \"$1\"\nexec /usr/bin/sleep 5\n",
    );
    let start = Instant::now();
    let result = placement::command_at(&script, &[pid_file.to_str().unwrap()]);
    let elapsed = start.elapsed();
    let pid = std::fs::read_to_string(&pid_file).unwrap();
    let still_exists = std::path::Path::new("/proc").join(pid.trim()).exists();
    assert_eq!(result.unwrap_err(), "hyprctl timed out after 2s");
    assert!(
        elapsed <= Duration::from_millis(2500),
        "elapsed={elapsed:?} script={script:?}"
    );
    assert!(!still_exists, "child PID {pid} still exists after timeout");
}

#[test]
fn generation_advance_does_not_wait_for_retained_dispatch() {
    let generation = Arc::new(placement::Generation::default());
    let first = placement::advance(&generation);
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let worker_generation = Arc::clone(&generation);
    let worker = std::thread::spawn(move || {
        placement::dispatch_if_current(&worker_generation, first, || {
            let _ = entered_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(2));
            Ok(())
        })
        .unwrap();
    });
    let entered = entered_rx.recv_timeout(Duration::from_secs(2));
    let (done_tx, done_rx) = mpsc::channel();
    let advancing_generation = Arc::clone(&generation);
    let advancing = std::thread::spawn(move || {
        let next = placement::advance(&advancing_generation);
        let _ = done_tx.send(next);
    });
    let advanced_before_release = done_rx.recv_timeout(Duration::from_millis(250));
    let _ = release_tx.send(());
    worker.join().unwrap();
    advancing.join().unwrap();
    assert!(entered.is_ok());
    assert_eq!(advanced_before_release.unwrap(), first + 1);
}

#[test]
fn worker_discards_stale_work_and_coalesces_requests() {
    let generation = Arc::new(placement::Generation::default());
    let (input, requests) = mpsc::channel();
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let (processed_tx, processed_rx) = mpsc::channel();
    let (effect_tx, effect_rx) = mpsc::channel();
    let (reply_tx, reply_rx) = mpsc::channel();
    let worker_generation = Arc::clone(&generation);
    let worker = std::thread::spawn(move || {
        placement::worker_loop(
            requests,
            &worker_generation,
            || None,
            |request| {
                let _ = processed_tx.send(request.generation);
                if request.generation == 1 {
                    let _ = entered_tx.send(());
                    let _ = release_rx.recv_timeout(Duration::from_secs(2));
                }
                placement::dispatch_if_current(&worker_generation, request.generation, || {
                    let _ = effect_tx.send(request.generation);
                    Ok(())
                })?;
                Ok(Some(request.requested))
            },
            |generation, height, _, _| {
                let _ = reply_tx.send((generation, height));
            },
        );
    });
    let first = placement::advance(&generation);
    input
        .send(placement::click_request(first, None, 200))
        .unwrap();
    let entered = entered_rx.recv_timeout(Duration::from_secs(2));
    let second = placement::advance(&generation);
    input
        .send(placement::click_request(second, None, 300))
        .unwrap();
    let third = placement::advance(&generation);
    input
        .send(placement::click_request(third, None, 400))
        .unwrap();
    let _ = release_tx.send(());
    drop(input);
    worker.join().unwrap();
    assert!(entered.is_ok());
    assert_eq!(processed_rx.into_iter().collect::<Vec<_>>(), [first, third]);
    assert_eq!(effect_rx.into_iter().collect::<Vec<_>>(), [third]);
    assert_eq!(reply_rx.into_iter().collect::<Vec<_>>(), [(third, 400)]);
}

#[test]
fn applied_height_discards_stale_and_uses_short_monitor() {
    let monitors =
        monitors(r#"[{"x":0,"y":0,"width":1280,"height":600,"scale":1,"reserved":[0,26,0,0]}]"#);
    let frame = placement::frame(placement::Anchor { x: 600.0, y: 10.0 }, &monitors, 720).unwrap();
    assert_eq!(frame.height, 550);
    let generation = placement::Generation::default();
    let current = placement::advance(&generation);
    let (input, requests) = mpsc::channel();
    let (reply_tx, reply_rx) = mpsc::channel();
    input
        .send(placement::click_request(
            current,
            Some(placement::Anchor { x: 600.0, y: 10.0 }),
            720,
        ))
        .unwrap();
    drop(input);
    placement::worker_loop(
        requests,
        &generation,
        || None,
        |request| {
            Ok(
                placement::frame(request.anchor.unwrap(), &monitors, request.requested)
                    .map(|f| f.height),
            )
        },
        |generation, height, _, _| {
            let _ = reply_tx.send((generation, height));
        },
    );
    let (placed, height) = reply_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    assert_eq!((placed, height), (current, 550));
    assert_eq!(placement::applied_height(current + 1, placed, height), None);
    assert_eq!(
        placement::applied_height(current, placed, height),
        Some(550)
    );
}

#[test]
fn show_resize_keeps_the_opening_anchor_after_cursor_moves() {
    use std::cell::Cell;
    let generation = placement::Generation::default();
    let monitors =
        monitors(r#"[{"x":0,"y":0,"width":1920,"height":1080,"scale":1,"reserved":[0,26,0,0]}]"#);
    let pointer = Cell::new(placement::Anchor { x: 100.0, y: 10.0 });
    let captures = Cell::new(0);
    let moves = std::cell::RefCell::new(Vec::new());
    let mut stored_anchor = None;
    let mut opening = 0;
    for height in [360, 500] {
        let current = placement::advance(&generation);
        let (tx, rx) = mpsc::channel();
        let request = if opening == 0 {
            opening = current;
            placement::click_request(current, None, height)
        } else {
            placement::resize_request(current, opening, stored_anchor, height)
        };
        tx.send(request).unwrap();
        drop(tx);
        let (reply_tx, reply_rx) = mpsc::channel();
        placement::worker_loop(
            rx,
            &generation,
            || {
                captures.set(captures.get() + 1);
                Some(pointer.get())
            },
            |request| {
                let frame = placement::frame(request.anchor.unwrap(), &monitors, request.requested)
                    .unwrap();
                moves.borrow_mut().push((frame.x, frame.y));
                Ok(Some(frame.height))
            },
            |generation, height, anchor, _| {
                let _ = reply_tx.send((generation, height, anchor));
            },
        );
        let (placed, height, anchor) = reply_rx.recv().unwrap();
        assert_eq!(
            super::accept_placement(current, placed, height, &mut stored_anchor, anchor),
            Some(height)
        );
        assert_eq!(stored_anchor, Some(placement::Anchor { x: 100.0, y: 10.0 }));
        pointer.set(placement::Anchor { x: 250.0, y: 10.0 });
    }
    assert_eq!(*moves.borrow(), [(8, 26), (8, 26)]);
    assert_eq!(captures.get(), 1);
}

#[test]
fn placed_anchor_ignores_stale_events_and_never_replaces_click_anchor() {
    let first = Some(placement::Anchor { x: 100.0, y: 10.0 });
    let second = Some(placement::Anchor { x: 250.0, y: 10.0 });
    let mut saved = None;
    assert_eq!(super::accept_placement(2, 1, 360, &mut saved, first), None);
    assert_eq!(saved, None);
    assert_eq!(
        super::accept_placement(2, 2, 360, &mut saved, first),
        Some(360)
    );
    assert_eq!(saved, first);
    assert_eq!(
        super::accept_placement(2, 2, 400, &mut saved, second),
        Some(400)
    );
    assert_eq!(saved, first);
    saved = second;
    assert_eq!(super::accept_placement(3, 2, 360, &mut saved, first), None);
    assert_eq!(saved, second);
    assert_eq!(
        super::accept_placement(3, 3, 360, &mut saved, first),
        Some(360)
    );
    assert_eq!(saved, second);
}

#[test]
fn resize_before_first_placed_reuses_capture_but_new_opening_recaptures() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let generation = Arc::new(placement::Generation::default());
    let count = Arc::new(AtomicUsize::new(0));
    let (input, requests) = mpsc::channel();
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let (moves_tx, moves_rx) = mpsc::channel();
    let (reply_tx, reply_rx) = mpsc::channel();
    let worker_gen = Arc::clone(&generation);
    let worker_count = Arc::clone(&count);
    let first = placement::advance(&generation);
    let worker = std::thread::spawn(move || {
        let screens = monitors(
            r#"[{"x":0,"y":0,"width":1920,"height":1080,"scale":1,"reserved":[0,26,0,0]}]"#,
        );
        placement::worker_loop(
            requests,
            &worker_gen,
            || {
                let n = worker_count.fetch_add(1, Ordering::SeqCst);
                Some(placement::Anchor {
                    x: if n == 0 { 100.0 } else { 250.0 },
                    y: 10.0,
                })
            },
            |req| {
                let frame = placement::frame(req.anchor.unwrap(), &screens, req.requested).unwrap();
                if req.generation == first {
                    let _ = entered_tx.send(());
                    let _ = release_rx.recv_timeout(Duration::from_secs(2));
                }
                placement::dispatch_if_current(&worker_gen, req.generation, || {
                    let _ = moves_tx.send((frame.x, frame.y));
                    Ok(())
                })?;
                Ok(Some(frame.height))
            },
            |generation, height, anchor, _| {
                let _ = reply_tx.send((generation, height, anchor));
            },
        );
    });
    input
        .send(placement::click_request(first, None, 360))
        .unwrap();
    let entered = entered_rx.recv_timeout(Duration::from_secs(2));
    let second = placement::advance(&generation);
    input
        .send(placement::resize_request(second, first, None, 500))
        .unwrap();
    let _ = release_tx.send(());
    let resized = reply_rx.recv_timeout(Duration::from_secs(2));
    let third = placement::advance(&generation);
    input
        .send(placement::click_request(third, None, 360))
        .unwrap();
    let reopened = reply_rx.recv_timeout(Duration::from_secs(2));
    drop(input);
    worker.join().unwrap();
    assert!(entered.is_ok());
    assert_eq!(
        resized.unwrap(),
        (second, 500, Some(placement::Anchor { x: 100.0, y: 10.0 }))
    );
    assert_eq!(
        reopened.unwrap(),
        (third, 360, Some(placement::Anchor { x: 250.0, y: 10.0 }))
    );
    assert_eq!(count.load(Ordering::SeqCst), 2);
    assert_eq!(
        moves_rx.into_iter().collect::<Vec<_>>(),
        [(8, 26), (90, 26)]
    );
}

#[test]
fn each_open_request_uses_its_click_anchor() {
    let first = Some(placement::Anchor { x: 100.0, y: 10.0 });
    let second = Some(placement::Anchor { x: 2000.0, y: 20.0 });
    let one = placement::click_request(1, first, 360);
    let two = placement::click_request(2, second, 360);
    assert_eq!(one.anchor, first);
    assert_eq!(two.anchor, second);
    assert_ne!(one.anchor, two.anchor);
    assert_eq!((one.generation, two.generation), (1, 2));
}

#[test]
fn focus_hide_suppresses_only_recent_clicks() {
    let hidden = Instant::now();
    assert!(!super::suppress_click(None, hidden));
    assert!(super::suppress_click(
        Some(hidden),
        hidden + Duration::from_millis(120)
    ));
    assert!(super::suppress_click(
        Some(hidden),
        hidden + Duration::from_millis(400)
    ));
    assert!(!super::suppress_click(
        Some(hidden),
        hidden + Duration::from_millis(401)
    ));
    assert!(!super::suppress_click(
        Some(hidden),
        hidden + Duration::from_secs(2)
    ));
}

fn request(command: Command) -> Request {
    Request {
        id: "test-1".into(),
        command,
        locale: None,
    }
}

fn monitors(json: &str) -> Vec<placement::Monitor> {
    placement::parse_monitors(json).unwrap()
}

#[test]
fn geometry_corners_scaled_and_second_monitor() {
    let m =
        monitors(r#"[{"x":0,"y":0,"width":2560,"height":1440,"scale":1,"reserved":[0,26,0,0]}]"#);
    let right = placement::frame(placement::Anchor { x: 2400.0, y: 10.0 }, &m, 360).unwrap();
    assert_eq!(
        right,
        placement::Frame {
            x: 2232,
            y: 26,
            height: 360
        }
    );
    let left = placement::frame(placement::Anchor { x: 100.0, y: 10.0 }, &m, 360).unwrap();
    assert_eq!(left.x, 8);
    let scaled =
        monitors(r#"[{"x":0,"y":0,"width":2880,"height":1800,"scale":1.5,"reserved":[0,30,0,0]}]"#);
    assert_eq!(
        placement::frame(placement::Anchor { x: 1900.0, y: 5.0 }, &scaled, 900).unwrap(),
        placement::Frame {
            x: 1592,
            y: 30,
            height: 900
        }
    );
    let two = monitors(
        r#"[{"x":0,"y":0,"width":1920,"height":1080,"scale":1,"reserved":[0,26,0,0]},{"x":1920,"y":0,"width":2560,"height":1440,"scale":1,"reserved":[0,26,0,0]}]"#,
    );
    let second = placement::frame(placement::Anchor { x: 2000.0, y: 10.0 }, &two, 360).unwrap();
    assert_eq!(
        second,
        placement::Frame {
            x: 1928,
            y: 26,
            height: 360
        }
    );
    let bottom = placement::frame(
        placement::Anchor {
            x: 3000.0,
            y: 1300.0,
        },
        &two,
        900,
    )
    .unwrap();
    assert_eq!(bottom.y, 540);
    assert_eq!(bottom.height, 900);
}

#[test]
fn an_opening_without_a_click_goes_to_the_bar() {
    let place = |x: f64, y: f64, json: &str| {
        let m = monitors(json);
        let anchor = placement::by_the_bar(placement::Anchor { x, y }, &m);
        let frame = placement::frame(anchor, &m, 480).unwrap();
        (frame.x, frame.y)
    };
    // Scale 1.25: 2048 x 1152 logical pixels.
    let top = r#"[{"x":0,"y":0,"width":2560,"height":1440,"scale":1.25,"reserved":[0,26,0,0]}]"#;
    // The menu leaves the cursor anywhere, also in the lower half.
    assert_eq!(place(1241.0, 756.0, top), (1720, 26));
    assert_eq!(place(100.0, 60.0, top), (1720, 26));
    // On the bar the cursor says where.
    assert_eq!(place(900.0, 25.0, top), (740, 26));

    let bottom = r#"[{"x":0,"y":0,"width":2560,"height":1440,"scale":1.25,"reserved":[0,0,0,30]}]"#;
    assert_eq!(place(900.0, 100.0, bottom), (1720, 642));
    assert_eq!(place(900.0, 1130.0, bottom), (740, 642));

    // The monitor of the cursor, not the first one.
    let two = r#"[{"x":0,"y":0,"width":1920,"height":1080,"scale":1,"reserved":[0,26,0,0]},{"x":1920,"y":200,"width":1920,"height":1080,"scale":1,"reserved":[0,40,0,0]}]"#;
    assert_eq!(place(2500.0, 1200.0, two), (3512, 240));

    // No bar above or below: the cursor decides, as before.
    let none = r#"[{"x":0,"y":0,"width":2560,"height":1440,"scale":1.25,"reserved":[0,0,0,0]}]"#;
    assert_eq!(place(900.0, 756.0, none), (740, 672));
}

#[test]
fn frame_follows_the_request_between_the_floor_and_available_height() {
    let anchor = placement::Anchor { x: 600.0, y: 10.0 };
    // 1450 - 26 reserved - 24 kept above the bottom edge = 1400 available.
    let tall =
        monitors(r#"[{"x":0,"y":0,"width":1280,"height":1450,"scale":1,"reserved":[0,26,0,0]}]"#);
    assert_eq!(placement::frame(anchor, &tall, 1000).unwrap().height, 1000);
    // 650 - 26 reserved - 24 kept above the bottom edge = 600 available.
    let short =
        monitors(r#"[{"x":0,"y":0,"width":1280,"height":650,"scale":1,"reserved":[0,26,0,0]}]"#);
    assert_eq!(placement::frame(anchor, &short, 1000).unwrap().height, 600);
    assert_eq!(placement::frame(anchor, &short, 100).unwrap().height, 180);
}

#[test]
fn parse_hyprland_responses_and_reject_malformed() {
    let anchor = placement::parse_anchor(r#"{"x":-120,"y":42}"#).unwrap();
    assert_eq!((anchor.x, anchor.y), (-120.0, 42.0));
    assert!(placement::parse_anchor(r#"{"x":"oops","y":42}"#).is_err());
    let data = r#"[{"x":0,"y":0,"width":2560,"height":1600,"scale":1.6,"reserved":[0,26,0,0]}]"#;
    assert_eq!(monitors(data).len(), 1);
    assert!(placement::parse_monitors(r#"[{"x":0}]"#).is_err());
    let clients = placement::parse_clients(
        r#"[{"pid":123,"title":"VPN Tray","address":"0xabcd","floating":true,"pinned":false}]"#,
    )
    .unwrap();
    assert_eq!(
        (
            clients[0].pid,
            clients[0].title.as_str(),
            clients[0].address.as_str(),
            clients[0].floating,
            clients[0].pinned
        ),
        (123, "VPN Tray", "0xabcd", true, false)
    );
    assert!(placement::parse_clients(r#"[{"pid":123,"title":"VPN Tray"}]"#).is_err());
}

#[test]
fn every_reading_is_a_white_rgba_mask_with_transparent_corners() {
    for state in icon::TrayState::ALL {
        let pixels = state.rgba();
        assert_eq!(pixels.len(), 4096, "{state:?} is a 32x32 mask");
        for (x, y) in [(0, 0), (31, 0), (0, 31), (31, 31)] {
            assert_eq!(pixels[(y * 32 + x) * 4 + 3], 0, "{state:?} corner");
        }
        let chunks = pixels.as_chunks::<4>().0;
        assert!(chunks.contains(&[255, 255, 255, 255]), "{state:?} is drawn");
        assert!(
            chunks
                .iter()
                .all(|p| p[3] == 0 || *p == [255, 255, 255, 255]),
            "{state:?} is a pure white alpha mask: no color or size token"
        );
        assert!(state.icon().is_ok());
    }
    assert!(icon::open_lock().is_ok());
    // The three readings are three distinct shapes: a tunnel appearing or
    // attention arising always moves the picture.
    for (i, a) in icon::TrayState::ALL.iter().enumerate() {
        for b in icon::TrayState::ALL[i + 1..].iter() {
            assert_ne!(a.rgba(), b.rgba(), "{a:?} and {b:?} read apart");
        }
    }
}

#[test]
fn tray_art_takes_the_installed_path_only_under_omarchy() {
    let alias = std::path::PathBuf::from("/usr/share/icons/hicolor/symbolic/apps/vpnt-symbolic");
    assert_eq!(
        icon::tray_art(true, Some(alias.clone())),
        icon::TrayArt::SymbolicPath(alias.clone())
    );
    // The rule the Omarchy bar applies to decide whether to tint an icon is a
    // suffix test on the published name, so the path has to keep it.
    assert!(alias.to_string_lossy().ends_with("-symbolic"));
    // Omarchy without the packaged resource, and any other desktop with it: the
    // pixmap the app draws keeps the icon visible and the click working.
    assert_eq!(icon::tray_art(true, None), icon::TrayArt::Pixmap);
    assert_eq!(icon::tray_art(false, Some(alias)), icon::TrayArt::Pixmap);
    assert_eq!(icon::tray_art(false, None), icon::TrayArt::Pixmap);
}

#[test]
fn scalable_app_icon_is_the_colored_art_and_symbolic_stays_monochrome() {
    let pkgbuild = include_str!("../../packaging/arch/PKGBUILD");
    // Every desktop: the colored app icon, never the currentColor art.
    assert!(pkgbuild.contains(
        "packaging/linux/vpnt-app.svg \"$pkgdir/usr/share/icons/hicolor/scalable/apps/vpnt.svg\""
    ));
    assert!(!pkgbuild.contains(
        "packaging/linux/vpnt.svg \"$pkgdir/usr/share/icons/hicolor/scalable/apps/vpnt.svg\""
    ));
    // The symbolic installs keep coming from the monochrome art byte for byte.
    assert!(pkgbuild.contains(
        "packaging/linux/vpnt.svg \"$pkgdir/usr/share/icons/hicolor/symbolic/apps/vpnt-symbolic.svg\""
    ));
    assert!(pkgbuild.contains(
        "packaging/linux/vpnt.svg \"$pkgdir/usr/share/icons/hicolor/symbolic/apps/vpnt-symbolic\""
    ));
    // build.sh refuses to package from a HEAD without the colored art.
    let build = include_str!("../../packaging/arch/build.sh");
    assert!(build.contains("packaging/linux/vpnt-app.svg"));
    // Both desktop entries keep pointing at the themed name.
    for desktop in [
        include_str!("../../packaging/linux/vpnt.desktop"),
        include_str!("../../packaging/linux/dev.djalmajr.vpnt.panel.desktop"),
    ] {
        assert!(desktop.contains("Icon=vpnt"), "{desktop}");
    }
}

#[test]
fn symbolic_name_is_the_packaged_file_and_the_published_icon_name() {
    let pkgbuild = include_str!("../../packaging/arch/PKGBUILD");
    // The art the launcher already ships, installed as the themed symbolic
    // resource and as the extension-less file the tray publishes by path.
    assert!(pkgbuild.contains(
        "packaging/linux/vpnt.svg \"$pkgdir/usr/share/icons/hicolor/symbolic/apps/vpnt-symbolic.svg\""
    ));
    assert!(pkgbuild.contains(
        "packaging/linux/vpnt.svg \"$pkgdir/usr/share/icons/hicolor/symbolic/apps/vpnt-symbolic\""
    ));
    let mut names = Vec::new();
    for state in icon::TrayState::ALL {
        let symbolic = state.symbolic();
        // The rule the Omarchy bar applies to decide whether to tint an icon.
        assert!(symbolic.name.ends_with("-symbolic"), "{state:?}");
        assert!(!symbolic.packaged.is_empty(), "{state:?} ships its art");
        // The open lock installs through the explicit lines checked above; the
        // other readings install through the per-reading loop.
        let base = match state {
            icon::TrayState::Open => "vpnt",
            icon::TrayState::Connected => "vpnt-one",
            icon::TrayState::Warning => "vpnt-warn",
        };
        if state != icon::TrayState::Open {
            assert!(
                pkgbuild.contains(&format!("{base}:{}", symbolic.name)),
                "the package installs the symbolic resource for {state:?}"
            );
        }
        // The locked tray-icon backend publishes the name untouched, path and all.
        assert_eq!(
            tray_icon::NativeIcon::from_name(symbolic.name).freedesktop_name(),
            symbolic.name.to_owned()
        );
        names.push(symbolic.name);
    }
    names.sort();
    names.dedup();
    assert_eq!(names.len(), 3, "one symbolic resource per reading");
    // The open lock is the launcher file itself, kept from the first release.
    assert!(names.contains(&"vpnt-symbolic"));
    let path = "/usr/share/icons/hicolor/symbolic/apps/vpnt-symbolic";
    assert_eq!(
        tray_icon::NativeIcon::from_name(path).freedesktop_name(),
        path.to_owned()
    );
    let open = icon::TrayState::Open.symbolic();
    assert_eq!(icon::symbolic_alias(&[], open.name, open.packaged), None);
}

#[test]
fn theme_icon_dirs_follow_xdg_and_the_spec_fallbacks() {
    let home = std::path::Path::new("/home/u");
    let default = [
        std::path::PathBuf::from("/home/u/.local/share/icons"),
        std::path::PathBuf::from("/usr/local/share/icons"),
        std::path::PathBuf::from("/usr/share/icons"),
    ];
    assert_eq!(icon::theme_icon_dirs(home, None, None), default);
    assert_eq!(
        icon::theme_icon_dirs(
            home,
            Some(std::ffi::OsStr::new("rel/nope")),
            Some(std::ffi::OsStr::new(""))
        ),
        default
    );
    assert_eq!(
        icon::theme_icon_dirs(
            home,
            Some(std::ffi::OsStr::new("/home/u/other")),
            Some(std::ffi::OsStr::new("/app/share:/usr/share"))
        ),
        [
            std::path::PathBuf::from("/home/u/other/icons"),
            std::path::PathBuf::from("/app/share/icons"),
            std::path::PathBuf::from("/usr/share/icons"),
        ]
    );
}

#[test]
fn symbolic_lookup_finds_only_the_installed_extension_less_alias() {
    let root = std::env::temp_dir().join(format!(
        "vpnt-icon-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let dirs = [root.join("icons"), root.join("second")];
    let open = icon::TrayState::Open.symbolic();
    let (name, art) = (open.name, open.packaged);
    let alias = dirs[0].join("hicolor/symbolic/apps/vpnt-symbolic");
    std::fs::create_dir_all(alias.parent().unwrap()).unwrap();
    std::fs::create_dir_all(dirs[1].join("hicolor/symbolic/apps")).unwrap();
    assert_eq!(icon::symbolic_alias(&dirs, name, art), None);
    // The themed resource alone is not enough: a themed lookup appends ".svg",
    // and the published name has to keep the suffix, so the alias is its own file.
    std::fs::write(dirs[0].join("hicolor/symbolic/apps/vpnt-symbolic.svg"), art).unwrap();
    assert_eq!(icon::symbolic_alias(&dirs, name, art), None);
    std::fs::write(&alias, art).unwrap();
    assert_eq!(icon::symbolic_alias(&dirs, name, art), Some(alias.clone()));
    // The first matching asset wins. An invalid copy falls through to the next
    // search directory.
    std::fs::write(dirs[1].join("hicolor/symbolic/apps/vpnt-symbolic"), art).unwrap();
    assert_eq!(icon::symbolic_alias(&dirs, name, art), Some(alias.clone()));
    assert_eq!(
        icon::symbolic_alias(&dirs[1..], name, art),
        Some(dirs[1].join("hicolor/symbolic/apps/vpnt-symbolic"))
    );
    assert_eq!(
        icon::symbolic_alias(&dirs, "changes-prevent-symbolic", art),
        None
    );
    std::fs::write(&alias, vec![b'x'; art.len()]).unwrap();
    assert_eq!(
        icon::symbolic_alias(&dirs, name, art),
        Some(dirs[1].join("hicolor/symbolic/apps/vpnt-symbolic"))
    );
    assert_eq!(icon::symbolic_alias(&dirs[..1], name, art), None);
    std::fs::write(&alias, "").unwrap();
    assert_eq!(icon::symbolic_alias(&dirs[..1], name, art), None);
    // Names the bar cannot carry in its icon URL are skipped for the next search
    // directory, and a directory with a space or a `#` is not one of them.
    let install = |dir: &str| {
        let search = root.join(dir);
        let alias = search.join("hicolor/symbolic/apps/vpnt-symbolic");
        std::fs::create_dir_all(alias.parent().unwrap()).unwrap();
        std::fs::write(&alias, art).unwrap();
        search
    };
    let alias_of = |dir: &std::path::Path| dir.join("hicolor/symbolic/apps/vpnt-symbolic");
    let space = install("space dir");
    let hash = install("hash#dir");
    let query = install("query?dir");
    let percent = install("percent%dir");
    assert_eq!(
        icon::symbolic_alias(&[space.clone(), hash.clone()], name, art),
        Some(alias_of(&space))
    );
    assert_eq!(
        icon::symbolic_alias(&[query.clone(), space.clone()], name, art),
        Some(alias_of(&space))
    );
    assert_eq!(
        icon::symbolic_alias(&[query, percent.clone(), hash.clone()], name, art),
        Some(alias_of(&hash))
    );
    assert_eq!(
        icon::symbolic_alias(&[std::path::PathBuf::from("relative"), percent], name, art),
        None
    );
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn symbolic_lookup_reads_the_process_xdg_data_dirs() {
    const PROBE_HOME: &str = "VPNT_TEST_SYMBOLIC_PROBE_HOME";
    if let Some(home) = std::env::var_os(PROBE_HOME) {
        assert_eq!(
            icon::symbolic_installed(std::path::Path::new(&home), icon::TrayState::Open),
            Some(std::path::PathBuf::from(
                std::env::var("VPNT_TEST_SYMBOLIC_PROBE_ALIAS").unwrap()
            ))
        );
        return;
    }
    let root = std::env::temp_dir().join(format!("vpnt-icon-xdg-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let data = root.join("package");
    let theme = data.join("icons/hicolor");
    std::fs::create_dir_all(theme.join("symbolic/apps")).unwrap();
    std::fs::write(
        theme.join("index.theme"),
        "[Icon Theme]\nName=Fixture\nDirectories=symbolic/apps\n",
    )
    .unwrap();
    std::fs::write(
        theme.join("symbolic/apps/vpnt-symbolic.svg"),
        include_bytes!("../../packaging/linux/vpnt.svg"),
    )
    .unwrap();
    std::fs::write(
        theme.join("symbolic/apps/vpnt-symbolic"),
        include_bytes!("../../packaging/linux/vpnt.svg"),
    )
    .unwrap();
    let alias = data.join("icons/hicolor/symbolic/apps/vpnt-symbolic");
    let search = std::env::join_paths([root.join("empty"), data]).unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "desktop::tests::symbolic_lookup_reads_the_process_xdg_data_dirs",
        ])
        .env(PROBE_HOME, root.join("home"))
        .env("VPNT_TEST_SYMBOLIC_PROBE_ALIAS", alias)
        .env("XDG_DATA_HOME", root.join("user"))
        .env("XDG_DATA_DIRS", search)
        .output();
    std::fs::remove_dir_all(&root).unwrap();
    let output = output.unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{stdout}"
    );
}

// The tray reading: selector, dismissal identity, reply routing and the
// packaged art. Fixtures are synthetic; no real profile data and no display.
fn tray_profile(id: &str, kind: crate::model::VpnKind) -> crate::model::Profile {
    crate::model::Profile {
        id: id.into(),
        name: format!("profile {id}"),
        kind,
        gateway: "vpn.example.com".into(),
        username: "user.name".into(),
        networks: Vec::new(),
        dns_domains: Vec::new(),
        port: 443,
        certificate: String::new(),
        probe_host: "10.20.0.15".into(),
        probe_port: 8443,
        probe_method: "ping_tcp".into(),
        ovpn: None,
    }
}

fn tray_view(
    id: &str,
    kind: crate::model::VpnKind,
    state: crate::session::ConnectionState,
    log: &[u64],
) -> crate::model::VpnView {
    crate::model::VpnView {
        cleaning: false,
        cleanup_verifying: false,
        profile: tray_profile(id, kind),
        attempt: 0,
        state,
        failure: None,
        notice_dismissed: false,
        retry_at: None,
        test: None,
        has_password: true,
        has_psk: true,
        log: log
            .iter()
            .map(|timestamp| crate::model::LogEntry {
                timestamp: *timestamp,
                state,
                failure: None,
                restored: false,
                test: None,
            })
            .collect(),
    }
}

fn tray_snapshot(vpns: Vec<crate::model::VpnView>) -> crate::model::Snapshot {
    crate::model::Snapshot {
        version: "0.0.0-test",
        component_version: crate::identifiers::COMPONENT_VERSION,
        demo: false,
        helper: "installed",
        component_operation: None,
        enrollment: None,
        preferences: crate::preferences::Preferences::default(),
        vpns,
        ovpn_route_diagnostics_available: None,
        ovpn_route_diagnostic: None,
        update: None,
    }
}

fn snapshot_reply(reply_id: &str, snapshot: crate::model::Snapshot) -> Reply {
    Reply {
        id: reply_id.into(),
        snapshot: Some(snapshot),
        error: None,
        ovpn: None,
        certificates: None,
        detail: None,
        quit: None,
    }
}

fn empty_reply(reply_id: &str) -> Reply {
    Reply {
        id: reply_id.into(),
        snapshot: None,
        error: None,
        ovpn: None,
        certificates: None,
        detail: None,
        quit: None,
    }
}

fn error_reply(reply_id: &str, error: &str) -> Reply {
    Reply {
        id: reply_id.into(),
        snapshot: None,
        error: Some(error.into()),
        ovpn: None,
        certificates: None,
        detail: None,
        quit: None,
    }
}

fn tray_request(request_id: &str, command: Command) -> Request {
    Request {
        id: request_id.into(),
        command,
        locale: None,
    }
}

fn dismiss(
    profile: &str,
    state: crate::session::ConnectionState,
    log_len: u32,
    last: Option<u64>,
) -> Command {
    Command::Dismiss {
        id: profile.into(),
        state,
        log_len,
        last_timestamp: last,
    }
}

#[test]
fn any_number_of_verified_tunnels_reads_connected() {
    use crate::model::VpnKind::{Ipsec, Ssl};
    use crate::session::ConnectionState::Connected;
    let none = HashMap::new();
    assert_eq!(icon::tray_state(None, false, &none), icon::TrayState::Open);
    let single = tray_snapshot(vec![tray_view("a", Ssl, Connected, &[1])]);
    assert_eq!(
        icon::tray_state(Some(&single), false, &none),
        icon::TrayState::Connected
    );
    // Two profiles of the same family read the same closed lock: no count
    // and no kind reaches the tray reading.
    let pair = tray_snapshot(vec![
        tray_view("a", Ssl, Connected, &[1]),
        tray_view("b", Ssl, Connected, &[2]),
    ]);
    assert_eq!(
        icon::tray_state(Some(&pair), false, &none),
        icon::TrayState::Connected
    );
    let mixed_kinds = tray_snapshot(vec![
        tray_view("a", Ssl, Connected, &[1]),
        tray_view("b", Ipsec, Connected, &[2]),
    ]);
    assert_eq!(
        icon::tray_state(Some(&mixed_kinds), false, &none),
        icon::TrayState::Connected
    );
    // Work in progress is neither a tunnel nor a problem: it reads like Off.
    use crate::session::ConnectionState::*;
    for state in [
        Off,
        Connecting,
        AwaitingApproval,
        Verifying,
        Reconnecting,
        Disconnecting,
    ] {
        let busy = tray_snapshot(vec![
            tray_view("a", Ssl, Connected, &[1]),
            tray_view("b", Ssl, state, &[2]),
        ]);
        assert_eq!(
            icon::tray_state(Some(&busy), false, &none),
            icon::TrayState::Connected,
            "{state:?} in progress keeps the verified reading"
        );
        let only_busy = tray_snapshot(vec![tray_view("b", Ssl, state, &[2])]);
        assert_eq!(
            icon::tray_state(Some(&only_busy), false, &none),
            icon::TrayState::Open,
            "{state:?} in progress claims no tunnel"
        );
    }
}

#[test]
fn the_reading_gives_attention_precedence() {
    use crate::model::VpnKind::Ssl;
    use crate::session::ConnectionState::*;
    let none = HashMap::new();
    let connected = || tray_view("a", Ssl, Connected, &[1]);
    for state in [
        Unresponsive,
        Dropped,
        CredentialsRejected,
        GatewayTimeout,
        MissingSecret,
        MissingProgram,
        Offline,
        HelperMissing,
        CleanupUnconfirmed,
    ] {
        // A real fault, an unresponsive or cleanup condition outranks any
        // verified profile.
        let snap = tray_snapshot(vec![connected(), tray_view("b", Ssl, state, &[2])]);
        assert_eq!(
            icon::tray_state(Some(&snap), false, &none),
            icon::TrayState::Warning,
            "{state:?} is attention even beside a tunnel"
        );
    }
    // A helper that is not the installed one verifies nothing.
    let mut missing = tray_snapshot(vec![connected()]);
    missing.helper = "missing";
    assert_eq!(
        icon::tray_state(Some(&missing), false, &none),
        icon::TrayState::Warning
    );
    // A privileged component operation in flight is attention, not a lock.
    let mut op = tray_snapshot(vec![connected()]);
    op.component_operation = Some("installing");
    assert_eq!(
        icon::tray_state(Some(&op), false, &none),
        icon::TrayState::Warning
    );
    // A failed reply proves no tunnel even when it carries a snapshot.
    let pair = tray_snapshot(vec![connected(), tray_view("b", Ssl, Connected, &[2])]);
    assert_eq!(
        icon::tray_state(Some(&pair), true, &none),
        icon::TrayState::Warning
    );
    assert_eq!(
        icon::tray_state(None, true, &none),
        icon::TrayState::Warning
    );
    // A demonstration is never presented as a real tunnel.
    let mut demo = pair.clone();
    demo.demo = true;
    assert_eq!(
        icon::tray_state(Some(&demo), false, &none),
        icon::TrayState::Open
    );
}

#[test]
fn a_closed_notice_restores_the_other_tunnels_at_once_and_a_fresh_log_returns_the_warning() {
    use crate::model::VpnKind::Ssl;
    use crate::session::ConnectionState::{Connected, Dropped};
    let mut routes = TrayRoutes::default();
    let snap = tray_snapshot(vec![
        tray_view("a", Ssl, Connected, &[1]),
        tray_view("b", Ssl, Dropped, &[7]),
    ]);
    assert_eq!(
        routes.note_reply(&mut snapshot_reply("r1", snap.clone())),
        Route::Publish(icon::TrayState::Warning)
    );
    // Closing b's notice reads it as off: a's tunnel shows immediately,
    // before any further reply.
    assert_eq!(
        routes.note_request(&tray_request("d1", dismiss("b", Dropped, 1, Some(7)))),
        Route::Publish(icon::TrayState::Connected)
    );
    // Closing it again (the same identity) changes nothing new: the same
    // reading is what the snapshot proves.
    assert_eq!(
        routes.note_request(&tray_request("d2", dismiss("b", Dropped, 1, Some(7)))),
        Route::Publish(icon::TrayState::Connected)
    );
    // A fresh log entry is new news: the identity no longer matches and the
    // triangle returns for the reopened notice.
    let grew = tray_snapshot(vec![
        tray_view("a", Ssl, Connected, &[1]),
        tray_view("b", Ssl, Dropped, &[7, 8]),
    ]);
    assert_eq!(
        routes.note_reply(&mut snapshot_reply("r2", grew)),
        Route::Publish(icon::TrayState::Warning)
    );
    // Closing the fresh notice restores the reading again.
    assert_eq!(
        routes.note_request(&tray_request("d3", dismiss("b", Dropped, 2, Some(8)))),
        Route::Publish(icon::TrayState::Connected)
    );
}

#[test]
fn dismissal_identity_is_the_notice_that_was_closed() {
    use crate::model::VpnKind::Ssl;
    use crate::session::ConnectionState::{CredentialsRejected, Dropped};
    let base = || tray_snapshot(vec![tray_view("b", Ssl, Dropped, &[7])]);
    // A close naming a different log length does not mask this notice.
    let mut routes = TrayRoutes::default();
    routes.note_reply(&mut snapshot_reply("r1", base()));
    assert_eq!(
        routes.note_request(&tray_request("d1", dismiss("b", Dropped, 0, Some(7)))),
        Route::Publish(icon::TrayState::Warning)
    );
    // A close naming another state does not mask it either, even in the same
    // second.
    let mut routes = TrayRoutes::default();
    routes.note_reply(&mut snapshot_reply("r1", base()));
    assert_eq!(
        routes.note_request(&tray_request(
            "d1",
            dismiss("b", CredentialsRejected, 1, Some(7))
        )),
        Route::Publish(icon::TrayState::Warning)
    );
    // A state the card may not close is refused by the shared contract.
    let mut routes = TrayRoutes::default();
    routes.note_reply(&mut snapshot_reply("r1", base()));
    assert_eq!(
        routes.note_request(&tray_request(
            "d1",
            dismiss(
                "b",
                crate::session::ConnectionState::Unresponsive,
                1,
                Some(7)
            )
        )),
        Route::Publish(icon::TrayState::Warning)
    );
    // Both notices closed: nothing left claims attention or a tunnel.
    let mut routes = TrayRoutes::default();
    let two = tray_snapshot(vec![
        tray_view("b", Ssl, Dropped, &[7]),
        tray_view("c", Ssl, Dropped, &[9]),
    ]);
    routes.note_reply(&mut snapshot_reply("r1", two));
    routes.note_request(&tray_request("d1", dismiss("b", Dropped, 1, Some(7))));
    assert_eq!(
        routes.note_request(&tray_request("d2", dismiss("c", Dropped, 1, Some(9)))),
        Route::Publish(icon::TrayState::Open)
    );
}

#[test]
fn reply_stamps_the_dismissal_of_its_own_profile_only() {
    use crate::model::VpnKind::Ssl;
    use crate::session::ConnectionState::Dropped;
    // Two profiles that dropped in the same second share the identity
    // triple; the dismissal is still keyed by profile.
    let two = || {
        tray_snapshot(vec![
            tray_view("a", Ssl, Dropped, &[7]),
            tray_view("b", Ssl, Dropped, &[7]),
        ])
    };
    let mut routes = TrayRoutes::default();
    routes.note_reply(&mut snapshot_reply("r1", two()));
    routes.note_request(&tray_request("d1", dismiss("b", Dropped, 1, Some(7))));
    let mut reply = snapshot_reply("r2", two());
    routes.note_reply(&mut reply);
    let stamped: Vec<bool> = reply
        .snapshot
        .unwrap()
        .vpns
        .iter()
        .map(|view| view.notice_dismissed)
        .collect();
    assert_eq!(stamped, [false, true]);
}

#[test]
fn reply_stamps_the_shared_dismissal_after_prune() {
    use crate::model::VpnKind::Ssl;
    use crate::session::ConnectionState::Dropped;
    let notice = |reply: &Reply| {
        serde_json::to_value(reply).unwrap()["snapshot"]["vpns"][0]
            .get("noticeDismissed")
            .cloned()
    };
    let mut routes = TrayRoutes::default();
    // Hostile incoming verdict: a snapshot arriving with the field already
    // true and no matching host entry must be overwritten to false, and
    // the key is absent from the JSON.
    let mut hostile = tray_view("b", Ssl, Dropped, &[7]);
    hostile.notice_dismissed = true;
    let mut reply = snapshot_reply("r1", tray_snapshot(vec![hostile]));
    routes.note_reply(&mut reply);
    assert!(!reply.snapshot.as_ref().unwrap().vpns[0].notice_dismissed);
    assert_eq!(notice(&reply), None);
    // A matching host dismissal (recorded the way a ctl dismiss records
    // it) stamps true on the next reply.
    routes.note_request(&tray_request("d1", dismiss("b", Dropped, 1, Some(7))));
    let mut reply = snapshot_reply(
        "r2",
        tray_snapshot(vec![tray_view("b", Ssl, Dropped, &[7])]),
    );
    routes.note_reply(&mut reply);
    assert!(reply.snapshot.as_ref().unwrap().vpns[0].notice_dismissed);
    assert_eq!(notice(&reply), Some(serde_json::json!(true)));
    // Dropping `log_len` from the comparison would stamp this view: same
    // state and last timestamp, one more log entry.
    let mut reply = snapshot_reply(
        "r3",
        tray_snapshot(vec![tray_view("b", Ssl, Dropped, &[7, 7])]),
    );
    routes.note_reply(&mut reply);
    assert!(!reply.snapshot.as_ref().unwrap().vpns[0].notice_dismissed);
    assert_eq!(notice(&reply), None);
    // Dropping `last_timestamp` would stamp this one: same state and log
    // length, a newer last entry.
    routes.note_request(&tray_request("d2", dismiss("b", Dropped, 1, Some(7))));
    let mut reply = snapshot_reply(
        "r4",
        tray_snapshot(vec![tray_view("b", Ssl, Dropped, &[8])]),
    );
    routes.note_reply(&mut reply);
    assert!(!reply.snapshot.as_ref().unwrap().vpns[0].notice_dismissed);
    // A new log entry after the close: prune drops the entry and the
    // stamped reply omits the key (E2).
    routes.note_request(&tray_request("d3", dismiss("b", Dropped, 1, Some(7))));
    let mut reply = snapshot_reply(
        "r5",
        tray_snapshot(vec![tray_view("b", Ssl, Dropped, &[7, 8])]),
    );
    routes.note_reply(&mut reply);
    assert!(!reply.snapshot.as_ref().unwrap().vpns[0].notice_dismissed);
    assert!(routes.dismissed_notices.is_empty());
    // Boundary: an empty log dismisses with log_len 0 and no timestamp.
    routes.note_request(&tray_request("d4", dismiss("c", Dropped, 0, None)));
    let mut reply = snapshot_reply("r6", tray_snapshot(vec![tray_view("c", Ssl, Dropped, &[])]));
    routes.note_reply(&mut reply);
    assert!(reply.snapshot.as_ref().unwrap().vpns[0].notice_dismissed);
    // Boundary: a snapshot with zero profiles stamps nothing and prunes
    // the vanished profile's entry.
    routes.note_request(&tray_request("d5", dismiss("b", Dropped, 1, Some(7))));
    let mut reply = snapshot_reply("r7", tray_snapshot(vec![]));
    routes.note_reply(&mut reply);
    assert!(reply.snapshot.as_ref().unwrap().vpns.is_empty());
    assert!(!routes.dismissed_notices.contains_key("b"));
    // Boundary: a snapshot-free reply has nothing to stamp.
    let mut reply = empty_reply("r8");
    assert_eq!(routes.note_reply(&mut reply), Route::Keep);
}

#[test]
fn metadata_answers_and_snapshot_free_replies_never_move_the_tray() {
    use crate::model::VpnKind::Ssl;
    use crate::session::ConnectionState::Connected;
    let mut routes = TrayRoutes::default();
    let one = tray_snapshot(vec![tray_view("a", Ssl, Connected, &[1])]);
    assert_eq!(
        routes.note_reply(&mut snapshot_reply("r1", one)),
        Route::Publish(icon::TrayState::Connected)
    );
    // Certificate and OpenVPN answers are metadata: their errors are not VPN
    // faults and never move the tray.
    routes.note_request(&tray_request(
        "m1",
        Command::ListCertificates {
            module: "ecdsa".into(),
        },
    ));
    assert_eq!(
        routes.note_reply(&mut error_reply("m1", "token_unavailable")),
        Route::Keep
    );
    routes.note_request(&tray_request(
        "m2",
        Command::InspectOvpn {
            content: "client".into(),
        },
    ));
    let mut meta = error_reply("m2", "invalid_ovpn");
    // Even a metadata answer that echoes something back keeps the reading.
    meta.detail = Some("fixture".into());
    assert_eq!(routes.note_reply(&mut meta), Route::Keep);
    // A reply with neither snapshot nor error (a resize echo, a hide) keeps
    // the snapshot and the reading.
    assert_eq!(routes.note_reply(&mut empty_reply("r2")), Route::Keep);
    // The stored snapshot survived all of it: a close still reads from it.
    assert_eq!(
        routes.note_request(&tray_request(
            "d1",
            dismiss("a", crate::session::ConnectionState::Dropped, 1, Some(1))
        )),
        Route::Publish(icon::TrayState::Connected)
    );
    // A request that never reached the actor: metadata proves nothing, any
    // other failed request proves no tunnel.
    routes.note_request(&tray_request(
        "m3",
        Command::ListCertificates {
            module: "ecdsa".into(),
        },
    ));
    assert_eq!(routes.note_send_failure("m3"), Route::Keep);
    assert_eq!(
        routes.note_send_failure("r3"),
        Route::Publish(icon::TrayState::Warning)
    );
}

/// Rasterizes the packaged symbolic art (1-px path runs and plain rects) into
/// the opaque pixel set, so the parity test can compare it with the mask the
/// Rust code draws.
fn rasterize_packaged_svg(svg: &str) -> std::collections::BTreeSet<(u32, u32)> {
    let mut px = std::collections::BTreeSet::new();
    let mut rest = svg;
    while let Some(start) = rest.find("<rect ") {
        let after = &rest[start + 6..];
        let attrs = &after[..after.find("/>").expect("closed rect")];
        let num = |key: &str| -> u32 {
            let from = attrs.find(&format!("{key}=\"")).expect(key) + key.len() + 2;
            attrs[from..attrs[from..].find('"').unwrap() + from]
                .parse()
                .unwrap()
        };
        for y in num("y")..num("y") + num("height") {
            for x in num("x")..num("x") + num("width") {
                px.insert((x, y));
            }
        }
        rest = after;
    }
    let d = svg
        .split("d=\"")
        .nth(1)
        .expect("path data")
        .split('"')
        .next()
        .unwrap();
    // Runs are separated by their closer `z`: each `Mx yhWv1h-W` is one row of
    // W opaque pixels at (x, y). The space between x and y is part of a run, so
    // the split happens on the closer and never inside a run.
    for run in d.split('z') {
        let Some(run) = run.trim().strip_prefix('M') else {
            continue;
        };
        let (coords, rest) = run.split_once('h').expect("run width");
        let (x, y) = coords.split_once(' ').expect("run origin");
        let (width, back) = rest.split_once("v1h-").expect("single-pixel row");
        assert_eq!(width, back, "run closes over its own width");
        let (x, y, width) = (
            x.parse::<u32>().unwrap(),
            y.parse::<u32>().unwrap(),
            width.parse::<u32>().unwrap(),
        );
        for x in x..x + width {
            px.insert((x, y));
        }
    }
    px
}

#[test]
fn each_packaged_svg_is_the_very_mask_the_code_draws() {
    for state in icon::TrayState::ALL {
        let svg = std::str::from_utf8(state.symbolic().packaged).expect("utf-8 svg");
        let packaged = rasterize_packaged_svg(svg);
        let drawn: std::collections::BTreeSet<(u32, u32)> = state
            .rgba()
            .as_chunks::<4>()
            .0
            .iter()
            .enumerate()
            .filter(|(_, pixel)| pixel[3] != 0)
            .map(|(i, _)| ((i as u32) % 32, (i as u32) / 32))
            .collect();
        assert!(!packaged.is_empty(), "{state:?} ships visible art");
        assert_eq!(packaged, drawn, "{state:?}: SVG and code mask agree");
    }
}

#[test]
fn one_broken_variant_falls_back_to_pixmap_for_that_reading_only() {
    let root = std::env::temp_dir().join(format!(
        "vpnt-icon-variants-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let dirs = [root.join("icons")];
    let alias_of = |name: &str| dirs[0].join("hicolor/symbolic/apps").join(name);
    for state in icon::TrayState::ALL {
        let symbolic = state.symbolic();
        std::fs::create_dir_all(alias_of(symbolic.name).parent().unwrap()).unwrap();
        std::fs::write(alias_of(symbolic.name), symbolic.packaged).unwrap();
    }
    // Every reading publishes its verified installed file under Omarchy.
    for state in icon::TrayState::ALL {
        let symbolic = state.symbolic();
        let found = icon::symbolic_alias(&dirs, symbolic.name, symbolic.packaged);
        assert_eq!(found, Some(alias_of(symbolic.name)), "{state:?}");
        assert_eq!(
            icon::tray_art(true, found.clone()),
            icon::TrayArt::SymbolicPath(found.unwrap())
        );
    }
    // A corrupt copy of one variant cannot shadow the pixmap: only that
    // reading falls back, and it never publishes art the bar cannot load.
    std::fs::write(alias_of("vpnt-one-symbolic"), b"corrupt").unwrap();
    let connected = icon::TrayState::Connected.symbolic();
    assert_eq!(
        icon::symbolic_alias(&dirs, connected.name, connected.packaged),
        None
    );
    assert_eq!(icon::tray_art(true, None), icon::TrayArt::Pixmap);
    for state in icon::TrayState::ALL {
        if state == icon::TrayState::Connected {
            continue;
        }
        let symbolic = state.symbolic();
        assert!(
            icon::symbolic_alias(&dirs, symbolic.name, symbolic.packaged).is_some(),
            "{state:?} keeps its symbolic path"
        );
    }
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn tray_builder_registers_the_same_identity_with_either_art() {
    let path = std::path::PathBuf::from("/usr/share/icons/hicolor/symbolic/apps/vpnt-symbolic");
    let symbolic = super::tray_builder(&icon::TrayArt::SymbolicPath(path), None).unwrap();
    let pixmap = super::tray_builder(&icon::TrayArt::Pixmap, None).unwrap();
    assert_eq!(symbolic.id(), pixmap.id());
    assert_eq!(*symbolic.id(), super::TRAY_ID);
}

#[test]
fn backend_demo_preserves_demo_snapshot() {
    let (tx, rx) = mpsc::channel();
    let backend = Backend::new(true, move |reply| {
        let _ = tx.send(reply);
    })
    .unwrap();
    backend
        .send(request(Command::GetSnapshot {}), Instant::now())
        .unwrap();
    let reply = rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(reply.id, "test-1");
    let snapshot = reply.snapshot.unwrap();
    assert!(snapshot.demo);
    assert_eq!(snapshot.vpns.len(), 2);
}

#[test]
fn backend_rejects_full_queue() {
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let backend = Backend::new(true, move |_| {
        let _ = entered_tx.send(());
        let _ = release_rx.recv();
    })
    .unwrap();
    backend
        .send(request(Command::GetSnapshot {}), Instant::now())
        .unwrap();
    entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    let results: Vec<_> = (0..33)
        .map(|_| backend.send(request(Command::GetSnapshot {}), Instant::now()))
        .collect();
    drop(release_tx);
    assert!(results[..32].iter().all(Result::is_ok));
    assert_eq!(results[32], Err(()));
}

#[test]
fn backend_rejects_dead_thread() {
    let (tx, rx) = mpsc::channel();
    let backend = Backend::new(true, move |_| {
        let _ = tx.send(());
        panic!("stop backend");
    })
    .unwrap();
    backend
        .send(request(Command::GetSnapshot {}), Instant::now())
        .unwrap();
    rx.recv_timeout(Duration::from_secs(2)).unwrap();
    // Fewer than 32 attempts distinguish a disconnected receiver from a full queue.
    for _ in 0..20 {
        if backend
            .send(request(Command::GetSnapshot {}), Instant::now())
            .is_err()
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("backend thread did not terminate");
}

#[test]
fn show_and_deadline_decisions_respect_visibility_and_generation() {
    use super::{ShowDecision, show_decision};
    assert_eq!(
        show_decision(true, false, false, true),
        ShowDecision::Ignore
    );
    assert_eq!(
        show_decision(false, false, true, true),
        ShowDecision::Ignore
    );
    assert_eq!(show_decision(true, false, true, true), ShowDecision::Show);
    assert_eq!(
        show_decision(true, false, true, false),
        ShowDecision::Ignore
    );
    assert_eq!(
        show_decision(true, true, true, true),
        ShowDecision::Reposition
    );
}

#[test]
fn opening_rule_uses_monitor_local_coordinates_and_rejects_invalid_names() {
    let cases = [
        ("HDMI-A-1", 1600, 3267.0, 3107, 1507),
        ("eDP-2", 0, 100.0, 8, 8),
    ];
    for (name, origin, anchor_x, global_x, local_x) in cases {
        let monitors = monitors(&format!(
            r#"[{{"name":"{name}","x":{origin},"y":0,"width":1920,"height":1080,"scale":1,"reserved":[0,26,0,0]}}]"#
        ));
        let frame = placement::frame(
            placement::Anchor {
                x: anchor_x,
                y: 10.0,
            },
            &monitors,
            360,
        )
        .unwrap();
        assert_eq!(frame.x, global_x);
        assert_eq!(
            placement::lua_opening_rule(&monitors[0], &frame),
            format!(
                r#"hl.window_rule({{ name = "vpnt-tray", match = {{ class = "^(vpnt|dev\\.djalmajr\\.vpnt\\.panel)$", title = "^(VPN Tray)$" }}, float = true, pin = true, monitor = "{name}", size = {{ 320, 360 }}, move = {{ {local_x}, 26 }}, animation = "popin 100%" }})"#
            )
        );
    }
    for name in ["DP-1\"", "a b", "", "DP\n1", "éDP", "a;b"] {
        let json = serde_json::json!([{ "name": name, "x": 0, "y": 0, "width": 1920, "height": 1080, "scale": 1, "reserved": [0, 26, 0, 0] }]);
        let monitors = monitors(&json.to_string());
        let frame =
            placement::frame(placement::Anchor { x: 100.0, y: 10.0 }, &monitors, 360).unwrap();
        assert_eq!(
            placement::lua_opening_rule(&monitors[0], &frame),
            r#"hl.window_rule({ name = "vpnt-tray", match = { class = "^(vpnt|dev\\.djalmajr\\.vpnt\\.panel)$", title = "^(VPN Tray)$" }, float = true, pin = true, size = { 320, 360 }, animation = "popin 100%" })"#,
            "{name:?}"
        );
    }
}

#[test]
fn prepare_rule_registers_with_omarchy_or_falls_back_to_hyprland() {
    assert_eq!(
        placement::prepare_rule(),
        r#"if o and o.window then o.window({ class = "^(vpnt|dev\\.djalmajr\\.vpnt\\.panel)$", title = "^(VPN Tray)$" }, { name = "vpnt-tray", float = true, pin = true }) else hl.window_rule({ name = "vpnt-tray", match = { class = "^(vpnt|dev\\.djalmajr\\.vpnt\\.panel)$", title = "^(VPN Tray)$" }, float = true, pin = true }) end"#
    );
}

#[test]
fn panel_and_opening_rules_share_one_window_selector() {
    // The prepare rule, the opening rule and its alternatives must match the
    // same window: the default class and the Omarchy panel id, dots escaped.
    let prepare = placement::prepare_rule();
    assert!(prepare.match_indices(placement::WINDOW_MATCH_TABLE).count() == 2);
    let monitors = monitors(
        r#"[{"name":"HDMI-A-1","x":0,"y":0,"width":1920,"height":1080,"scale":1,"reserved":[0,26,0,0]}]"#,
    );
    let frame = placement::Frame {
        x: 8,
        y: 26,
        height: 480,
    };
    for rule in placement::lua_opening_rules(&monitors[0], &frame) {
        assert!(rule.contains(placement::WINDOW_MATCH_TABLE), "{rule}");
    }
    assert_eq!(
        placement::WINDOW_MATCH_TABLE,
        r#"{ class = "^(vpnt|dev\\.djalmajr\\.vpnt\\.panel)$", title = "^(VPN Tray)$" }"#
    );
}

#[test]
fn panel_prgname_uses_the_hidden_id_only_under_omarchy_on_hyprland() {
    assert_eq!(super::panel_prgname(true, true), "dev.djalmajr.vpnt.panel");
    assert_eq!(super::panel_prgname(true, false), "vpnt");
    assert_eq!(super::panel_prgname(false, true), "vpnt");
    assert_eq!(super::panel_prgname(false, false), "vpnt");
}

#[test]
fn omarchy_gap_adds_the_window_border_hyprland_draws_outside() {
    assert_eq!(
        placement::parse_border(r#"{"option":"general:border_size","int":2}"#),
        2
    );
    assert_eq!(placement::parse_border(r#"{"int":-1}"#), 0);
    assert_eq!(placement::parse_border("bad"), 0);
    // The values on this machine: gaps_out 10 and border_size 2 keep the
    // 5 px visible gap Omarchy's popovers have, with the panel 7 px away.
    let gaps_out = r#"{"option":"general:gaps_out","css":"10 10 10 10"}"#;
    let border = r#"{"option":"general:border_size","int":2}"#;
    assert_eq!(placement::outer_gap(Some(gaps_out), Some(border)), 7);
    assert_eq!(placement::outer_gap(Some(gaps_out), None), 5);
    assert_eq!(placement::outer_gap(None, Some(border)), 7);
    assert_eq!(placement::outer_gap(None, None), 5);
}

#[test]
fn omarchy_gap_and_frame_examples() {
    assert_eq!(placement::parse_gap(r#"{"css":"10 10 10 10"}"#), 5);
    assert_eq!(placement::parse_gap(r#"{"int":7}"#), 4);
    assert_eq!(placement::parse_gap("bad"), 5);
    let screens = monitors(
        r#"[{"x":1600,"y":0,"width":3225,"height":1800,"scale":1,"reserved":[0,26,0,0]}]"#,
    );
    assert_eq!(
        placement::frame_with_gap(
            placement::Anchor {
                x: 3267.0,
                y: 278.0
            },
            &screens,
            480,
            Some(5)
        ),
        Some(placement::Frame {
            x: 3107,
            y: 31,
            height: 480
        })
    );
    assert_eq!(
        placement::frame_with_gap(
            placement::Anchor { x: 1650.0, y: 10.0 },
            &screens,
            480,
            Some(5)
        )
        .unwrap()
        .x,
        1605
    );
}

#[test]
fn initial_height_matches_design_contract() {
    assert_eq!(super::DEFAULT_HEIGHT, 480);
}

#[test]
fn initialization_script_marks_linux_with_and_without_omarchy() {
    let plain = super::initialization_script(None);
    assert_eq!(plain, super::PLATFORM_SCRIPT);
    assert_eq!(plain, "document.documentElement.dataset.platform='linux';");

    let detected_without_theme = super::initialization_script(Some(
        "document.documentElement.dataset.desktop='omarchy';".to_owned(),
    ));
    assert!(detected_without_theme.contains("document.documentElement.dataset.platform='linux';"));
    assert!(detected_without_theme.contains("document.documentElement.dataset.desktop='omarchy';"));

    let theme_script =
        "((t)=>{const e=document.documentElement;e.dataset.omarchyMode=t.mode;})(null);";
    let detected_with_theme = super::initialization_script(Some(theme_script.to_owned()));
    assert!(detected_with_theme.contains(super::PLATFORM_SCRIPT));
    assert!(detected_with_theme.contains(theme_script));
    assert!(
        detected_with_theme.find(super::PLATFORM_SCRIPT) < detected_with_theme.find(theme_script),
        "the platform marker must not overwrite the Omarchy theme script"
    );
}

/// One log for the window's size calls and the positioner's sends, so each test
/// asserts their order.
#[derive(Debug, PartialEq)]
enum SizeOp {
    SetHeight(u32),
    Release,
    Fix(u32),
    Send(u32),
}

struct SizeRecorder {
    ops: std::cell::RefCell<Vec<SizeOp>>,
    supported: bool,
    accepts: bool,
}

impl SizeRecorder {
    fn new(supported: bool, accepts: bool) -> Self {
        Self {
            ops: std::cell::RefCell::new(Vec::new()),
            supported,
            accepts,
        }
    }

    fn take(&self) -> Vec<SizeOp> {
        self.ops.take()
    }
}

impl super::PanelWindow for SizeRecorder {
    fn set_height(&self, height: u32) {
        self.ops.borrow_mut().push(SizeOp::SetHeight(height));
    }

    fn release_bounds(&self) {
        self.ops.borrow_mut().push(SizeOp::Release);
    }

    fn fix_bounds(&self, height: u32) {
        self.ops.borrow_mut().push(SizeOp::Fix(height));
    }
}

impl super::Placer for SizeRecorder {
    fn supported(&self) -> bool {
        self.supported
    }

    fn send(&self, request: placement::PlacementRequest) -> Result<(), ()> {
        self.ops.borrow_mut().push(SizeOp::Send(request.requested));
        if self.accepts { Ok(()) } else { Err(()) }
    }
}

#[test]
fn visible_resize_leaves_the_size_to_hyprland_until_it_is_placed() {
    // Measured on Hyprland: GTK fixed at 720 turned a 480 resize down and Hyprland
    // re-centered the window, moving it from y=33 to y=-87 behind the bar.
    let window = SizeRecorder::new(true, true);
    super::resize_visible(&window, &window, placement::resize_request(5, 4, None, 480));
    assert_eq!(window.take(), [SizeOp::Release, SizeOp::Send(480)]);
    let mut anchor = None;
    super::apply_placed(&window, 5, 5, 480, &mut anchor, None);
    assert_eq!(window.take(), [SizeOp::SetHeight(480), SizeOp::Fix(480)]);
}

#[test]
fn stale_placement_keeps_bounds_until_the_current_request_is_placed() {
    let window = SizeRecorder::new(true, true);
    let mut anchor = None;
    super::apply_placed(&window, 6, 5, 720, &mut anchor, None);
    assert_eq!(window.take(), []);
    super::resize_visible(&window, &window, placement::resize_request(6, 4, None, 480));
    super::apply_placed(&window, 6, 6, 480, &mut anchor, None);
    assert_eq!(
        window.take(),
        [
            SizeOp::Release,
            SizeOp::Send(480),
            SizeOp::SetHeight(480),
            SizeOp::Fix(480),
        ]
    );
}

#[test]
fn failed_placement_fixes_the_requested_height() {
    let generation = placement::Generation::default();
    let current = placement::advance(&generation);
    let (tx, rx) = mpsc::channel();
    tx.send(placement::resize_request(current, current, None, 1000))
        .unwrap();
    drop(tx);
    let replies = std::cell::RefCell::new(Vec::new());
    placement::worker_loop(
        rx,
        &generation,
        || None,
        |_| Err("hyprctl failed".into()),
        |placed, height, _, opening| replies.borrow_mut().push((placed, height, opening)),
    );
    // Without a placed frame the monitor is unknown: the old ceiling holds.
    assert_eq!(replies.take(), [(current, 720, false)]);
    let window = SizeRecorder::new(true, true);
    let mut anchor = None;
    super::apply_placed(&window, current, current, 1000, &mut anchor, None);
    assert_eq!(window.take(), [SizeOp::SetHeight(1000), SizeOp::Fix(1000)]);
}

#[test]
fn visible_resize_without_a_positioner_sizes_gtk_directly() {
    let unsupported = SizeRecorder::new(false, true);
    super::resize_visible(
        &unsupported,
        &unsupported,
        placement::resize_request(2, 1, None, 1000),
    );
    assert_eq!(
        unsupported.take(),
        [SizeOp::SetHeight(720), SizeOp::Fix(720)]
    );
    let refused = SizeRecorder::new(true, false);
    super::resize_visible(
        &refused,
        &refused,
        placement::resize_request(2, 1, None, 100),
    );
    assert_eq!(
        refused.take(),
        [
            SizeOp::Release,
            SizeOp::Send(100),
            SizeOp::SetHeight(180),
            SizeOp::Fix(180),
        ]
    );
}

#[test]
fn hidden_panel_is_sized_before_its_placement_is_queued() {
    let window = SizeRecorder::new(true, true);
    assert!(super::reposition(
        &window,
        &window,
        placement::click_request(3, None, 480),
    ));
    assert_eq!(
        window.take(),
        [SizeOp::Release, SizeOp::SetHeight(480), SizeOp::Send(480)]
    );
    let unsupported = SizeRecorder::new(false, true);
    assert!(!super::reposition(
        &unsupported,
        &unsupported,
        placement::click_request(3, None, 480),
    ));
    assert_eq!(
        unsupported.take(),
        [SizeOp::Release, SizeOp::SetHeight(480), SizeOp::Fix(480)]
    );
    // Before a frame bounds it by the monitor, a tall request opens GTK at the
    // old ceiling while the positioner still gets the full request.
    let tall = SizeRecorder::new(true, true);
    assert!(super::reposition(
        &tall,
        &tall,
        placement::click_request(3, None, 1400),
    ));
    assert_eq!(
        tall.take(),
        [SizeOp::Release, SizeOp::SetHeight(720), SizeOp::Send(1400)]
    );
}

#[test]
fn opening_rule_turns_off_omarchy_titlebars_only_while_the_plugin_is_loaded() {
    // Omarchy's floating workspace mode draws a 30 px hyprbars titlebar above the
    // popover; behind the bar it showed as a band in the gap below it.
    let monitors = monitors(
        r#"[{"name":"HDMI-A-1","x":1600,"y":0,"width":1920,"height":1080,"scale":1,"reserved":[0,26,0,0]}]"#,
    );
    let frame = placement::Frame {
        x: 3107,
        y: 33,
        height: 480,
    };
    let [titlebar_free, plain, still] = placement::lua_opening_rules(&monitors[0], &frame);
    let table = r#"{ name = "vpnt-tray", match = { class = "^(vpnt|dev\\.djalmajr\\.vpnt\\.panel)$", title = "^(VPN Tray)$" }, float = true, pin = true, monitor = "HDMI-A-1", size = { 320, 480 }, move = { 1507, 33 }, animation = "popin 100%" }"#;
    assert_eq!(
        titlebar_free,
        format!(
            r#"local rule = {table}; if hl.plugin and hl.plugin.hyprbars then rule["hyprbars:no_bar"] = true end; hl.window_rule(rule)"#
        )
    );
    assert_eq!(plain, placement::lua_opening_rule(&monitors[0], &frame));
    assert_eq!(plain, format!("hl.window_rule({table})"));
    assert_eq!(
        still,
        format!(
            "hl.window_rule({})",
            table.replace(r#", animation = "popin 100%""#, "")
        )
    );
}

#[test]
fn opening_rules_stop_at_the_first_one_hyprland_accepts() {
    let rules = ["first".to_owned(), "second".to_owned(), "third".to_owned()];
    let mut tried = Vec::new();
    assert_eq!(
        placement::first_accepted(&rules, |rule| {
            tried.push(rule.to_owned());
            if rule == "second" {
                Ok(())
            } else {
                Err(format!("refused {rule}"))
            }
        }),
        Ok(())
    );
    assert_eq!(tried, ["first", "second"]);
    let mut tried = Vec::new();
    assert_eq!(
        placement::first_accepted(&rules, |rule| {
            tried.push(rule.to_owned());
            Err(format!("refused {rule}"))
        }),
        Err("refused third".to_owned())
    );
    assert_eq!(tried, ["first", "second", "third"]);
    assert!(placement::first_accepted(&[], |_| Ok(())).is_err());
}

#[test]
fn the_typed_exit_reply_is_the_only_reply_that_closes_the_host() {
    use crate::{
        app::App,
        bridge::{QuitResult, QuitTargetView, Reply, exit_authorized, normalize_legacy_quit},
    };
    let snapshot = App::demo().snapshot();

    // A valid exit, carrying the normal snapshot, authorizes the close.
    let exit = Reply::exit_quit("exit".into(), snapshot.clone());
    assert!(exit_authorized(&exit));

    // A confirmation with fictional targets does not.
    let confirm = Reply::confirm_quit(
        "confirm".into(),
        snapshot.clone(),
        vec![
            QuitTargetView {
                id: "one".into(),
                name: "One".into(),
            },
            QuitTargetView {
                id: "two".into(),
                name: "Two".into(),
            },
        ],
    );
    assert!(!exit_authorized(&confirm));

    // An error never authorizes the close.
    let error = Reply::error("error".into(), "backend_unavailable");
    assert!(!exit_authorized(&error));

    // The common result of any other action cannot close the host either.
    let common = Reply::from_result("common".into(), Ok(snapshot.clone()));
    assert!(!exit_authorized(&common));

    // Hostile synthetic replies: the typed exit mark with an error attached,
    // or a confirmation with an error attached, never authorize the close.
    let exit_with_error = Reply {
        error: Some("backend_unavailable".into()),
        quit: Some(QuitResult::Exit {}),
        snapshot: Some(snapshot.clone()),
        ..Reply::default()
    };
    assert!(!exit_authorized(&exit_with_error));
    let confirm_with_error = Reply {
        error: Some("backend_unavailable".into()),
        quit: Some(QuitResult::Confirm {
            targets: vec![QuitTargetView {
                id: "one".into(),
                name: "One".into(),
            }],
        }),
        snapshot: Some(snapshot.clone()),
        ..Reply::default()
    };
    assert!(!exit_authorized(&confirm_with_error));

    // The legacy WebView call is retired at the boundary: it normalizes to
    // a selection query with no confirmed ids -- never an automatic
    // confirmation -- while the typed variants pass through unchanged.
    let normalized = normalize_legacy_quit(Command::Quit {});
    assert!(matches!(
        normalized,
        Command::RequestQuit {
            confirmed_ids: None
        }
    ));
    assert!(matches!(
        normalize_legacy_quit(Command::RequestQuit {
            confirmed_ids: None,
        }),
        Command::RequestQuit {
            confirmed_ids: None
        }
    ));
    assert!(matches!(
        normalize_legacy_quit(Command::RequestQuit {
            confirmed_ids: Some(vec!["one".into(), "two".into()]),
        }),
        Command::RequestQuit {
            confirmed_ids: Some(ids)
        } if ids.len() == 2 && ids[0] == "one" && ids[1] == "two"
    ));
    assert!(matches!(
        normalize_legacy_quit(Command::GetSnapshot {}),
        Command::GetSnapshot {}
    ));
    assert!(matches!(
        normalize_legacy_quit(Command::Hide {}),
        Command::Hide {}
    ));
    assert!(matches!(
        normalize_legacy_quit(Command::OpenProject {}),
        Command::OpenProject {}
    ));
    assert!(matches!(
        normalize_legacy_quit(Command::Resize { height: 320 }),
        Command::Resize { height: 320 }
    ));

    // The typed exit remains the only close: a reply to the normalized
    // legacy request that asks for confirmation with targets does not
    // close the host, and neither does a typed confirmation with an error.
    let legacy_confirm = Reply::confirm_quit(
        "legacy-query".into(),
        snapshot.clone(),
        vec![QuitTargetView {
            id: "one".into(),
            name: "One".into(),
        }],
    );
    assert!(!exit_authorized(&legacy_confirm));
}

#[test]
fn the_request_quit_budget_matches_the_interactive_category() {
    use crate::desktop_actor::Actor;
    use std::sync::atomic::AtomicU64;
    let (send, receive) = mpsc::sync_channel(1);
    let actor = Actor {
        input: send,
        intent: Arc::new(AtomicU64::new(1)),
        presence: Arc::default(),
        idle_cycles: Arc::new(AtomicU64::new(0)),
    };
    let body = serde_json::json!({"id":"fixture","command":{"type":"request_quit"}}).to_string();
    let received = Instant::now();
    actor
        .send(crate::bridge::parse_request(&body).unwrap(), received)
        .unwrap();
    let work = receive.try_recv().unwrap();
    assert_eq!(
        work.expires.duration_since(received),
        Duration::from_secs(119)
    );
}

// The tray context menu (VPT-85): pure model and dispatch, no display.
use tray_menu::{MenuAction, MenuEntry, MenuModel, TrayMenuState};

fn menu_model_of(
    snapshot: &crate::model::Snapshot,
    locale: crate::localization::Locale,
    quit_armed: bool,
) -> MenuModel {
    MenuModel::from_snapshot(
        Some(snapshot),
        &tray_menu::messages(locale).unwrap(),
        quit_armed,
        false,
    )
}

fn menu_row_ids(model: &MenuModel) -> Vec<String> {
    model
        .entries
        .iter()
        .map(|entry| match entry {
            MenuEntry::Item(item) => item.id.clone(),
            MenuEntry::Separator => "<separator>".to_owned(),
        })
        .collect()
}

fn menu_label<'a>(model: &'a MenuModel, id: &str) -> &'a str {
    &model.item(id).expect("menu row").label
}

struct MenuRecorder {
    sent: Vec<String>,
    events: Vec<String>,
}

fn run_menu_dispatch(action: MenuAction, recorder: &mut MenuRecorder) {
    use std::{cell::RefCell, rc::Rc};
    let events = Rc::new(RefCell::new(Vec::new()));
    let open_events = Rc::clone(&events);
    let script_events = Rc::clone(&events);
    tray_menu::dispatch(
        action,
        &mut |command| {
            recorder.sent.push(match &command {
                Command::Toggle { id } => format!("toggle:{id}"),
                Command::DisconnectAll {} => "disconnect-all".to_owned(),
                _ => "other".to_owned(),
            });
        },
        &mut move || open_events.borrow_mut().push("open".to_owned()),
        &mut move |script| script_events.borrow_mut().push(format!("script:{script}")),
    );
    recorder.events.append(&mut events.borrow_mut());
}

#[test]
fn menu_model_lists_every_vpn_with_its_state_label() {
    use crate::localization::Locale;
    use crate::model::VpnKind::Ssl;
    use crate::session::ConnectionState::{Connected, Dropped, Off};
    let mut casa = tray_view("a", Ssl, Connected, &[1]);
    casa.profile.name = "Casa".into();
    let mut hostile = tray_view("b", Ssl, Dropped, &[2]);
    hostile.profile.name = "Trabalho\n\u{7}".into();
    let snap = tray_snapshot(vec![casa, hostile]);
    let model = menu_model_of(&snap, Locale::PtBr, true);
    assert_eq!(
        menu_row_ids(&model),
        [
            "toggle:a",
            "toggle:b",
            "<separator>",
            "disconnect-all",
            "open-panel",
            "preferences",
            "<separator>",
            "quit"
        ]
    );
    assert_eq!(menu_label(&model, "toggle:a"), "Casa — Conectado");
    // Control characters in a profile name never reach the label, and a
    // dropped tunnel never reads as off.
    assert_eq!(menu_label(&model, "toggle:b"), "Trabalho — A conexão caiu");
    assert!(!menu_label(&model, "toggle:b").contains("Desligado"));
    // Boundary: an empty name falls back to the profile id, never blank.
    let mut unnamed = tray_view("c", Ssl, Off, &[]);
    unnamed.profile.name = "\n".into();
    let model = menu_model_of(&tray_snapshot(vec![unnamed]), Locale::PtBr, true);
    assert_eq!(menu_label(&model, "toggle:c"), "c — Desligado");
}

#[test]
fn menu_model_shows_the_approval_terminal_title_for_an_approval_not_received_failure() {
    use crate::helper::protocol::{ErrorCode, Step};
    use crate::localization::Locale;
    use crate::model::{FailureView, VpnKind::Ssl};
    use crate::session::ConnectionState::CredentialsRejected;
    for locale in [Locale::PtBr, Locale::EnUs] {
        let mut view = tray_view("a", Ssl, CredentialsRejected, &[1]);
        view.profile.name = "Casa".into();
        view.failure = Some(FailureView {
            code: ErrorCode::ApprovalNotReceived,
            step: Step::Tunnel,
            conflict: None,
        });
        let model = menu_model_of(&tray_snapshot(vec![view]), locale, true);
        let expected_title = locale.native().approval_terminal_title;
        assert_eq!(
            menu_label(&model, "toggle:a"),
            format!("Casa — {expected_title}"),
            "{}",
            locale.code()
        );
        assert!(model.item("toggle:a").unwrap().enabled);
    }
    // Any other failure keeps the generic state label.
    let mut view = tray_view("a", Ssl, CredentialsRejected, &[1]);
    view.profile.name = "Casa".into();
    view.failure = Some(FailureView {
        code: ErrorCode::InvalidSecret,
        step: Step::Tunnel,
        conflict: None,
    });
    let model = menu_model_of(&tray_snapshot(vec![view]), Locale::PtBr, true);
    assert_eq!(menu_label(&model, "toggle:a"), "Casa — Não conectou");
    // A locale switch relabels the row through the same rebuilt texts.
    let mut view = tray_view("a", Ssl, CredentialsRejected, &[1]);
    view.profile.name = "Casa".into();
    view.failure = Some(FailureView {
        code: ErrorCode::ApprovalNotReceived,
        step: Step::Tunnel,
        conflict: None,
    });
    let mut state = TrayMenuState::new(Locale::PtBr);
    state.note_snapshot(tray_snapshot(vec![view]));
    assert_eq!(
        menu_label(&state.model(), "toggle:a"),
        "Casa — Aprovação não recebida"
    );
    assert!(state.set_locale(Locale::EnUs));
    assert_eq!(
        menu_label(&state.model(), "toggle:a"),
        "Casa — Approval not received"
    );
}

#[test]
fn menu_model_omits_the_vpn_section_when_there_are_no_profiles() {
    use crate::localization::Locale;
    let model = menu_model_of(&tray_snapshot(vec![]), Locale::PtBr, false);
    assert_eq!(
        menu_row_ids(&model),
        [
            "disconnect-all",
            "open-panel",
            "preferences",
            "<separator>",
            "quit"
        ]
    );
    assert!(!model.item("disconnect-all").unwrap().enabled);
    assert!(!model.item("quit").unwrap().enabled);
    // No snapshot yet: the same fixed section, Quit still disarmed.
    let fresh = MenuModel::from_snapshot(
        None,
        &tray_menu::messages(Locale::EnUs).unwrap(),
        false,
        false,
    );
    assert_eq!(menu_row_ids(&fresh), menu_row_ids(&model));
}

#[test]
fn menu_model_disables_disconnect_all_when_nothing_is_active() {
    use crate::localization::Locale;
    use crate::model::VpnKind::Ssl;
    use crate::session::ConnectionState::*;
    for state in [Off, MissingSecret, Dropped, Disconnecting] {
        let snap = tray_snapshot(vec![tray_view("a", Ssl, state, &[1])]);
        let model = menu_model_of(&snap, Locale::PtBr, true);
        assert!(
            !model.item("disconnect-all").unwrap().enabled,
            "{state:?} is not active"
        );
    }
    for state in [Connecting, Connected, AwaitingApproval, Verifying] {
        let snap = tray_snapshot(vec![tray_view("a", Ssl, state, &[1])]);
        let model = menu_model_of(&snap, Locale::PtBr, true);
        assert!(
            model.item("disconnect-all").unwrap().enabled,
            "{state:?} is active"
        );
    }
}

#[test]
fn menu_model_enables_disconnect_all_only_when_waiting() {
    use crate::localization::Locale;
    use crate::model::VpnKind::Ssl;
    use crate::session::ConnectionState::Dropped;
    // A dropped VPN carrying `retry_at` is waiting for an automatic try:
    // Disconnect all acts on it, even with nothing active.
    let mut waiting = tray_view("a", Ssl, Dropped, &[1]);
    waiting.retry_at = Some(1_767_000_000);
    let snap = tray_snapshot(vec![waiting]);
    let model = menu_model_of(&snap, Locale::PtBr, true);
    assert!(
        model.item("disconnect-all").unwrap().enabled,
        "a waiting VPN enables Disconnect all"
    );
    // The same state without `retry_at` stays inactive.
    let snap = tray_snapshot(vec![tray_view("a", Ssl, Dropped, &[1])]);
    let model = menu_model_of(&snap, Locale::PtBr, true);
    assert!(!model.item("disconnect-all").unwrap().enabled);
}

#[test]
fn menu_model_disables_vpns_the_broker_cannot_toggle() {
    use crate::localization::Locale;
    use crate::model::VpnKind::Ssl;
    use crate::session::ConnectionState::*;
    // The states the broker refuses in `Toggle` (`src/app.rs`): the row is
    // disabled because the click could only be refused.
    for state in [Offline, HelperMissing, MissingProgram] {
        let snap = tray_snapshot(vec![tray_view("a", Ssl, state, &[1])]);
        let model = menu_model_of(&snap, Locale::PtBr, true);
        assert!(!model.item("toggle:a").unwrap().enabled, "{state:?}");
    }
    // Everything else stays clickable, transients and MissingSecret (which
    // opens the panel) included: the broker decides.
    for state in [
        Off,
        Connecting,
        AwaitingApproval,
        Verifying,
        Connected,
        Unresponsive,
        Reconnecting,
        Disconnecting,
        Dropped,
        CredentialsRejected,
        GatewayTimeout,
        MissingSecret,
        CleanupUnconfirmed,
    ] {
        let snap = tray_snapshot(vec![tray_view("a", Ssl, state, &[1])]);
        let model = menu_model_of(&snap, Locale::PtBr, true);
        assert!(model.item("toggle:a").unwrap().enabled, "{state:?}");
    }
}

#[test]
fn menu_dispatch_toggle_uses_the_profile_id_from_the_item() {
    use crate::localization::Locale;
    use crate::model::VpnKind::Ssl;
    use crate::session::ConnectionState::{Connected, Off};
    // Reordered list: the second row answers to its own id, not to the
    // position the first row occupied in an earlier snapshot.
    let snap = tray_snapshot(vec![
        tray_view("b", Ssl, Connected, &[1]),
        tray_view("a", Ssl, Off, &[2]),
    ]);
    let model = menu_model_of(&snap, Locale::PtBr, true);
    assert_eq!(menu_row_ids(&model)[0], "toggle:b");
    let action = tray_menu::resolve_action("toggle:a", &model);
    assert_eq!(action, MenuAction::Toggle("a".to_owned()));
    let mut recorder = MenuRecorder {
        sent: Vec::new(),
        events: Vec::new(),
    };
    run_menu_dispatch(action, &mut recorder);
    assert_eq!(recorder.sent, ["toggle:a"]);
    assert!(recorder.events.is_empty());
}

#[test]
fn menu_dispatch_ignores_unknown_and_stale_ids() {
    use crate::localization::Locale;
    use crate::model::VpnKind::Ssl;
    use crate::session::ConnectionState::Connected;
    let snap = tray_snapshot(vec![tray_view("a", Ssl, Connected, &[1])]);
    let model = menu_model_of(&snap, Locale::PtBr, true);
    for id in [
        "bogus",
        "",
        "quit ",
        "QUIT",
        "toggle:",
        "toggle:gone",
        "open",
    ] {
        assert_eq!(
            tray_menu::resolve_action(id, &model),
            MenuAction::Ignore,
            "{id:?}"
        );
    }
    // A profile removed between two replies: its old id is stale.
    let emptied = menu_model_of(&tray_snapshot(vec![]), Locale::PtBr, true);
    assert_eq!(
        tray_menu::resolve_action("toggle:a", &emptied),
        MenuAction::Ignore
    );
    let mut recorder = MenuRecorder {
        sent: Vec::new(),
        events: Vec::new(),
    };
    run_menu_dispatch(MenuAction::Ignore, &mut recorder);
    assert!(recorder.sent.is_empty() && recorder.events.is_empty());
}

#[test]
fn menu_dispatch_missing_secret_opens_the_panel() {
    use crate::localization::Locale;
    use crate::model::VpnKind::Ssl;
    use crate::session::ConnectionState::MissingSecret;
    let snap = tray_snapshot(vec![tray_view("a", Ssl, MissingSecret, &[1])]);
    let model = menu_model_of(&snap, Locale::PtBr, true);
    assert!(model.item("toggle:a").unwrap().enabled);
    let action = tray_menu::resolve_action("toggle:a", &model);
    assert_eq!(action, MenuAction::OpenPanel);
    let mut recorder = MenuRecorder {
        sent: Vec::new(),
        events: Vec::new(),
    };
    run_menu_dispatch(action, &mut recorder);
    assert_eq!(recorder.events, ["open"]);
    assert!(recorder.sent.is_empty(), "no Toggle reaches the actor");
}

#[test]
fn menu_dispatch_disconnect_all_open_panel_and_preferences() {
    use crate::localization::Locale;
    use crate::model::VpnKind::Ssl;
    use crate::session::ConnectionState::Connected;
    let snap = tray_snapshot(vec![tray_view("a", Ssl, Connected, &[1])]);
    let model = menu_model_of(&snap, Locale::PtBr, true);
    let mut recorder = MenuRecorder {
        sent: Vec::new(),
        events: Vec::new(),
    };
    run_menu_dispatch(
        tray_menu::resolve_action("disconnect-all", &model),
        &mut recorder,
    );
    assert_eq!(recorder.sent, ["disconnect-all"]);
    run_menu_dispatch(
        tray_menu::resolve_action("open-panel", &model),
        &mut recorder,
    );
    assert_eq!(recorder.events, ["open"]);
    run_menu_dispatch(
        tray_menu::resolve_action("preferences", &model),
        &mut recorder,
    );
    // Slice 1: the panel opens first, then the WebView event fires.
    assert_eq!(
        recorder.events,
        [
            "open",
            "open",
            "script:window.dispatchEvent(new CustomEvent('vpnt:preferences'))"
        ]
    );
}

#[test]
fn quit_from_menu_dispatches_vpnt_quit_and_never_exits_directly() {
    use crate::localization::Locale;
    let model = menu_model_of(&tray_snapshot(vec![]), Locale::PtBr, true);
    let action = tray_menu::resolve_action("quit", &model);
    assert_eq!(action, MenuAction::Quit);
    let mut recorder = MenuRecorder {
        sent: Vec::new(),
        events: Vec::new(),
    };
    run_menu_dispatch(action, &mut recorder);
    assert_eq!(
        recorder.events,
        ["script:window.dispatchEvent(new CustomEvent('vpnt:quit'))"]
    );
    assert!(
        recorder.sent.is_empty(),
        "the menu sends no command and exits nothing by itself"
    );
}

#[test]
fn quit_reply_confirm_or_error_from_menu_opens_the_panel() {
    use crate::bridge::QuitResult;
    fn quit_request(id: &str) -> Request {
        Request {
            id: id.to_owned(),
            command: Command::RequestQuit {
                confirmed_ids: None,
            },
            locale: None,
        }
    }
    fn quit_reply(id: &str, quit: Option<QuitResult>, error: Option<&str>) -> Reply {
        Reply {
            id: id.to_owned(),
            error: error.map(str::to_owned),
            quit,
            ..Reply::default()
        }
    }
    let mut tracker = tray_menu::MenuQuitTracker::default();
    let t0 = Instant::now();
    // A quit the panel itself started is not a menu quit.
    tracker.note_request(&quit_request("panel"), t0);
    assert!(!tracker.needs_panel(&quit_reply(
        "panel",
        Some(QuitResult::Confirm { targets: vec![] }),
        None
    )));
    // Menu origin: Confirm opens the panel, exactly once.
    tracker.note_menu_quit(t0);
    tracker.note_request(&quit_request("q1"), t0 + Duration::from_millis(50));
    let confirm = quit_reply("q1", Some(QuitResult::Confirm { targets: vec![] }), None);
    assert!(tracker.needs_panel(&confirm));
    assert!(
        !tracker.needs_panel(&confirm),
        "consumed: no second opening"
    );
    // Menu origin: an error opens the panel too.
    tracker.note_menu_quit(t0);
    tracker.note_request(&quit_request("q2"), t0 + Duration::from_millis(50));
    assert!(tracker.needs_panel(&quit_reply("q2", None, Some("unavailable"))));
    // Menu origin: the typed Exit never opens anything (the host exits).
    tracker.note_menu_quit(t0);
    tracker.note_request(&quit_request("q3"), t0 + Duration::from_millis(50));
    assert!(!tracker.needs_panel(&quit_reply("q3", Some(QuitResult::Exit {}), None)));
    // Menu origin: a request that never reached the actor opens the panel
    // at once and leaves nothing pending to answer later.
    tracker.note_menu_quit(t0);
    tracker.note_request(&quit_request("q4"), t0 + Duration::from_millis(50));
    assert!(tracker.note_send_failure("q4"));
    assert!(!tracker.needs_panel(&quit_reply("q4", None, Some("backend_unavailable"))));
}

#[test]
fn menu_quit_awaiting_expires_without_request_and_next_menu_quit_works() {
    use crate::bridge::QuitResult;
    fn quit_request(id: &str) -> Request {
        Request {
            id: id.to_owned(),
            command: Command::RequestQuit {
                confirmed_ids: None,
            },
            locale: None,
        }
    }
    fn confirm_reply(id: &str) -> Reply {
        Reply {
            id: id.to_owned(),
            quit: Some(QuitResult::Confirm { targets: vec![] }),
            ..Reply::default()
        }
    }
    let t0 = Instant::now();
    let mut tracker = tray_menu::MenuQuitTracker::default();
    // Control: a RequestQuit inside the deadline is the menu's.
    tracker.note_menu_quit(t0);
    tracker.note_request(
        &quit_request("fresh"),
        t0 + tray_menu::MENU_QUIT_AWAITING_TIMEOUT - Duration::from_millis(1),
    );
    assert!(tracker.needs_panel(&confirm_reply("fresh")));
    // The menu dispatched vpnt:quit but no RequestQuit ever arrived (no
    // listener): after the deadline the tracker must be disarmed, so the
    // panel's own later quit is not stolen as a menu quit.
    tracker.note_menu_quit(t0);
    let stale_at = t0 + tray_menu::MENU_QUIT_AWAITING_TIMEOUT;
    tracker.note_request(&quit_request("panel-later"), stale_at);
    assert!(
        !tracker.needs_panel(&confirm_reply("panel-later")),
        "an expired awaiting must not claim the panel's quit"
    );
    assert!(!tracker.note_send_failure("panel-later"));
    // And the next menu quit works normally.
    let t1 = stale_at + Duration::from_secs(1);
    tracker.note_menu_quit(t1);
    tracker.note_request(&quit_request("q-next"), t1 + Duration::from_millis(50));
    assert!(tracker.needs_panel(&confirm_reply("q-next")));
}

#[test]
fn menu_dispatch_refuses_disabled_fixed_items() {
    use crate::localization::Locale;
    use crate::model::VpnKind::Ssl;
    use crate::session::ConnectionState::Off;
    // Nothing active: "Desligar tudo" publishes disabled; a direct D-Bus
    // call naming it must be refused, not acted on.
    let snap = tray_snapshot(vec![tray_view("a", Ssl, Off, &[1])]);
    let model = menu_model_of(&snap, Locale::PtBr, true);
    assert!(!model.item("disconnect-all").unwrap().enabled);
    assert_eq!(
        tray_menu::resolve_action("disconnect-all", &model),
        MenuAction::Ignore
    );
    // Quit before the renderer armed it (no first snapshot yet) publishes
    // disabled and likewise refuses.
    let disarmed = menu_model_of(&snap, Locale::PtBr, false);
    assert!(!disarmed.item("quit").unwrap().enabled);
    assert_eq!(
        tray_menu::resolve_action("quit", &disarmed),
        MenuAction::Ignore
    );
    // Enabled fixed items keep acting exactly as before.
    assert_eq!(
        tray_menu::resolve_action("open-panel", &model),
        MenuAction::OpenPanel
    );
    assert_eq!(
        tray_menu::resolve_action("preferences", &model),
        MenuAction::Preferences
    );
    assert_eq!(tray_menu::resolve_action("quit", &model), MenuAction::Quit);
}

#[test]
fn quit_confirmation_disables_gated_items_until_the_dialog_closes() {
    use crate::bridge::QuitResult;
    use crate::model::VpnKind::Ssl;
    use crate::session::ConnectionState::Connected;
    fn quit_reply(quit: QuitResult, error: Option<&str>) -> Reply {
        Reply {
            id: "quit-reply".to_owned(),
            error: error.map(str::to_owned),
            quit: Some(quit),
            ..Reply::default()
        }
    }
    let confirm = || quit_reply(QuitResult::Confirm { targets: vec![] }, None);
    let mut state = TrayMenuState::default();
    state.arm_quit();
    state.note_snapshot(tray_snapshot(vec![tray_view("a", Ssl, Connected, &[1])]));
    // Control: with no dialog the gated items act.
    let control = state.model();
    assert!(control.item("toggle:a").unwrap().enabled);
    assert!(control.item("disconnect-all").unwrap().enabled);
    assert!(control.item("preferences").unwrap().enabled);
    assert_eq!(
        tray_menu::resolve_action("toggle:a", &control),
        MenuAction::Toggle("a".to_owned())
    );
    assert_eq!(
        tray_menu::resolve_action("disconnect-all", &control),
        MenuAction::DisconnectAll
    );
    assert_eq!(
        tray_menu::resolve_action("preferences", &control),
        MenuAction::Preferences
    );
    // A stray close before any confirmation is harmless and changes nothing.
    assert!(!state.close_quit_dialog());
    assert!(state.model().item("preferences").unwrap().enabled);
    // The Confirm reply marks the dialog open: VPN rows, Disconnect all and
    // Preferences publish disabled and resolve to Ignore (the same enabled
    // criterion), while Open panel and Quit keep acting.
    assert!(state.note_quit_reply(&confirm()));
    assert!(!state.note_quit_reply(&confirm()), "already marked");
    let gated = state.model();
    assert!(!gated.item("toggle:a").unwrap().enabled);
    assert!(!gated.item("disconnect-all").unwrap().enabled);
    assert!(!gated.item("preferences").unwrap().enabled);
    assert!(gated.item("open-panel").unwrap().enabled);
    assert!(gated.item("quit").unwrap().enabled);
    for id in ["toggle:a", "disconnect-all", "preferences"] {
        assert_eq!(
            tray_menu::resolve_action(id, &gated),
            MenuAction::Ignore,
            "{id} must not act under the confirmation"
        );
    }
    assert_eq!(
        tray_menu::resolve_action("open-panel", &gated),
        MenuAction::OpenPanel
    );
    assert_eq!(tray_menu::resolve_action("quit", &gated), MenuAction::Quit);
    // Closing the dialog (the UI's report; a navigation/reload discards the
    // page the same way) restores the menu, exactly once.
    assert!(state.close_quit_dialog());
    assert!(
        !state.close_quit_dialog(),
        "a duplicate close changes nothing"
    );
    let restored = state.model();
    assert!(restored.item("toggle:a").unwrap().enabled);
    assert!(restored.item("disconnect-all").unwrap().enabled);
    assert!(restored.item("preferences").unwrap().enabled);
    assert_eq!(
        tray_menu::resolve_action("toggle:a", &restored),
        MenuAction::Toggle("a".to_owned())
    );
    // Exit also clears the mark; a Confirm carrying an error never sets it.
    assert!(state.note_quit_reply(&confirm()));
    assert!(
        state.note_quit_reply(&quit_reply(QuitResult::Exit {}, None)),
        "Exit unmarks"
    );
    assert!(
        state.model().item("preferences").unwrap().enabled,
        "Exit unmarked"
    );
    let failed = quit_reply(QuitResult::Confirm { targets: vec![] }, Some("unavailable"));
    assert!(!state.note_quit_reply(&failed));
    assert!(
        state.model().item("preferences").unwrap().enabled,
        "an errored Confirm never marks"
    );
}

#[test]
fn menu_relabels_when_locale_changes_and_quit_starts_disabled_until_first_snapshot() {
    use crate::localization::Locale;
    use crate::model::VpnKind::Ssl;
    use crate::session::ConnectionState::Connected;
    let mut state = TrayMenuState::default();
    assert!(!state.model().item("quit").unwrap().enabled);
    assert!(state.arm_quit());
    assert!(!state.arm_quit(), "arming is one-shot");
    assert!(state.model().item("quit").unwrap().enabled);
    let mut view = tray_view("a", Ssl, Connected, &[1]);
    view.profile.name = "Casa".into();
    state.note_snapshot(tray_snapshot(vec![view]));
    let english = state.model();
    assert_eq!(menu_label(&english, "toggle:a"), "Casa — Connected");
    assert_eq!(menu_label(&english, "disconnect-all"), "Disconnect all");
    assert_eq!(menu_label(&english, "open-panel"), "Open panel");
    assert_eq!(menu_label(&english, "quit"), "Quit");
    assert!(state.set_locale(Locale::PtBr));
    assert!(
        !state.set_locale(Locale::PtBr),
        "same locale relabels nothing"
    );
    let portuguese = state.model();
    assert_eq!(menu_label(&portuguese, "toggle:a"), "Casa — Conectado");
    assert_eq!(menu_label(&portuguese, "disconnect-all"), "Desligar tudo");
    assert_eq!(menu_label(&portuguese, "open-panel"), "Abrir painel");
    assert_eq!(menu_label(&portuguese, "preferences"), "Preferências");
    assert_eq!(menu_label(&portuguese, "quit"), "Sair");
    assert!(portuguese.item("quit").unwrap().enabled, "arming survives");
}

#[test]
fn menu_labels_follow_the_stamped_snapshot() {
    use crate::localization::Locale;
    use crate::model::VpnKind::Ssl;
    use crate::session::ConnectionState::Dropped;
    let view = || tray_view("b", Ssl, Dropped, &[7]);
    let mut routes = TrayRoutes::default();
    routes.note_reply(&mut snapshot_reply("r1", tray_snapshot(vec![view()])));
    routes.note_request(&tray_request("d1", dismiss("b", Dropped, 1, Some(7))));
    let mut reply = snapshot_reply("r2", tray_snapshot(vec![view()]));
    let (_route, stamped) = note_reply_for_menu(&mut routes, &mut reply);
    // The host hands the menu the reply's snapshot after the stamp: the
    // model's dismissal verdict is the panel's. Reading the routes'
    // pre-stamp clone instead would show `notice_dismissed == false` here.
    let stamped = stamped.expect("stamped snapshot syncs the menu");
    assert!(stamped.vpns[0].notice_dismissed);
    let model = menu_model_of(&stamped, Locale::PtBr, true);
    let row = model.item("toggle:b").unwrap();
    assert!(row.notice_dismissed);
    assert_eq!(row.label, "profile b — A conexão caiu");
}

#[test]
fn tray_catalogs_cover_every_state_and_read_quit_from_menus() {
    use crate::localization::Locale;
    use crate::model::VpnKind::Ssl;
    use crate::session::ConnectionState;
    let menus: serde_json::Value =
        serde_json::from_str(include_str!("../../ui/src/locales/menus.json")).unwrap();
    let all_states = [
        ConnectionState::Off,
        ConnectionState::Connecting,
        ConnectionState::AwaitingApproval,
        ConnectionState::Verifying,
        ConnectionState::Connected,
        ConnectionState::Unresponsive,
        ConnectionState::Reconnecting,
        ConnectionState::Disconnecting,
        ConnectionState::Dropped,
        ConnectionState::CredentialsRejected,
        ConnectionState::GatewayTimeout,
        ConnectionState::MissingSecret,
        ConnectionState::MissingProgram,
        ConnectionState::Offline,
        ConnectionState::HelperMissing,
        ConnectionState::CleanupUnconfirmed,
    ];
    for locale in [Locale::EnUs, Locale::PtBr] {
        let texts = tray_menu::messages(locale).unwrap();
        assert_eq!(texts.quit, menus[locale.code()]["quit"].as_str().unwrap());
        assert!(!texts.open_panel.trim().is_empty());
        for state in all_states {
            let snap = tray_snapshot(vec![tray_view("a", Ssl, state, &[1])]);
            let model = menu_model_of(&snap, locale, true);
            let label = menu_label(&model, "toggle:a");
            let state_text = label.rsplit(" — ").next().unwrap();
            assert!(!state_text.is_empty(), "{locale:?} {state:?}");
            assert_ne!(
                state_text,
                tray_menu::state_key(state),
                "{locale:?} {state:?} falls back to its key"
            );
        }
    }
}

// The host quit-dialog wiring (VPT-88 correction): each step the event loop
// performs — mark on the Confirm reply, unmark on the IPC report, unmark on
// an allowed navigation only — exercised through the same helpers the host
// arms call, with the menu model as the witness for mark and republish.
fn quit_reply_with(quit: crate::bridge::QuitResult, error: Option<&str>) -> Reply {
    Reply {
        id: "quit-reply".to_owned(),
        error: error.map(str::to_owned),
        quit: Some(quit),
        ..Reply::default()
    }
}

fn confirm_reply() -> Reply {
    quit_reply_with(crate::bridge::QuitResult::Confirm { targets: vec![] }, None)
}

fn marked_menu() -> tray_menu::TrayMenuState {
    use crate::model::VpnKind::Ssl;
    use crate::session::ConnectionState::Connected;
    let mut menu = tray_menu::TrayMenuState::default();
    menu.arm_quit();
    menu.note_snapshot(tray_snapshot(vec![tray_view("a", Ssl, Connected, &[1])]));
    assert!(menu.note_quit_reply(&confirm_reply()));
    assert!(!menu.model().item("preferences").unwrap().enabled);
    menu
}

#[test]
fn host_reply_confirm_marks_and_republishes_limited_menu() {
    use crate::model::VpnKind::Ssl;
    use crate::session::ConnectionState::Connected;
    // Without a snapshot the mark itself is the only reason to republish:
    // the reply route keeps the reading, but the menu must sync limited.
    let mut routes = TrayRoutes::default();
    let mut menu = tray_menu::TrayMenuState::default();
    menu.arm_quit();
    menu.note_snapshot(tray_snapshot(vec![tray_view("a", Ssl, Connected, &[1])]));
    let mut reply = confirm_reply();
    let (route, sync_menu) = dispatch_reply_to_tray(&mut routes, &mut menu, &mut reply);
    assert_eq!(route, Route::Keep);
    assert!(sync_menu, "the mark changed: the menu must republish");
    let model = menu.model();
    assert!(!model.item("toggle:a").unwrap().enabled);
    assert!(!model.item("disconnect-all").unwrap().enabled);
    assert!(!model.item("preferences").unwrap().enabled);
    assert!(model.item("open-panel").unwrap().enabled);
    // The production Confirm carries a snapshot: the sync comes from the
    // snapshot branch and still publishes the limited menu, once.
    let mut routes = TrayRoutes::default();
    let mut menu = tray_menu::TrayMenuState::default();
    menu.arm_quit();
    let mut reply = confirm_reply();
    reply.snapshot = Some(tray_snapshot(vec![tray_view("a", Ssl, Connected, &[1])]));
    let (route, sync_menu) = dispatch_reply_to_tray(&mut routes, &mut menu, &mut reply);
    assert_eq!(route, Route::Publish(icon::TrayState::Connected));
    assert!(sync_menu);
    assert!(!menu.model().item("preferences").unwrap().enabled);
    assert!(!menu.model().item("toggle:a").unwrap().enabled);
}

#[test]
fn host_reply_confirm_with_error_does_not_mark() {
    use crate::bridge::QuitResult;
    use crate::model::VpnKind::Ssl;
    use crate::session::ConnectionState::Connected;
    // No snapshot: an errored Confirm neither marks nor republishes.
    let mut routes = TrayRoutes::default();
    let mut menu = tray_menu::TrayMenuState::default();
    menu.arm_quit();
    menu.note_snapshot(tray_snapshot(vec![tray_view("a", Ssl, Connected, &[1])]));
    let mut reply = quit_reply_with(QuitResult::Confirm { targets: vec![] }, Some("unavailable"));
    let (route, sync_menu) = dispatch_reply_to_tray(&mut routes, &mut menu, &mut reply);
    assert_eq!(route, Route::Publish(icon::TrayState::Warning));
    assert!(!sync_menu, "nothing marked and no snapshot: no republish");
    assert!(menu.model().item("preferences").unwrap().enabled);
    // With a snapshot the menu syncs from it, still unmarked.
    let mut routes = TrayRoutes::default();
    let mut menu = tray_menu::TrayMenuState::default();
    menu.arm_quit();
    let mut reply = quit_reply_with(QuitResult::Confirm { targets: vec![] }, Some("unavailable"));
    reply.snapshot = Some(tray_snapshot(vec![tray_view("a", Ssl, Connected, &[1])]));
    let (_route, sync_menu) = dispatch_reply_to_tray(&mut routes, &mut menu, &mut reply);
    assert!(sync_menu, "the snapshot syncs");
    assert!(
        menu.model().item("preferences").unwrap().enabled,
        "an errored Confirm never marks"
    );
}

#[test]
fn host_reply_exit_unmarks_and_republishes() {
    use crate::bridge::QuitResult;
    use crate::model::VpnKind::Ssl;
    use crate::session::ConnectionState::Connected;
    // Marked, then the Exit reply: the mark clears and the menu republishes
    // even without a snapshot to sync from.
    let mut routes = TrayRoutes::default();
    let mut menu = marked_menu();
    let mut reply = quit_reply_with(QuitResult::Exit {}, None);
    let (route, sync_menu) = dispatch_reply_to_tray(&mut routes, &mut menu, &mut reply);
    assert_eq!(route, Route::Keep);
    assert!(sync_menu, "Exit cleared the mark: republish");
    assert!(menu.model().item("preferences").unwrap().enabled);
    // The production Exit carries the final snapshot: sync once, unmarked.
    let mut routes = TrayRoutes::default();
    let mut menu = marked_menu();
    let mut reply = quit_reply_with(QuitResult::Exit {}, None);
    reply.snapshot = Some(tray_snapshot(vec![tray_view("a", Ssl, Connected, &[1])]));
    let (route, sync_menu) = dispatch_reply_to_tray(&mut routes, &mut menu, &mut reply);
    assert_eq!(route, Route::Publish(icon::TrayState::Connected));
    assert!(sync_menu);
    assert!(menu.model().item("preferences").unwrap().enabled);
}

#[test]
fn host_ipc_quit_dialog_closed_unmarks_and_republishes() {
    let mut menu = marked_menu();
    // Any other command leaves the mark (and the menu) alone.
    assert!(!note_ipc_quit_dialog_closed(&mut menu, &Command::Hide {}));
    assert!(!menu.model().item("preferences").unwrap().enabled);
    // The IPC report unmarks and republishes exactly once.
    assert!(note_ipc_quit_dialog_closed(
        &mut menu,
        &Command::QuitDialogClosed {}
    ));
    assert!(menu.model().item("preferences").unwrap().enabled);
    assert!(
        !note_ipc_quit_dialog_closed(&mut menu, &Command::QuitDialogClosed {}),
        "a duplicate report republishes nothing"
    );
}

#[test]
fn host_ipc_close_without_open_confirmation_does_not_republish() {
    use crate::model::VpnKind::Ssl;
    use crate::session::ConnectionState::Connected;
    let mut menu = tray_menu::TrayMenuState::default();
    menu.arm_quit();
    menu.note_snapshot(tray_snapshot(vec![tray_view("a", Ssl, Connected, &[1])]));
    assert!(menu.model().item("preferences").unwrap().enabled);
    assert!(!note_ipc_quit_dialog_closed(
        &mut menu,
        &Command::QuitDialogClosed {}
    ));
    assert!(menu.model().item("preferences").unwrap().enabled);
}

#[test]
fn host_allowed_navigation_unmarks_and_republishes() {
    let mut menu = marked_menu();
    assert!(note_navigation_for_menu(&mut menu));
    assert!(menu.model().item("preferences").unwrap().enabled);
    assert!(
        !note_navigation_for_menu(&mut menu),
        "already clear: nothing to republish"
    );
}

#[test]
fn host_refused_navigation_does_not_unmark() {
    use std::cell::Cell;
    // The same trusted-origin criterion as before: empty, about:blank, a
    // trusted-looking origin with another path, and any foreign origin.
    for url in [
        "",
        "about:blank",
        "vpnt://localhost/other.html",
        "https://example.com/index.html",
    ] {
        let mut menu = marked_menu();
        let navigated = Cell::new(false);
        let allowed = navigation_decision(url, || navigated.set(true));
        assert!(!allowed, "{url:?} must be refused");
        assert!(!navigated.get(), "{url:?} must not report a navigation");
        // The loop unmarks only on the reported event; none arrived, so
        // the dialog — and its limited menu — survive the refused attempt.
        if navigated.get() {
            note_navigation_for_menu(&mut menu);
        }
        assert!(
            !menu.model().item("preferences").unwrap().enabled,
            "{url:?} left the mark in place"
        );
    }
}

#[test]
fn allowed_navigation_without_mark_does_not_republish() {
    use crate::model::VpnKind::Ssl;
    use crate::session::ConnectionState::Connected;
    use std::cell::Cell;
    for url in ["vpnt://localhost/index.html", "vpnt://localhost/"] {
        let mut menu = tray_menu::TrayMenuState::default();
        menu.arm_quit();
        menu.note_snapshot(tray_snapshot(vec![tray_view("a", Ssl, Connected, &[1])]));
        let navigated = Cell::new(false);
        assert!(
            navigation_decision(url, || navigated.set(true)),
            "{url:?} is allowed"
        );
        assert!(navigated.get(), "{url:?} reports the navigation");
        assert!(
            !note_navigation_for_menu(&mut menu),
            "{url:?}: nothing marked, no republish"
        );
        assert!(menu.model().item("preferences").unwrap().enabled);
    }
}
