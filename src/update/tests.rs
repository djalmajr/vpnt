use super::{curl::address, *};
use crate::bridge::Command;
use serde_json::json;
use std::{
    io::{self, Read},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc::{self, Receiver, Sender},
    },
    time::{Duration, Instant},
};

const SECOND: Duration = Duration::from_secs(1);

fn version(text: &str) -> Version {
    Version::parse(text).unwrap()
}

fn release(tag: &str) -> String {
    json!({"tag_name": tag, "draft": false, "prerelease": false}).to_string()
}

/// A release without a package.
fn announced(text: &str) -> Release {
    Release {
        version: version(text),
        package: None,
    }
}

fn view(state: &State) -> serde_json::Value {
    serde_json::to_value(state.view()).unwrap()
}

mod decisions {
    use super::*;

    #[test]
    fn only_a_published_release_with_a_plain_tag_is_a_version() {
        // Real answers carry many more fields; none of them is read.
        let full = json!({
            "url": "https://example.com/api", "html_url": "https://example.com/evil",
            "tag_name": "v0.6.1", "draft": false, "prerelease": false, "assets": [{"id": 1}],
        });
        let found = parse_release(full.to_string().as_bytes()).unwrap();
        assert_eq!(found, announced("0.6.1"));
        assert_eq!(
            found.version.page(),
            "https://github.com/djalmajr/vpnt/releases/tag/v0.6.1"
        );
        assert_eq!(
            parse_release(release("v4294967295.0.10").as_bytes()),
            Ok(announced("4294967295.0.10"))
        );
        for tag in [
            "0.6.1",
            "v0.6",
            "v0.6.1.0",
            "v0.6.01",
            "v00.6.1",
            "v0.6.1-rc.1",
            "v0.6.1+build",
            "v+0.6.1",
            "v0.6.",
            "v 0.6.1",
            "v0.6.1\n",
            "V0.6.1",
            "vv0.6.1",
            "v-1.0.0",
            "",
            "v4294967296.0.0",
            "v0.6.\u{0661}",
        ] {
            assert_eq!(
                parse_release(release(tag).as_bytes()),
                Err(Failed),
                "{tag:?}"
            );
        }
        for body in [
            json!({"tag_name": "v9.0.0", "draft": true, "prerelease": false}).to_string(),
            json!({"tag_name": "v9.0.0", "draft": false, "prerelease": true}).to_string(),
            json!({"tag_name": "v9.0.0", "draft": false}).to_string(),
            json!({"tag_name": 9, "draft": false, "prerelease": false}).to_string(),
            json!({"draft": false, "prerelease": false}).to_string(),
            json!(["v9.0.0", false, false]).to_string(),
            r#"{"tag_name":"v9.0.0","draft":true,"draft":false,"prerelease":false}"#.into(),
            format!("{} {{}}", release("v9.0.0")),
            "null".into(),
            "<html>".into(),
            String::new(),
        ] {
            assert_eq!(parse_release(body.as_bytes()), Err(Failed), "{body}");
        }
    }

    fn with_assets(assets: serde_json::Value) -> Release {
        let answer = json!({
            "tag_name": "v0.6.1", "draft": false, "prerelease": false, "assets": assets,
        });
        parse_release(answer.to_string().as_bytes()).unwrap()
    }

    fn package_name(version: &str) -> String {
        if cfg!(target_os = "linux") {
            format!("vpnt-{version}-1-x86_64.pkg.tar.zst")
        } else {
            format!("VPN-Tray-v{version}.dmg")
        }
    }

    fn sidecar(name: &str) -> serde_json::Value {
        json!({"name": name, "size": 1, "digest": null})
    }

    #[test]
    fn the_package_is_the_one_asset_with_the_name_of_the_version() {
        let digits = "0123456789abcdef".repeat(4);
        let ours = |size: u64| {
            json!({
                "name": package_name("0.6.1"), "size": size, "digest": format!("sha256:{digits}"),
                "browser_download_url": "https://example.com/evil",
            })
        };
        let sums = json!({"name": "SHA256SUMS", "size": 86, "digest": null});
        for size in [1, 14_949_688, 209_715_200] {
            let mut assets = vec![sums.clone(), ours(size)];
            if cfg!(target_os = "linux") {
                assets.push(sidecar(&format!("{}.manifest", package_name("0.6.1"))));
                assets.push(sidecar(&format!("{}.manifest.sig", package_name("0.6.1"))));
                assets.push(sums.clone());
            }
            let found = with_assets(json!(assets));
            assert_eq!(found.version, version("0.6.1"));
            let package = found.package.unwrap();
            assert_eq!(package.version(), version("0.6.1"));
            assert_eq!(package.size(), size);
            let half = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
            assert_eq!(package.sha256()[..], half.repeat(4));
        }

        let changed = |field: &str, value: serde_json::Value| {
            let mut asset = ours(5);
            asset[field] = value;
            json!([asset])
        };
        let digest = |text: &str| changed("digest", json!(text));
        for assets in [
            json!([]),
            json!([sums]),
            json!([ours(5), ours(5)]),
            json!([ours(5), sums, ours(6)]),
            json!([ours(5), {"id": 1}]),
            json!([ours(5), 7]),
            json!([["VPN-Tray-v0.6.1.dmg", 5, format!("sha256:{digits}")]]),
            json!(null),
            json!("VPN-Tray-v0.6.1.dmg"),
            json!({"0": ours(5)}),
            changed("name", json!("VPN-Tray-v0.6.2.dmg")),
            changed("name", json!("vpn-tray-v0.6.1.dmg")),
            changed("name", json!("VPN-Tray-v0.6.1.dmg ")),
            changed("name", json!("../VPN-Tray-v0.6.1.dmg")),
            changed("size", json!(0)),
            changed("size", json!(209_715_201)),
            changed("size", json!(-5)),
            changed("size", json!(5.5)),
            changed("size", json!("5")),
            changed("digest", json!(null)),
            changed("digest", json!(5)),
            digest(&digits),
            digest(&format!("sha512:{digits}")),
            digest(&format!("sha256:{}", &digits[1..])),
            digest(&format!("sha256:{digits}0")),
            digest(&format!("sha256:{}g", &digits[1..])),
            digest(&format!("sha256:+{}", &digits[1..])),
            digest(&format!("sha256:{}\u{e9}", &digits[2..])),
            digest(""),
        ] {
            assert_eq!(with_assets(assets.clone()), announced("0.6.1"), "{assets}");
        }
        // Repeated fields, which a JSON value of this test cannot hold.
        let list = json!([ours(5)]).to_string();
        for assets in [
            format!("{list},\"assets\":{list}"),
            list.replacen('{', "{\"size\":5,", 1),
        ] {
            let body = format!(
                "{{\"tag_name\":\"v0.6.1\",\"draft\":false,\"prerelease\":false,\"assets\":{assets}}}"
            );
            assert_eq!(
                parse_release(body.as_bytes()),
                Ok(announced("0.6.1")),
                "{body}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_package_needs_manifest_and_signature_once_each() {
        let digits = "0123456789abcdef".repeat(4);
        let name = package_name("0.6.1");
        let ours = json!({
            "name": name, "size": 5, "digest": format!("sha256:{digits}"),
        });
        let manifest = sidecar(&format!("{name}.manifest"));
        let signature = sidecar(&format!("{name}.manifest.sig"));
        let other = sidecar(&format!("{}.manifest", package_name("0.6.2")));
        let found = with_assets(json!([ours.clone(), manifest.clone(), signature.clone()]));
        assert_eq!(found.version, version("0.6.1"));
        let package = found.package.unwrap();
        assert_eq!(package.version(), version("0.6.1"));
        assert_eq!(package.size(), 5);
        let half = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        assert_eq!(package.sha256()[..], half.repeat(4));
        for assets in [
            json!([ours.clone()]),
            json!([ours.clone(), manifest.clone()]),
            json!([ours.clone(), signature.clone()]),
            json!([
                ours.clone(),
                manifest.clone(),
                manifest.clone(),
                signature.clone()
            ]),
            json!([
                ours.clone(),
                manifest.clone(),
                signature.clone(),
                signature.clone()
            ]),
            json!([ours.clone(), other, signature.clone()]),
            json!([manifest.clone(), signature.clone()]),
        ] {
            assert_eq!(with_assets(assets.clone()), announced("0.6.1"), "{assets}");
        }
    }

    #[test]
    fn the_page_is_built_from_the_numbers() {
        assert_eq!(
            version("0.6.1").page(),
            "https://github.com/djalmajr/vpnt/releases/tag/v0.6.1"
        );
    }

    #[test]
    fn a_test_feed_is_http_on_a_literal_loopback_address() {
        assert_eq!(
            address(None).as_deref(),
            Some("https://api.github.com/repos/djalmajr/vpnt/releases/latest")
        );
        for feed in [
            "http://127.0.0.1:8765/latest.json",
            "http://127.9.9.9/latest",
            "http://[::1]:8765/latest",
            "http://[::1]/latest",
        ] {
            assert_eq!(address(Some(feed)).as_deref(), Some(feed));
        }
        for feed in [
            "https://127.0.0.1/latest",
            "http://localhost:8765/latest",
            "http://192.0.2.1/latest",
            "http://127.0.0.1:1@example.com/latest",
            "http://127.0.0.1.example.com/latest",
            "http://127.1/latest",
            "http://127.0.0.1/a b",
            "file:///etc/hosts",
            "",
        ] {
            assert_eq!(address(Some(feed)), None, "{feed}");
        }
    }

    #[test]
    fn the_saved_record_is_closed_bounded_and_keeps_every_choice() {
        for mode in [Mode::Notify, Mode::Off] {
            for snoozed in [None, Some(version("0.10.2"))] {
                let record = Record { mode, snoozed };
                let text = record.encode().unwrap();
                assert_eq!(Record::decode(text.as_bytes()), Some(record), "{text}");
            }
        }
        let valid = r#"{"mode":"off","snoozed":"0.6.1"}"#;
        let padded = |length: usize| format!("{valid}{}", " ".repeat(length - valid.len()));
        assert!(Record::decode(padded(1024).as_bytes()).is_some());
        assert_eq!(Record::decode(padded(1025).as_bytes()), None);
        for invalid in [
            "",
            "{}",
            "null",
            r#"["off","0.6.1"]"#,
            r#"{"mode":"auto"}"#,
            r#"{"mode":"off","path":"x"}"#,
            r#"{"mode":"off","snoozed":"0.6"}"#,
            r#"{"mode":"off","snoozed":"v0.6.1"}"#,
            r#"{"mode":"off"} {}"#,
        ] {
            assert_eq!(Record::decode(invalid.as_bytes()), None, "{invalid}");
        }
    }

    /// 0.5.0 refuses a preferences document with a field it does not know, so
    /// the choices about updates must stay out of that document.
    #[test]
    fn preferences_are_exchanged_with_0_5_0_in_both_directions() {
        use crate::preferences::{Preferences, ProbeInterval};
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        #[allow(dead_code)]
        struct Preferences050 {
            interval: u16,
            notify: bool,
            reconnect: bool,
            startup: bool,
        }
        let saved = r#"{"interval":30,"notify":false,"reconnect":true,"startup":false}"#;
        let preferences: Preferences = serde_json::from_str(saved).unwrap();
        assert_eq!(preferences.interval, ProbeInterval::THIRTY);
        assert!(!preferences.notify && preferences.reconnect && !preferences.startup);
        let written = serde_json::to_string(&preferences).unwrap();
        assert_eq!(written, saved);
        assert!(serde_json::from_str::<Preferences050>(&written).is_ok());
    }
}

mod states {
    use super::*;

    fn started(record: Record) -> (State, Instant) {
        let now = Instant::now();
        (State::new(version("0.9.0"), record, now), now)
    }

    /// A state whose explicit check just ended with `outcome`.
    fn checked(record: Record, outcome: Result<Version, Failed>) -> (State, Instant) {
        let (mut state, now) = started(record);
        state.request_check();
        assert!(state.begin(now));
        state.finish(now, 1_700_000_000, outcome);
        (state, now)
    }

    #[test]
    fn the_first_check_comes_after_30_seconds_then_1_hour_or_10_minutes() {
        let (mut state, start) = started(Record::default());
        assert_eq!(
            view(&state),
            json!({"mode": "notify", "status": "idle", "notice": false})
        );
        let mut last = start;
        for (outcome, pause) in [
            (Err(Failed), 30),
            (Ok(version("0.9.0")), 600),
            (Ok(version("0.10.0")), 3600),
            (Err(Failed), 3600),
            (Err(Failed), 600),
        ] {
            let due = last + Duration::from_secs(pause);
            assert_eq!(state.wake_at(), Some(due));
            assert!(!state.begin(due - Duration::from_millis(1)), "{pause}");
            assert!(state.begin(due), "{pause}");
            // The request takes some time; the pause counts from its end.
            last = due + SECOND;
            state.finish(last, 1, outcome);
        }
    }

    #[test]
    fn a_higher_version_compared_by_number_is_available() {
        let (state, _) = checked(Record::default(), Ok(version("0.10.0")));
        assert_eq!(
            view(&state),
            json!({"mode": "notify", "status": "available", "latest": "0.10.0",
                   "checkedAt": 1_700_000_000, "notice": true})
        );
        for same_or_lower in ["0.9.0", "0.8.99", "0.0.1"] {
            let (state, _) = checked(Record::default(), Ok(version(same_or_lower)));
            assert_eq!(
                view(&state),
                json!({"mode": "notify", "status": "current",
                       "checkedAt": 1_700_000_000, "notice": false})
            );
            assert_eq!(state.page(), None);
        }
    }

    #[test]
    fn a_running_check_and_a_failure_keep_what_is_known() {
        let (mut state, now) = checked(Record::default(), Ok(version("0.10.0")));
        // Automatic: neither the check nor its failure shows.
        let later = now + 3600 * SECOND;
        assert!(state.begin(later));
        assert_eq!(view(&state)["status"], "available");
        assert_eq!(view(&state)["latest"], "0.10.0");
        assert_eq!(view(&state)["notice"], true);
        state.finish(later, 1_700_003_600, Err(Failed));
        assert_eq!(view(&state)["status"], "available");
        assert_eq!(view(&state)["checkedAt"], 1_700_000_000);
        // Explicit: the failure is shown, and nothing else changes.
        state.request_check();
        assert!(state.begin(later));
        state.finish(later, 1_700_003_601, Err(Failed));
        assert_eq!(
            view(&state),
            json!({"mode": "notify", "status": "failed", "latest": "0.10.0",
                   "checkedAt": 1_700_000_000, "notice": true})
        );
        // A withdrawn release is no longer offered.
        state.request_check();
        assert!(state.begin(later));
        state.finish(later, 1_700_003_602, Ok(version("0.9.0")));
        assert_eq!(view(&state).get("latest"), None);
    }

    #[test]
    fn an_explicit_check_joins_the_automatic_one_and_shows_its_failure() {
        let (mut state, now) = started(Record::default());
        let due = now + 30 * SECOND;
        assert!(state.begin(due));
        assert_eq!(view(&state)["status"], "idle");
        state.request_check();
        assert_eq!(view(&state)["status"], "checking");
        assert!(!state.begin(due), "one request at a time");
        state.finish(due, 1, Err(Failed));
        assert_eq!(view(&state)["status"], "failed");
        assert!(!state.begin(due), "the join was not a second check");
    }

    #[test]
    fn off_makes_no_automatic_check_and_notify_makes_one_now() {
        let off = Record {
            mode: Mode::Off,
            snoozed: None,
        };
        let (mut state, now) = started(off);
        let year = now + 365 * 24 * 3600 * SECOND;
        assert_eq!(state.wake_at(), None);
        assert!(!state.begin(year));
        // Asked for, it still runs, and schedules nothing after it.
        for outcome in [Ok(version("0.10.0")), Err(Failed)] {
            state.request_check();
            assert!(state.begin(now));
            state.finish(now, 1, outcome);
            assert_eq!(state.wake_at(), None);
            assert!(!state.begin(year));
        }
        assert_eq!(view(&state)["latest"], "0.10.0");
        assert_eq!(view(&state)["notice"], false);
        state.set_mode(Mode::Notify, now + SECOND);
        assert_eq!(view(&state)["notice"], true);
        assert!(!state.begin(now));
        assert!(state.begin(now + SECOND));
        state.finish(now + SECOND, 2, Err(Failed));
        // The mode it already has does not ask again.
        state.set_mode(Mode::Notify, now + 2 * SECOND);
        assert!(!state.begin(now + 2 * SECOND));
        state.set_mode(Mode::Off, now + 2 * SECOND);
        assert!(!state.begin(year));
    }

    #[test]
    fn a_snooze_hides_its_version_until_a_higher_one_also_after_a_restart() {
        let (mut state, now) = checked(Record::default(), Ok(version("0.10.0")));
        for other in ["0.10.1", "0.9.0", "v0.10.0", "0.10", ""] {
            assert_eq!(state.snooze(other), Err(Failed), "{other}");
        }
        assert_eq!(view(&state)["notice"], true);
        assert_eq!(state.snooze("0.10.0"), Ok(()));
        assert_eq!(view(&state)["notice"], false);
        assert_eq!(view(&state)["latest"], "0.10.0");

        let saved = Record::decode(state.record().encode().unwrap().as_bytes()).unwrap();
        for (found, notice) in [("0.10.0", false), ("0.9.5", false), ("0.10.1", true)] {
            state.request_check();
            assert!(state.begin(now));
            state.finish(now, 1, Ok(version(found)));
            assert_eq!(view(&state)["notice"], notice, "{found}");
            let (restarted, _) = checked(saved, Ok(version(found)));
            assert_eq!(view(&restarted)["notice"], notice, "{found} restarted");
        }
        // Nothing is known yet, so there is nothing to hide.
        assert_eq!(started(Record::default()).0.snooze("0.9.0"), Err(Failed));
    }

    mod model {
        use super::*;
        use tear_pbt::{gens, prop_assert, prop_assert_eq, property};

        /// Any sequence of time, commands, answers and restarts keeps one
        /// request at a time, none by itself with the mode `off`, and a notice
        /// exactly for a version above every snoozed one.
        #[test]
        fn tear_updates_make_one_request_and_respect_off_and_snooze() {
            const FOUND: [&str; 4] = ["0.8.0", "0.9.1", "0.10.0", "1.0.0"];
            let action = gens::u16_range(0..=28_006).map(|n| (n % 7, n / 7));
            property(gens::vec(action, 0..=40), |_cx, actions| {
                let mut now = Instant::now();
                let mut state = State::new(version("0.9.0"), Record::default(), now);
                let (mut running, mut asked, mut off) = (false, false, false);
                let mut quiet_since = now;
                let mut latest: Option<Version> = None;
                let mut hidden: Option<Version> = None;
                for (kind, value) in actions {
                    match kind {
                        0 => now += Duration::from_secs(u64::from(value)),
                        1 => {
                            state.request_check();
                            asked = true;
                        }
                        2 => {
                            let turned_on = off && value % 2 == 0;
                            off = value % 2 == 1;
                            state.set_mode(if off { Mode::Off } else { Mode::Notify }, now);
                            if turned_on && !running {
                                prop_assert!(state.wake_at() == Some(now));
                            }
                        }
                        3 => {
                            let shown = state.view().latest;
                            prop_assert_eq!(shown, latest.map(|v| v.to_string()));
                            let name = shown.unwrap_or_else(|| "0.10.0".into());
                            let accepted = state.snooze(&name).is_ok();
                            prop_assert_eq!(accepted, latest.is_some());
                            hidden = hidden.max(latest);
                        }
                        4 | 5 if running => {
                            let found = version(FOUND[usize::from(value) % 4]);
                            let answer = if kind == 4 { Ok(found) } else { Err(Failed) };
                            state.finish(now, 1, answer);
                            (running, asked) = (false, false);
                            quiet_since = now;
                            if answer.is_ok() {
                                latest = Some(found).filter(|v| *v > version("0.9.0"));
                            }
                        }
                        6 => {
                            state = State::new(version("0.9.0"), state.record(), now);
                            (running, asked, latest) = (false, false, None);
                            quiet_since = now;
                        }
                        _ => {}
                    }
                    // The thread looks whenever it is woken.
                    for _ in 0..2 {
                        let begun = state.begin(now);
                        if begun {
                            prop_assert!(!running);
                            prop_assert!(asked || !off);
                        } else if !running {
                            prop_assert!(!asked);
                            prop_assert!(
                                off || now.duration_since(quiet_since) < Duration::from_secs(3600)
                            );
                        }
                        running |= begun;
                    }
                    let notice = !off && latest.is_some() && latest > hidden;
                    prop_assert_eq!(state.view().notice, notice);
                }
            });
        }
    }
}

/// A store in memory that outlives the service, as the saved one does.
#[derive(Clone, Default)]
struct Memory(Arc<Mutex<Option<String>>>);

impl Store for Memory {
    fn load(&mut self) -> Option<Record> {
        Record::decode(self.0.lock().unwrap().as_ref()?.as_bytes())
    }
    fn save(&mut self, record: &Record) -> Result<(), Failed> {
        *self.0.lock().unwrap() = Some(record.encode()?);
        Ok(())
    }
}

struct Refusing;

impl Store for Refusing {
    fn load(&mut self) -> Option<Record> {
        None
    }
    fn save(&mut self, _: &Record) -> Result<(), Failed> {
        Err(Failed)
    }
}

/// A network that says when it was asked and answers when the test does.
struct Scripted {
    asked: Sender<()>,
    answers: Receiver<Result<Version, Failed>>,
}

impl Fetch for Scripted {
    fn latest(&mut self, _: &AtomicBool) -> Result<Release, Failed> {
        self.asked.send(()).map_err(|_| Failed)?;
        let version = self.answers.recv().map_err(|_| Failed)??;
        Ok(announced(&version.to_string()))
    }
}

fn scripted() -> (Scripted, Receiver<()>, Sender<Result<Version, Failed>>) {
    let (asked, requests) = mpsc::channel();
    let (answer, answers) = mpsc::channel();
    (Scripted { asked, answers }, requests, answer)
}

fn wait_for(publisher: &Publisher, status: Status) -> UpdateView {
    let until = Instant::now() + 5 * SECOND;
    loop {
        let view = publisher.view();
        if view.status == status {
            return view;
        }
        assert!(Instant::now() < until, "{view:?} never became {status:?}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

mod services {
    use super::*;

    const CHECK: Command = Command::CheckUpdate {};

    fn next() -> Version {
        Version::current().next_patch()
    }

    #[test]
    fn closing_the_service_ends_its_sleeping_thread() {
        let (fetch, requests, answer) = scripted();
        let mut store = Memory::default();
        let off = Record {
            mode: Mode::Off,
            snoozed: None,
        };
        store.save(&off).unwrap();
        let mut updates = Updates::start(Box::new(store), fetch, |_| {}).unwrap();
        // The answer is seen only after the thread went back to sleep: it holds
        // the lock from one to the other. With `off`, nothing else wakes it.
        updates.dispatch(&CHECK);
        requests.recv_timeout(5 * SECOND).unwrap();
        answer.send(Ok(next())).unwrap();
        wait_for(&updates.publisher(), Status::Available);
        drop(updates);
        // The thread owns the other end, so it ended.
        assert_eq!(
            requests.recv_timeout(5 * SECOND),
            Err(mpsc::RecvTimeoutError::Disconnected)
        );
    }

    #[test]
    fn two_checks_at_once_are_one_request_and_its_answer_is_published() {
        let (fetch, requests, answer) = scripted();
        let mut updates = Updates::start(Box::new(Memory::default()), fetch, |_| {}).unwrap();
        let publisher = updates.publisher();
        assert_eq!(updates.dispatch(&CHECK), Some(Ok(())));
        assert_eq!(publisher.view().status, Status::Checking);
        requests.recv_timeout(5 * SECOND).unwrap();
        assert_eq!(updates.dispatch(&CHECK), Some(Ok(())));
        answer.send(Ok(next())).unwrap();
        let view = wait_for(&publisher, Status::Available);
        assert_eq!(view.latest, Some(next().to_string()));
        assert!(view.notice);
        let now = unix_seconds();
        assert!(
            view.checked_at
                .is_some_and(|at| (now - 5..=now).contains(&at))
        );
        assert!(requests.recv_timeout(SECOND / 5).is_err());
        assert_eq!(updates.dispatch(&Command::GetSnapshot {}), None);
    }

    #[test]
    fn the_thread_makes_the_automatic_check_only_when_it_is_due() {
        let start = |age: u64| {
            let (fetch, requests, answer) = scripted();
            let began = Instant::now() - Duration::from_secs(age);
            let state = State::new(Version::current(), Record::default(), began);
            let updates =
                Updates::with_state(state, Box::new(Memory::default()), fetch, |_| {}).unwrap();
            (updates, requests, answer)
        };
        let (_updates, requests, _answer) = start(31);
        requests.recv_timeout(5 * SECOND).unwrap();
        // It is waiting, and wakes by itself when the time comes.
        let (_updates, requests, _answer) = start(29);
        assert!(requests.recv_timeout(SECOND / 4).is_err());
        requests.recv_timeout(5 * SECOND).unwrap();
    }

    #[test]
    fn mode_and_snooze_survive_a_restart_and_an_invalid_record_is_replaced() {
        let store = Memory(Arc::new(Mutex::new(Some(r#"{"mode":"auto"}"#.into()))));
        let (fetch, requests, answer) = scripted();
        let mut updates = Updates::start(Box::new(store.clone()), fetch, |_| {}).unwrap();
        let publisher = updates.publisher();
        assert_eq!(publisher.view().mode, Mode::Notify);
        updates.dispatch(&CHECK);
        requests.recv_timeout(5 * SECOND).unwrap();
        answer.send(Ok(next())).unwrap();
        wait_for(&publisher, Status::Available);
        let snooze = |version: String| Command::SnoozeUpdate { version };
        assert_eq!(
            updates.dispatch(&snooze("999.0.0".into())),
            Some(Err("unavailable"))
        );
        assert_eq!(updates.dispatch(&snooze(next().to_string())), Some(Ok(())));
        let off = Command::SetUpdateMode { mode: Mode::Off };
        assert_eq!(updates.dispatch(&off), Some(Ok(())));
        drop(updates);

        let (fetch, requests, answer) = scripted();
        let mut updates = Updates::start(Box::new(store), fetch, |_| {}).unwrap();
        let publisher = updates.publisher();
        assert_eq!(publisher.view().mode, Mode::Off);
        // The thread is asleep with nothing to wait for.
        assert!(requests.recv_timeout(SECOND / 4).is_err());
        // Turning it on again checks now, not in 30 seconds.
        let notify = Command::SetUpdateMode { mode: Mode::Notify };
        assert_eq!(updates.dispatch(&notify), Some(Ok(())));
        requests.recv_timeout(5 * SECOND).unwrap();
        answer.send(Ok(next())).unwrap();
        assert!(!wait_for(&publisher, Status::Available).notice);
    }

    #[test]
    fn a_choice_that_was_not_saved_does_not_change_what_is_shown() {
        let (fetch, _requests, _answer) = scripted();
        let mut updates = Updates::start(Box::new(Refusing), fetch, |_| {}).unwrap();
        let off = Command::SetUpdateMode { mode: Mode::Off };
        assert_eq!(updates.dispatch(&off), Some(Err("preferences_unavailable")));
        assert_eq!(updates.publisher().view().mode, Mode::Notify);
    }

    #[test]
    fn the_page_opens_only_for_a_known_newer_version() {
        let opened = Arc::new(Mutex::new(Vec::new()));
        let record = opened.clone();
        let (fetch, requests, answer) = scripted();
        let mut updates = Updates::start(Box::new(Memory::default()), fetch, move |page| {
            record.lock().unwrap().push(page);
        })
        .unwrap();
        let open = Command::OpenRelease {};
        assert_eq!(updates.dispatch(&open), Some(Err("unavailable")));
        assert!(opened.lock().unwrap().is_empty());
        updates.dispatch(&CHECK);
        requests.recv_timeout(5 * SECOND).unwrap();
        answer.send(Ok(next())).unwrap();
        wait_for(&updates.publisher(), Status::Available);
        assert_eq!(updates.dispatch(&open), Some(Ok(())));
        let page = format!("https://github.com/djalmajr/vpnt/releases/tag/v{}", next());
        assert_eq!(*opened.lock().unwrap(), [page]);
    }
}

mod requests {
    use super::*;
    use tiny_http::{Header, Response, Server, StatusCode};

    type Body = Box<dyn Read + Send>;

    /// A local server that gives every request the same kind of answer.
    struct Site {
        server: Arc<Server>,
        hits: Arc<AtomicUsize>,
        headers: Arc<Mutex<Vec<(String, String)>>>,
    }

    impl Site {
        fn new(status: u16, body: impl Fn() -> Body + Send + 'static) -> Self {
            let server = Arc::new(Server::http("127.0.0.1:0").unwrap());
            let hits = Arc::new(AtomicUsize::new(0));
            let headers = Arc::new(Mutex::new(Vec::new()));
            let (site, count, seen) = (server.clone(), hits.clone(), headers.clone());
            std::thread::spawn(move || {
                for request in site.incoming_requests() {
                    count.fetch_add(1, Ordering::SeqCst);
                    *seen.lock().unwrap() = request
                        .headers()
                        .iter()
                        .map(|header| {
                            let name = header.field.as_str().as_str().to_ascii_lowercase();
                            (name, header.value.as_str().to_owned())
                        })
                        .collect();
                    // Followed, it would lead back here and count again.
                    let location = Header::from_bytes("Location", "/again").unwrap();
                    let response =
                        Response::new(StatusCode(status), vec![location], body(), None, None);
                    // The client may leave in the middle of the body.
                    let _ = request.respond(response);
                }
            });
            Self {
                server,
                hits,
                headers,
            }
        }

        fn text(status: u16, body: String) -> Self {
            Self::new(status, move || {
                Box::new(io::Cursor::new(body.clone().into_bytes()))
            })
        }

        fn ask(&self, total: Duration) -> Result<Version, Failed> {
            let port = self.server.server_addr().to_ip().unwrap().port();
            let mut curl = Curl {
                address: address(Some(&format!("http://127.0.0.1:{port}/latest"))),
                total,
                ..Curl::default()
            };
            curl.latest(&AtomicBool::new(false))
                .map(|release| release.version)
        }
    }

    impl Drop for Site {
        fn drop(&mut self) {
            self.server.unblock();
        }
    }

    /// Bytes without end, one block per `pause`.
    struct Endless(Duration);

    impl Read for Endless {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            std::thread::sleep(self.0);
            buffer.fill(b' ');
            Ok(buffer.len())
        }
    }

    #[test]
    fn only_a_200_answer_is_read_and_no_redirect_is_followed() {
        let body = release("v9.8.7");
        for (status, expected) in [
            (200, Ok(version("9.8.7"))),
            (201, Err(Failed)),
            (302, Err(Failed)),
            (404, Err(Failed)),
            (500, Err(Failed)),
        ] {
            let site = Site::text(status, body.clone());
            assert_eq!(site.ask(10 * SECOND), expected, "{status}");
            assert_eq!(site.hits.load(Ordering::SeqCst), 1, "{status}");
        }
    }

    #[test]
    fn a_body_of_1_mib_is_read_and_one_byte_more_is_a_failure() {
        let padded = |length: usize| {
            let release = release("v9.8.7");
            let padding = " ".repeat(length - release.len());
            release + &padding
        };
        let limit = Site::text(200, padded(1_048_576));
        assert_eq!(limit.ask(10 * SECOND), Ok(version("9.8.7")));
        let above = Site::text(200, padded(1_048_577));
        assert_eq!(above.ask(10 * SECOND), Err(Failed));
    }

    #[test]
    fn a_body_that_never_ends_stops_at_the_size_or_at_the_time() {
        let fast = Site::new(200, || Box::new(Endless(Duration::ZERO)));
        let start = Instant::now();
        assert_eq!(fast.ask(60 * SECOND), Err(Failed));
        assert!(start.elapsed() < 20 * SECOND, "the size ends it");

        let slow = Site::new(200, || Box::new(Endless(SECOND / 4)));
        let start = Instant::now();
        assert_eq!(slow.ask(SECOND), Err(Failed));
        let elapsed = start.elapsed();
        assert!(elapsed >= SECOND && elapsed < 6 * SECOND, "{elapsed:?}");
    }

    #[test]
    fn the_request_names_only_the_app_and_its_version() {
        let site = Site::text(200, release("v9.8.7"));
        site.ask(10 * SECOND).unwrap();
        let mut headers = site.headers.lock().unwrap().clone();
        headers.retain(|(name, _)| name != "host");
        headers.sort();
        let agent = format!("vpnt/{}", env!("CARGO_PKG_VERSION"));
        assert_eq!(
            headers,
            [
                ("accept".into(), "application/vnd.github+json".into()),
                ("user-agent".into(), agent),
            ]
        );
    }

    #[test]
    fn a_missing_program_or_a_refused_feed_is_a_failure() {
        let stop = AtomicBool::new(false);
        let mut missing = Curl {
            program: "/nonexistent/curl".into(),
            ..Curl::default()
        };
        assert_eq!(missing.latest(&stop), Err(Failed));
        let mut refused = Curl {
            address: address(Some("http://192.0.2.1/latest")),
            ..Curl::default()
        };
        assert_eq!(refused.latest(&stop), Err(Failed));
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    mod programs {
        use super::*;
        use std::{fs, path::PathBuf};

        /// A stand-in for curl in a directory of its own.
        struct Program(PathBuf);

        impl Program {
            fn new(script: &str) -> Self {
                static NEXT: AtomicUsize = AtomicUsize::new(0);
                let directory = std::env::temp_dir().join(format!(
                    "vpnt-update-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                fs::create_dir(&directory).unwrap();
                let program = Self(directory);
                crate::test_support::write_script(&program.path("curl"), script);
                program
            }

            fn path(&self, name: &str) -> PathBuf {
                self.0.join(name)
            }

            fn curl(&self, total: Duration) -> Curl {
                Curl {
                    program: self.path("curl"),
                    total,
                    ..Curl::default()
                }
            }

            /// The process the script wrote down, if it got that far.
            fn started(&self) -> Option<i32> {
                let text = fs::read_to_string(self.path("curl.pid")).ok()?;
                text.strip_suffix('\n')?.parse().ok()
            }

            /// The same, once it is there. Only a hang reaches the limit.
            fn pid(&self) -> i32 {
                let until = Instant::now() + 300 * SECOND;
                loop {
                    if let Some(pid) = self.started() {
                        return pid;
                    }
                    assert!(Instant::now() < until, "the program never started");
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }

        impl Drop for Program {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        /// A zombie still answers signal 0, so this is false until the reap.
        fn is_gone(pid: i32) -> bool {
            // SAFETY: signal 0 only checks whether the process exists.
            unsafe { libc::kill(pid, 0) != 0 }
        }

        const STUCK: &str = "#!/bin/sh\necho $$ > \"$0.pid\"\nexec /bin/sleep 600\n";

        #[test]
        fn curl_gets_fixed_arguments_and_an_empty_environment() {
            let program = Program::new(concat!(
                "#!/bin/sh\n/usr/bin/env > \"$0.env\"\nprintf '%s\\n' \"$@\" > \"$0.args\"\n",
                "printf '{\"tag_name\":\"v9.8.7\",\"draft\":false,\"prerelease\":false}200'\n"
            ));
            // The limits and the address are the ones of the running app.
            let mut curl = Curl {
                program: program.path("curl"),
                ..Curl::default()
            };
            assert_eq!(curl.latest(&AtomicBool::new(false)), Ok(announced("9.8.7")));
            let arguments = fs::read_to_string(program.path("curl.args")).unwrap();
            let agent = format!("vpnt/{}", env!("CARGO_PKG_VERSION"));
            assert_eq!(
                arguments.lines().collect::<Vec<_>>(),
                [
                    "-q",
                    "--silent",
                    "--globoff",
                    "--proto",
                    "=https",
                    "--max-redirs",
                    "0",
                    "--connect-timeout",
                    "10",
                    "--max-time",
                    "20",
                    "--header",
                    "Accept: application/vnd.github+json",
                    "--user-agent",
                    &agent,
                    "--write-out",
                    "%{http_code}",
                    "--url",
                    "https://api.github.com/repos/djalmajr/vpnt/releases/latest",
                ]
            );
            // The shell adds these by itself.
            let environment = fs::read_to_string(program.path("curl.env")).unwrap();
            for line in environment.lines() {
                let name = line.split('=').next().unwrap();
                assert!(matches!(name, "PWD" | "OLDPWD" | "SHLVL" | "_"), "{line}");
            }
        }

        #[test]
        fn a_program_that_ignores_its_limit_is_killed_and_reaped() {
            // A busy machine may need longer than the limit to start the
            // script. That proves nothing, so the next limit is twice as long.
            let mut limit = SECOND;
            let pid = loop {
                let program = Program::new(STUCK);
                let start = Instant::now();
                let mut curl = program.curl(limit);
                assert_eq!(curl.latest(&AtomicBool::new(false)), Err(Failed));
                // The program alone would take 600 s.
                assert!(start.elapsed() < limit + 300 * SECOND);
                if let Some(pid) = program.started() {
                    break pid;
                }
                limit *= 2;
            };
            assert!(is_gone(pid));
        }

        #[test]
        fn an_answer_with_a_failed_exit_is_refused() {
            let program = Program::new(concat!(
                "#!/bin/sh\n",
                "printf '{\"tag_name\":\"v9.8.7\",\"draft\":false,\"prerelease\":false}200'\nexit 28\n"
            ));
            let mut curl = program.curl(10 * SECOND);
            assert_eq!(curl.latest(&AtomicBool::new(false)), Err(Failed));
        }

        #[test]
        fn closing_the_service_does_not_wait_and_ends_the_request() {
            let program = Program::new(STUCK);
            let curl = program.curl(600 * SECOND);
            let mut updates = Updates::start(Box::new(Memory::default()), curl, |_| {}).unwrap();
            updates.dispatch(&Command::CheckUpdate {});
            let pid = program.pid();
            let start = Instant::now();
            drop(updates);
            // The program and the limit of the request take 600 s.
            assert!(start.elapsed() < 300 * SECOND);
            while !is_gone(pid) {
                assert!(start.elapsed() < 300 * SECOND, "the program is still there");
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }
}

#[test]
fn the_installation_has_a_closed_contract() {
    use super::{InstallFailure, InstallPhase, InstallTarget, InstallView};
    let phases = [
        InstallPhase::Downloading,
        InstallPhase::Checking,
        InstallPhase::Ready,
        InstallPhase::Disconnecting,
        InstallPhase::Installing,
        InstallPhase::Failed,
    ];
    assert_eq!(
        json!(phases),
        json!([
            "downloading",
            "checking",
            "ready",
            "disconnecting",
            "installing",
            "failed"
        ])
    );
    let failures = [
        InstallFailure::Download,
        InstallFailure::Damaged,
        InstallFailure::Untrusted,
        InstallFailure::System,
        InstallFailure::Location,
        InstallFailure::Space,
        InstallFailure::Install,
        InstallFailure::Vpn,
        InstallFailure::Restart,
        InstallFailure::Canceled,
        InstallFailure::Denied,
        InstallFailure::Dependency,
        InstallFailure::Busy,
    ];
    assert_eq!(
        json!(failures),
        json!([
            "download",
            "damaged",
            "untrusted",
            "system",
            "location",
            "space",
            "install",
            "vpn",
            "restart",
            "canceled",
            "denied",
            "dependency",
            "busy"
        ])
    );
    let mut view = InstallView {
        version: "0.6.1".into(),
        phase: InstallPhase::Ready,
        received: 5,
        size: 5,
        component: true,
        password: false,
        targets: vec![InstallTarget {
            id: "a".into(),
            name: "Matriz".into(),
            returns: false,
        }],
        reason: None,
    };
    assert_eq!(
        json!(view),
        json!({"version": "0.6.1", "phase": "ready", "received": 5, "size": 5, "component": true,
               "targets": [{"id": "a", "name": "Matriz", "returns": false}]})
    );
    view.password = true;
    assert_eq!(json!(view)["password"], true);
    view.password = false;
    view.phase = InstallPhase::Failed;
    view.targets.clear();
    view.reason = Some(InstallFailure::Vpn);
    assert_eq!(
        json!(view),
        json!({"version": "0.6.1", "phase": "failed", "received": 5, "size": 5, "component": true,
               "reason": "vpn"})
    );
}
