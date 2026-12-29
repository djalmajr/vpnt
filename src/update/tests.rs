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

    #[test]
    fn the_auto_record_is_closed_bounded_and_keeps_tried() {
        for auto in [
            AutoRecord {
                on: true,
                tried: Some(version("0.8.1")),
            },
            AutoRecord {
                on: false,
                tried: None,
            },
            AutoRecord {
                on: true,
                tried: None,
            },
        ] {
            let text = auto.encode().unwrap();
            assert_eq!(AutoRecord::decode(text.as_bytes()), Some(auto), "{text}");
        }
        assert_eq!(
            AutoRecord {
                on: true,
                tried: Some(version("0.8.1")),
            }
            .encode()
            .unwrap(),
            r#"{"on":true,"tried":"0.8.1"}"#
        );
        assert_eq!(AutoRecord::default().encode().unwrap(), r#"{"on":false}"#);
        let valid = r#"{"on":true}"#;
        let padded = |length: usize| format!("{valid}{}", " ".repeat(length - valid.len()));
        assert!(AutoRecord::decode(padded(1024).as_bytes()).is_some());
        assert_eq!(AutoRecord::decode(padded(1025).as_bytes()), None);
        for invalid in [
            "",
            "{}",
            "null",
            r#"["on"]"#,
            r#"{"on":true,"extra":1}"#,
            r#"{"on":"yes"}"#,
            r#"{"on":true,"tried":5}"#,
            r#"{"on":true,"tried":[1]}"#,
            r#"{"on":true,"tried":"0.8"}"#,
            r#"{"on":true,"tried":"v0.8.1"}"#,
            r#"{"on":true} {}"#,
            r#"{"tried":"0.8.1"}"#,
        ] {
            assert_eq!(AutoRecord::decode(invalid.as_bytes()), None, "{invalid}");
        }
    }

    #[test]
    fn the_stored_record_never_writes_auto_and_rejects_it() {
        assert_eq!(
            Record {
                mode: Mode::Auto,
                snoozed: None,
            }
            .encode()
            .unwrap(),
            r#"{"mode":"notify"}"#
        );
        assert_eq!(Record::decode(br#"{"mode":"auto"}"#), None);
        assert_eq!(Mode::Auto.name(), "auto");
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
    fn auto_checks_and_warns_like_notify_and_off_wins() {
        let now = Instant::now();
        let auto = AutoRecord {
            on: true,
            tried: None,
        };
        let notify = Record {
            mode: Mode::Notify,
            snoozed: None,
        };
        let (mut state, _) = (
            State::new_with_auto(version("0.9.0"), notify, auto, now),
            now,
        );
        assert_eq!(state.effective_mode(), Mode::Auto);
        assert_eq!(state.wake_at(), Some(now + 30 * SECOND));
        state.request_check();
        assert!(state.begin(now));
        state.finish(now, 1, Ok(version("0.10.0")));
        assert_eq!(state.view().mode, Mode::Auto);
        assert!(state.view().notice);
        assert_eq!(state.record().mode, Mode::Notify);
        // Off in the stored record wins over `on`.
        let off = Record {
            mode: Mode::Off,
            snoozed: None,
        };
        let state = State::new_with_auto(version("0.9.0"), off, auto, now);
        assert_eq!(state.effective_mode(), Mode::Off);
        assert_eq!(state.wake_at(), None);
        // Without `on`, `notify` stays `notify`.
        let state = State::new_with_auto(version("0.9.0"), notify, AutoRecord::default(), now);
        assert_eq!(state.effective_mode(), Mode::Notify);
        // Leaving `auto` writes `on: false` and keeps `tried`.
        let mut state = State::new_with_auto(version("0.9.0"), notify, auto, now);
        state.record_tried(version("0.8.1"));
        state.set_mode(Mode::Notify, now);
        assert_eq!(state.effective_mode(), Mode::Notify);
        assert_eq!(
            state.auto(),
            AutoRecord {
                on: false,
                tried: Some(version("0.8.1")),
            }
        );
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
                let (mut running, mut asked) = (false, false);
                let mut mode = Mode::Notify;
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
                            let modes = [Mode::Notify, Mode::Off, Mode::Auto];
                            let next_mode = modes[usize::from(value) % modes.len()];
                            let turned_on = mode == Mode::Off && next_mode != Mode::Off;
                            mode = next_mode;
                            state.set_mode(mode, now);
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
                            state = State::new_with_auto(
                                version("0.9.0"),
                                state.record(),
                                state.auto(),
                                now,
                            );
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
                            prop_assert!(asked || mode != Mode::Off);
                        } else if !running {
                            prop_assert!(!asked);
                            prop_assert!(
                                mode == Mode::Off
                                    || now.duration_since(quiet_since) < Duration::from_secs(3600)
                            );
                        }
                        running |= begun;
                    }
                    let notice = mode != Mode::Off && latest.is_some() && latest > hidden;
                    prop_assert_eq!(state.view().notice, notice);
                }
            });
        }
    }
}

/// A store in memory that outlives the service, as the saved one does.
#[derive(Clone, Default)]
struct Memory {
    record: Arc<Mutex<Option<String>>>,
    auto: Arc<Mutex<Option<String>>>,
    /// Each save attempt, in order: `"record"` or `"auto"`.
    writes: Arc<Mutex<Vec<&'static str>>>,
    fail_record: Arc<AtomicBool>,
    fail_auto: Arc<AtomicBool>,
}

impl Memory {
    fn with_record(text: &str) -> Self {
        Self {
            record: Arc::new(Mutex::new(Some(text.into()))),
            ..Self::default()
        }
    }

    fn auto_text(&self) -> Option<String> {
        self.auto.lock().unwrap().clone()
    }

    fn record_text(&self) -> Option<String> {
        self.record.lock().unwrap().clone()
    }

    fn set_fail_record(&self, fail: bool) {
        self.fail_record.store(fail, Ordering::SeqCst);
    }

    fn set_fail_auto(&self, fail: bool) {
        self.fail_auto.store(fail, Ordering::SeqCst);
    }
}

impl Store for Memory {
    fn load(&mut self) -> Option<Record> {
        Record::decode(self.record.lock().unwrap().as_ref()?.as_bytes())
    }
    fn save(&mut self, record: &Record) -> Result<(), Failed> {
        self.writes.lock().unwrap().push("record");
        if self.fail_record.load(Ordering::SeqCst) {
            return Err(Failed);
        }
        *self.record.lock().unwrap() = Some(record.encode()?);
        Ok(())
    }
    fn load_auto(&mut self) -> AutoRecord {
        self.auto
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|text| AutoRecord::decode(text.as_bytes()))
            .unwrap_or_default()
    }
    fn save_auto(&mut self, auto: &AutoRecord) -> Result<(), Failed> {
        self.writes.lock().unwrap().push("auto");
        if self.fail_auto.load(Ordering::SeqCst) {
            return Err(Failed);
        }
        *self.auto.lock().unwrap() = Some(auto.encode()?);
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
    fn load_auto(&mut self) -> AutoRecord {
        AutoRecord::default()
    }
    fn save_auto(&mut self, _: &AutoRecord) -> Result<(), Failed> {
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
        let store = Memory::with_record(r#"{"mode":"auto"}"#);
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

    fn set_mode(updates: &mut Updates, mode: Mode) -> Option<Result<(), &'static str>> {
        updates.dispatch(&Command::SetUpdateMode { mode })
    }

    #[test]
    fn auto_mode_without_an_installer_is_unsupported_and_writes_nothing() {
        let store = Memory::default();
        let (fetch, _requests, _answer) = scripted();
        let mut updates = Updates::start(Box::new(store.clone()), fetch, |_| {}).unwrap();
        assert_eq!(set_mode(&mut updates, Mode::Auto), Some(Err("unsupported")));
        assert_eq!(updates.publisher().view().mode, Mode::Notify);
        assert!(store.writes.lock().unwrap().is_empty());
        assert_eq!(store.auto_text(), None);
    }

    /// A kit that prepares at once, unless it is told to fail, and never
    /// asks for a password.
    #[derive(Clone)]
    struct AutoKit {
        component: bool,
        fail_prepare: Arc<AtomicBool>,
        prepared: Arc<AtomicUsize>,
    }

    impl Kit for AutoKit {
        type Prepared = ();
        type Installed = ();

        fn clean(&mut self, _: Option<Version>) {}
        fn prepare(
            &mut self,
            package: &Package,
            progress: &mut dyn FnMut(u64),
            _stop: &std::sync::atomic::AtomicBool,
        ) -> Result<(), Option<InstallFailure>> {
            self.prepared.fetch_add(1, Ordering::SeqCst);
            if self.fail_prepare.load(Ordering::SeqCst) {
                return Err(Some(InstallFailure::Download));
            }
            progress(package.size());
            Ok(())
        }
        fn changes_component(&mut self, _: &()) -> bool {
            self.component
        }
        fn asks_password(&self) -> bool {
            false
        }
        fn write_record(&mut self, _: &Swap) -> Result<(), Failed> {
            Ok(())
        }
        fn remove_record(&mut self) {}
        fn install(&mut self, _: ()) -> Result<(), Option<InstallFailure>> {
            Ok(())
        }
        fn open(&mut self, _: &()) -> Opened {
            Opened::Up
        }
        fn undo(&mut self, _: ()) -> Result<(), Failed> {
            Ok(())
        }
        fn finish(&mut self, _: ()) {}
    }

    struct Never;
    impl Fetch for Never {
        fn latest(&mut self, _: &AtomicBool) -> Result<Release, Failed> {
            Err(Failed)
        }
    }

    fn released(text: &str) -> Release {
        let name = if cfg!(target_os = "linux") {
            format!("vpnt-{text}-1-x86_64.pkg.tar.zst")
        } else {
            format!("VPN-Tray-v{text}.dmg")
        };
        let mut assets = vec![json!({
            "name": name, "size": 5, "digest": format!("sha256:{}", "ab".repeat(32)),
        })];
        if cfg!(target_os = "linux") {
            assets.push(json!({"name": format!("{name}.manifest"), "size": 1, "digest": null}));
            assets.push(json!({"name": format!("{name}.manifest.sig"), "size": 1, "digest": null}));
        }
        let body = json!({
            "tag_name": format!("v{text}"), "draft": false, "prerelease": false, "assets": assets,
        });
        parse_release(body.to_string().as_bytes()).unwrap()
    }

    /// A service whose check already announced `version` with a package,
    /// in the given mode, with the auto-capable kit attached.
    fn announced(
        store: Memory,
        mode: Mode,
        auto: AutoRecord,
        version: Version,
        component: bool,
    ) -> (Updates, Arc<AtomicBool>, Arc<AtomicUsize>) {
        let fail_prepare = Arc::new(AtomicBool::new(false));
        let prepared = Arc::new(AtomicUsize::new(0));
        let mut state = State::new_with_auto(
            Version::current(),
            Record {
                mode: if mode == Mode::Off {
                    Mode::Off
                } else {
                    Mode::Notify
                },
                snoozed: None,
            },
            auto,
            Instant::now(),
        );
        let now = Instant::now();
        state.request_check();
        assert!(state.begin(now));
        state.answered(now, 1, Ok(released(&version.to_string())));
        let updates = Updates::with_state(state, Box::new(store), Never, |_| {})
            .unwrap()
            .with_kit(
                AutoKit {
                    component,
                    fail_prepare: fail_prepare.clone(),
                    prepared: prepared.clone(),
                },
                Box::new(|_| {}),
                Instant::now() + Duration::from_secs(3600),
            );
        (updates, fail_prepare, prepared)
    }

    fn auto_state() -> AutoRecord {
        AutoRecord {
            on: true,
            tried: None,
        }
    }

    fn wait_ready(updates: &Updates, version: &str) {
        let until = Instant::now() + Duration::from_secs(120);
        while updates.confirmable_by_app(version).is_err() {
            assert!(Instant::now() < until, "never ready: {version}");
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    #[test]
    fn entering_and_leaving_auto_write_the_two_records_in_order() {
        let store = Memory::default();
        let (mut updates, _, _) = announced(
            store.clone(),
            Mode::Notify,
            AutoRecord::default(),
            next(),
            false,
        );
        assert_eq!(set_mode(&mut updates, Mode::Auto), Some(Ok(())));
        assert_eq!(updates.publisher().view().mode, Mode::Auto);
        assert!(updates.publisher().view().automatic);
        assert_eq!(*store.writes.lock().unwrap(), ["record", "auto"]);
        assert_eq!(store.auto_text().unwrap(), r#"{"on":true}"#);
        assert_eq!(
            store.record.lock().unwrap().clone().unwrap(),
            r#"{"mode":"notify"}"#
        );
        store.writes.lock().unwrap().clear();
        assert_eq!(set_mode(&mut updates, Mode::Off), Some(Ok(())));
        assert_eq!(updates.publisher().view().mode, Mode::Off);
        assert_eq!(*store.writes.lock().unwrap(), ["auto", "record"]);
        assert_eq!(store.auto_text().unwrap(), r#"{"on":false}"#);
    }

    #[test]
    fn a_failed_second_write_leaves_the_state_at_what_the_disk_says() {
        let store = Memory::default();
        let (mut updates, _, _) = announced(
            store.clone(),
            Mode::Notify,
            AutoRecord::default(),
            next(),
            false,
        );
        // Entering: the auto write fails, so the disk is `notify`.
        store.set_fail_auto(true);
        assert_eq!(
            set_mode(&mut updates, Mode::Auto),
            Some(Err("preferences_unavailable"))
        );
        assert_eq!(updates.publisher().view().mode, Mode::Notify);
        assert_eq!(store.auto_text(), None);
        // Now in `auto`, the stored-record write fails when leaving:
        // the disk is `notify` with `on: false`, so the view is `notify`.
        store.set_fail_auto(false);
        assert_eq!(set_mode(&mut updates, Mode::Auto), Some(Ok(())));
        store.set_fail_record(true);
        assert_eq!(
            set_mode(&mut updates, Mode::Off),
            Some(Err("preferences_unavailable"))
        );
        assert_eq!(updates.publisher().view().mode, Mode::Notify);
        assert_eq!(store.auto_text().unwrap(), r#"{"on":false}"#);
    }

    #[test]
    fn automatic_starts_quiet_and_confirms_only_when_idle() {
        let store = Memory::default();
        let (mut updates, _, prepared) =
            announced(store.clone(), Mode::Auto, auto_state(), next(), false);
        assert_eq!(updates.automatic(false), None);
        assert_eq!(updates.publisher().view().install, None);
        assert_eq!(updates.automatic(true), None);
        let until = Instant::now() + 5 * SECOND;
        while prepared.load(Ordering::SeqCst) == 0 {
            assert!(Instant::now() < until);
            std::thread::sleep(Duration::from_millis(2));
        }
        wait_ready(&updates, &next().to_string());
        // Quiet: the window sees no installation.
        assert_eq!(updates.publisher().view().install, None);
        assert_eq!(updates.automatic(false), None);
        assert_eq!(updates.automatic(true), Some(next().to_string()));
        assert_eq!(
            store.auto_text().unwrap(),
            format!(r#"{{"on":true,"tried":"{}"}}"#, next())
        );
        // Only the app confirms it, and only until the next call: a
        // returned version still in `Ready` was not confirmed.
        assert_eq!(updates.confirmable(&next().to_string()), Err("unavailable"));
        assert_eq!(updates.confirmable_by_app(&next().to_string()), Ok(()));
        assert_eq!(updates.automatic(true), None);
        assert_eq!(
            updates.confirmable_by_app(&next().to_string()),
            Err("unavailable")
        );
        assert_eq!(updates.publisher().view().install, None);
    }

    #[test]
    fn automatic_with_a_component_discards_and_records_tried() {
        let store = Memory::default();
        let (mut updates, _, _) = announced(store.clone(), Mode::Auto, auto_state(), next(), true);
        assert_eq!(updates.automatic(true), None);
        wait_ready(&updates, &next().to_string());
        assert_eq!(updates.automatic(true), None);
        assert_eq!(
            store.auto_text().unwrap(),
            format!(r#"{{"on":true,"tried":"{}"}}"#, next())
        );
        assert_eq!(updates.publisher().view().install, None);
        assert_eq!(
            updates.confirmable_by_app(&next().to_string()),
            Err("unavailable")
        );
        // The notice stays: `tried` never hides it.
        assert!(updates.publisher().view().notice);
    }

    #[test]
    fn automatic_prepare_failure_records_tried_and_keeps_the_notice() {
        let store = Memory::default();
        let (mut updates, fail_prepare, _) =
            announced(store.clone(), Mode::Auto, auto_state(), next(), false);
        fail_prepare.store(true, Ordering::SeqCst);
        assert_eq!(updates.automatic(true), None);
        let until = Instant::now() + 5 * SECOND;
        while store.auto_text() != Some(format!(r#"{{"on":true,"tried":"{}"}}"#, next())) {
            assert_eq!(updates.automatic(true), None);
            assert!(Instant::now() < until, "tried never recorded");
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(updates.publisher().view().install, None);
        assert!(updates.publisher().view().notice);
    }

    #[test]
    fn a_failed_tried_write_discards_and_does_not_retry() {
        let store = Memory::default();
        let (mut updates, _, prepared) =
            announced(store.clone(), Mode::Auto, auto_state(), next(), false);
        assert_eq!(updates.automatic(true), None);
        wait_ready(&updates, &next().to_string());
        store.set_fail_auto(true);
        assert_eq!(updates.automatic(true), None);
        assert_eq!(updates.publisher().view().install, None);
        assert_eq!(store.auto_text(), None);
        store.set_fail_auto(false);
        assert_eq!(updates.automatic(true), None);
        assert_eq!(prepared.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn automatic_respects_snoozed_and_a_non_auto_mode() {
        let store = Memory::default();
        let mut state = State::new_with_auto(
            Version::current(),
            Record {
                mode: Mode::Notify,
                snoozed: None,
            },
            auto_state(),
            Instant::now(),
        );
        let now = Instant::now();
        state.request_check();
        assert!(state.begin(now));
        state.answered(now, 1, Ok(released(&next().to_string())));
        state.snooze(&next().to_string()).unwrap();
        let prepared = Arc::new(AtomicUsize::new(0));
        let updates = Updates::with_state(state, Box::new(store.clone()), Never, |_| {})
            .unwrap()
            .with_kit(
                AutoKit {
                    component: false,
                    fail_prepare: Arc::new(AtomicBool::new(false)),
                    prepared: prepared.clone(),
                },
                Box::new(|_| {}),
                Instant::now() + Duration::from_secs(3600),
            );
        let mut updates = updates;
        assert_eq!(updates.automatic(true), None);
        assert_eq!(prepared.load(Ordering::SeqCst), 0);
        let (mut updates, _, _) = announced(
            Memory::default(),
            Mode::Notify,
            AutoRecord::default(),
            next(),
            false,
        );
        assert_eq!(updates.automatic(true), None);
    }

    #[test]
    fn install_update_adopts_the_quiet_one_and_cancel_keeps_it() {
        let store = Memory::default();
        let (mut updates, _, _) = announced(store.clone(), Mode::Auto, auto_state(), next(), false);
        assert_eq!(updates.automatic(true), None);
        wait_ready(&updates, &next().to_string());
        assert_eq!(updates.dispatch(&Command::CancelUpdate {}), Some(Ok(())));
        assert_eq!(updates.publisher().view().install, None);
        assert_eq!(updates.confirmable_by_app(&next().to_string()), Ok(()));
        assert_eq!(
            updates.dispatch(&Command::InstallUpdate {
                version: next().to_string(),
            }),
            Some(Ok(()))
        );
        let view = updates.publisher().view();
        assert_eq!(view.install.unwrap().phase, InstallPhase::Ready);
        assert_eq!(updates.confirmable(&next().to_string()), Ok(()));
    }

    mod automatic_model {
        use super::*;
        use crate::update::install::{Decision, Job};
        use std::collections::BTreeSet;
        use tear_pbt::{gens, prop_assert, prop_assert_eq, property};

        /// A service with no thread. The model drives the installation
        /// steps itself, on this thread, through the production calls:
        /// `Updates::automatic`, `Updates::dispatch`, `State::answered`
        /// and the thread calls of `Installation`.
        fn harness(store: Memory) -> Updates {
            Updates::with_state_no_threads(
                State::new(Version::current(), Record::default(), Instant::now()),
                Box::new(store),
                |_| {},
            )
            .unwrap()
        }

        fn announce(updates: &mut Updates, text: &str) {
            updates
                .inner()
                .check
                .answered(Instant::now(), 1, Ok(released(text)));
        }

        fn phase_of(updates: &Updates) -> Option<InstallPhase> {
            updates.inner().install.quiet().map(|(_, phase)| phase)
        }

        fn quiet_version(updates: &Updates) -> Option<Version> {
            updates.inner().install.quiet().map(|(version, _)| version)
        }

        /// One run of the model, on one thread. Returns whether it ever
        /// returned a version.
        fn run(initial_auto: bool, actions: &[(u16, u16)]) -> bool {
            let store = Memory::default();
            let mut updates = harness(store.clone());
            if initial_auto {
                let _ = updates.dispatch(&Command::SetUpdateMode { mode: Mode::Auto });
                announce(&mut updates, &next().to_string());
            }
            let versions = [
                next(),
                next().next_patch(),
                next().next_patch().next_patch(),
            ];
            let mut returned: BTreeSet<Version> = BTreeSet::new();
            let mut snoozed: Option<Version> = None;
            let mut job: Option<Job> = None;
            let mut stale_ticket: Option<u64> = None;
            let mut pending: Option<Version> = None;
            let mut ready_component = false;
            let mut ready_password = false;
            let mut any_return = false;
            for (kind, value) in actions {
                match kind {
                    0 => {
                        let modes = [Mode::Notify, Mode::Off, Mode::Auto];
                        let _ = updates.dispatch(&Command::SetUpdateMode {
                            mode: modes[usize::from(*value) % modes.len()],
                        });
                    }
                    1 => {
                        if let Some(latest) = updates.publisher().view().latest.clone()
                            && updates
                                .dispatch(&Command::SnoozeUpdate {
                                    version: latest.clone(),
                                })
                                .is_some_and(|result| result.is_ok())
                        {
                            snoozed = snoozed.max(Version::parse(&latest));
                        }
                    }
                    2 => {
                        announce(
                            &mut updates,
                            &versions[usize::from(*value) % versions.len()].to_string(),
                        );
                    }
                    3 => {
                        let idle = value % 2 == 0;
                        let mode = updates.publisher().view().mode;
                        let was_quiet = quiet_version(&updates).is_some();
                        let result = updates.automatic(idle);
                        if !was_quiet && let Some(version) = quiet_version(&updates) {
                            prop_assert!(
                                store
                                    .clone()
                                    .load_auto()
                                    .tried
                                    .is_none_or(|tried| version > tried),
                                "started a tried version"
                            );
                        }
                        match result {
                            Some(found) => {
                                let found = Version::parse(&found).unwrap();
                                prop_assert!(idle, "returned without idle");
                                prop_assert_eq!(mode, Mode::Auto);
                                prop_assert!(!ready_component, "returned with a component");
                                prop_assert!(!ready_password, "returned with a password");
                                prop_assert!(returned.insert(found), "returned twice");
                                any_return = true;
                                pending = Some(found);
                            }
                            None => pending = None,
                        }
                    }
                    4 => {
                        if let Some(version) = pending.take() {
                            match value % 3 {
                                // Refused: nothing happens; the next
                                // `automatic` call discards it.
                                0 => pending = Some(version),
                                _ => {
                                    let Some(job) = job.take() else {
                                        pending = Some(version);
                                        continue;
                                    };
                                    updates.inner().install.disconnecting(vec![]);
                                    let off = value % 2 == 0;
                                    updates.inner().install.proved(off);
                                    if off {
                                        prop_assert_eq!(
                                            updates.inner().install.decision(job.ticket),
                                            Decision::Swap {
                                                again: vec![],
                                                component: ready_component,
                                            }
                                        );
                                        if value % 4 == 1 {
                                            updates.inner().install.failed(
                                                job.ticket,
                                                Some(InstallFailure::Install),
                                                "",
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                    5 => {
                        // The thread takes the job first, then reports.
                        if job.is_none() && quiet_version(&updates).is_some() {
                            job = updates.inner().install.begin();
                        }
                        let Some(taken) = job.clone() else { continue };
                        match value % 5 {
                            0 => updates.inner().install.arrived(taken.ticket, 2),
                            1 => updates.inner().install.arrived(taken.ticket, 5),
                            2 => {
                                ready_component = false;
                                ready_password = false;
                                updates.inner().install.prepared(taken.ticket, false, false);
                            }
                            3 => {
                                ready_component = true;
                                ready_password = false;
                                updates.inner().install.prepared(taken.ticket, true, false);
                            }
                            _ => {
                                ready_component = false;
                                ready_password = true;
                                updates.inner().install.prepared(taken.ticket, false, true);
                            }
                        }
                    }
                    6 => {
                        if let Some(job) = job.take() {
                            updates.inner().install.failed(
                                job.ticket,
                                Some(InstallFailure::Download),
                                "",
                            );
                            stale_ticket = Some(job.ticket);
                        } else if quiet_version(&updates).is_some() {
                            let taken = updates.inner().install.begin();
                            if let Some(job) = taken {
                                updates.inner().install.failed(
                                    job.ticket,
                                    Some(InstallFailure::Download),
                                    "",
                                );
                                stale_ticket = Some(job.ticket);
                            }
                        }
                    }
                    7 => {
                        // Stale-ticket drill: fail one attempt, start a
                        // new one, then answer with the old ticket.
                        let _ = updates.dispatch(&Command::SetUpdateMode { mode: Mode::Auto });
                        announce(&mut updates, &next().to_string());
                        let _ = updates.automatic(true);
                        let taken = updates.inner().install.begin();
                        let stale = if let Some(taken) = taken {
                            updates.inner().install.failed(
                                taken.ticket,
                                Some(InstallFailure::Download),
                                "",
                            );
                            Some(taken.ticket)
                        } else {
                            stale_ticket
                        };
                        if let Some(ticket) = stale {
                            // The first call records the failure as
                            // `tried`; the second starts the new attempt.
                            let _ = updates.automatic(true);
                            let _ = updates.automatic(true);
                            if phase_of(&updates) == Some(InstallPhase::Downloading) {
                                updates.inner().install.arrived(ticket, 5);
                                updates.inner().install.prepared(ticket, true, true);
                                prop_assert_eq!(
                                    phase_of(&updates),
                                    Some(InstallPhase::Downloading),
                                    "a stale ticket changed the current attempt"
                                );
                            }
                        }
                    }
                    8 => {
                        let command = match value % 3 {
                            0 => Command::CancelUpdate {},
                            1 => Command::InstallUpdate {
                                version: next().to_string(),
                            },
                            _ => Command::ConfirmUpdate {
                                version: next().to_string(),
                                confirmed_ids: vec![],
                            },
                        };
                        let _ = updates.dispatch(&command);
                        if quiet_version(&updates).is_none() {
                            if let Some(job) = job.take() {
                                stale_ticket = Some(job.ticket);
                            }
                            job = None;
                        }
                    }
                    9 => {
                        store.set_fail_auto(value % 2 == 0);
                        store.set_fail_record(value % 3 == 0);
                    }
                    10 => {
                        let before = updates.publisher().view().mode;
                        drop(updates);
                        updates =
                            Updates::start_no_threads(Box::new(store.clone()), |_| {}).unwrap();
                        prop_assert_eq!(updates.publisher().view().mode, before);
                        // The thread of the old process ended with it, and
                        // the new process counts its tickets from the
                        // start: an old ticket would name a new attempt.
                        job = None;
                        stale_ticket = None;
                    }
                    11 if quiet_version(&updates).is_some() && job.is_none() => {
                        job = updates.inner().install.begin();
                    }
                    12 => {
                        // The person's installation is a barrier:
                        // with it present, `automatic` changes
                        // nothing, writes nothing and wakes nothing.
                        store.set_fail_auto(false);
                        store.set_fail_record(false);
                        let _ = updates.dispatch(&Command::SetUpdateMode { mode: Mode::Auto });
                        prop_assert_eq!(updates.publisher().view().mode, Mode::Auto);
                        let version = versions[usize::from(*value) % versions.len()];
                        announce(&mut updates, &version.to_string());
                        let _ = updates.dispatch(&Command::InstallUpdate {
                            version: version.to_string(),
                        });
                        if updates.inner().install.has_current()
                            && quiet_version(&updates).is_none()
                        {
                            if let Some(old) = job.take() {
                                stale_ticket = Some(old.ticket);
                            }
                            let snapshot = |updates: &Updates| {
                                (
                                    updates.publisher().view().install.clone(),
                                    updates.wakes.load(Ordering::SeqCst),
                                    store.auto_text(),
                                    store.record_text(),
                                )
                            };
                            // Drain a quiet failure an earlier step left
                            // pending: recording it is not this call's
                            // business with the person's installation.
                            let _ = updates.automatic(true);
                            let before = snapshot(&updates);
                            assert_eq!(updates.automatic(true), None);
                            assert_eq!(updates.automatic(true), None);
                            prop_assert_eq!(
                                snapshot(&updates),
                                before,
                                "automatic changed the person's installation"
                            );
                            let tried_before = store.clone().load_auto().tried;
                            let taken = updates.inner().install.begin();
                            if let Some(person_job) = taken {
                                stale_ticket = Some(person_job.ticket);
                                updates.inner().install.failed(
                                    person_job.ticket,
                                    Some(InstallFailure::Download),
                                    "",
                                );
                                let before_failed = snapshot(&updates);
                                prop_assert_eq!(
                                    store.clone().load_auto().tried,
                                    tried_before,
                                    "the person's failure recorded tried"
                                );
                                assert_eq!(updates.automatic(true), None);
                                assert_eq!(updates.automatic(true), None);
                                prop_assert_eq!(
                                    snapshot(&updates),
                                    before_failed,
                                    "automatic changed a failed person's installation"
                                );
                                // Closing the dialog lets `automatic`
                                // try that version once.
                                let _ = updates.dispatch(&Command::CancelUpdate {});
                                prop_assert!(!updates.inner().install.has_current());
                                let _ = updates.automatic(true);
                                prop_assert!(
                                    quiet_version(&updates)
                                        .is_none_or(|started| started == version),
                                    "automatic started another version after the cancel"
                                );
                            }
                        }
                    }
                    _ => {}
                }
                if quiet_version(&updates).is_none() && job.is_some() {
                    stale_ticket = job.take().map(|job| job.ticket);
                }
                let view = updates.publisher().view();
                let record = store.record_text().unwrap_or_default();
                prop_assert!(!record.contains("\"auto\""), "{record}");
                let notice = view.mode != Mode::Off
                    && view.latest.is_some()
                    && view
                        .latest
                        .as_deref()
                        .and_then(Version::parse)
                        .is_some_and(|latest| snoozed.is_none_or(|hidden| latest > hidden));
                prop_assert_eq!(view.notice, notice);
                // The screen never sees a quiet installation early.
                if let Some(install) = &view.install
                    && quiet_version(&updates).is_some()
                {
                    prop_assert!(
                        matches!(
                            install.phase,
                            InstallPhase::Disconnecting
                                | InstallPhase::Installing
                                | InstallPhase::Failed
                        ),
                        "quiet {install:?} shown"
                    );
                }
            }
            any_return
        }

        /// Any sequence of mode changes, "Depois", new versions,
        /// `automatic(idle)`, download ends with and without a component
        /// or a password, failures, person commands, save failures,
        /// restarts, stale tickets and a person's installation with
        /// its failure and cancel never confirms a version twice, with
        /// `idle` false, with a component, or outside `auto`.
        #[test]
        fn tear_automatic_never_confirms_twice_or_without_idle() {
            let action = gens::u16_range(0..=12 * 64 - 1).map(|n| (n % 13, n / 12));
            property(
                (gens::u16_range(0..=1), gens::vec(action, 0..=40)),
                |_cx, (initial, actions)| {
                    run(initial % 2 == 0, &actions);
                },
            )
            .slow_case_ms(None)
            .runs(512)
            .check();
        }

        #[derive(Debug, Default, Eq, PartialEq)]
        struct End {
            phase: Option<InstallPhase>,
            returned: bool,
            tried: Option<Version>,
            notice: bool,
            opened: bool,
        }

        fn play(initial_auto: bool, actions: &[(u16, u16)]) -> End {
            let store = Memory::default();
            let mut updates = harness(store.clone());
            if initial_auto {
                let _ = updates.dispatch(&Command::SetUpdateMode { mode: Mode::Auto });
            }
            announce(&mut updates, &next().to_string());
            let mut job: Option<Job> = None;
            let mut returned = false;
            for (kind, value) in actions {
                match kind {
                    0 => {
                        if updates.automatic(true).is_some() {
                            returned = true;
                        }
                    }
                    1 => {
                        if quiet_version(&updates).is_some() && job.is_none() {
                            job = updates.inner().install.begin();
                        }
                    }
                    2 => {
                        if let Some(taken) = job.take() {
                            updates.inner().install.arrived(taken.ticket, 5);
                            job = Some(taken);
                        }
                    }
                    3 => {
                        if let Some(taken) = job.take() {
                            updates.inner().install.prepared(
                                taken.ticket,
                                value % 3 == 0,
                                value % 3 == 1,
                            );
                            job = Some(taken);
                        }
                    }
                    4 => {
                        if let Some(job) = job.take() {
                            updates.inner().install.failed(
                                job.ticket,
                                Some(InstallFailure::Download),
                                "",
                            );
                        }
                    }
                    5 => {
                        if let Some(taken) = job.take() {
                            updates.inner().install.disconnecting(vec![]);
                            updates.inner().install.proved(value % 2 == 0);
                            job = Some(taken);
                        }
                    }
                    6 => {
                        if let Some(job) = job.take() {
                            updates.inner().install.failed(
                                job.ticket,
                                Some(InstallFailure::Install),
                                "",
                            );
                        }
                    }
                    7 => {
                        // The thread swaps after the proof, then the
                        // new app is up: `opened` hands over.
                        if let Some(taken) = job.take() {
                            assert_eq!(
                                updates.inner().install.decision(taken.ticket),
                                Decision::Swap {
                                    again: vec![],
                                    component: false,
                                }
                            );
                            updates.inner().install.opened(taken.ticket);
                            job = Some(taken);
                        }
                    }
                    _ => {}
                }
            }
            End {
                phase: phase_of(&updates),
                returned,
                tried: store.clone().load_auto().tried,
                notice: updates.publisher().view().notice,
                opened: updates.take_opened(),
            }
        }

        #[test]
        fn each_automatic_end_reaches_what_it_is_for() {
            let version = next();
            let returned = End {
                phase: Some(InstallPhase::Ready),
                returned: true,
                tried: Some(version),
                notice: true,
                opened: false,
            };
            // Returned and refused: the next `automatic` discards it.
            assert_eq!(
                play(true, &[(0, 0), (1, 0), (2, 0), (3, 2), (0, 0), (0, 0)]),
                End {
                    phase: None,
                    returned: true,
                    tried: Some(version),
                    notice: true,
                    opened: false,
                }
            );
            // Returned and still in `Ready`.
            assert_eq!(
                play(true, &[(0, 0), (1, 0), (2, 0), (3, 2), (0, 0)]),
                returned
            );
            // A component and a password never return.
            for value in [0, 1] {
                assert_eq!(
                    play(true, &[(0, 0), (1, 0), (2, 0), (3, value), (0, 0)]),
                    End {
                        phase: None,
                        returned: false,
                        tried: Some(version),
                        notice: true,
                        opened: false,
                    }
                );
            }
            // A download failure is dropped and recorded as tried.
            assert_eq!(
                play(true, &[(0, 0), (1, 0), (4, 0), (0, 0)]),
                End {
                    phase: None,
                    returned: false,
                    tried: Some(version),
                    notice: true,
                    opened: false,
                }
            );
            // After `Disconnecting`, a failed proof stays visible.
            assert_eq!(
                play(true, &[(0, 0), (1, 0), (2, 0), (3, 2), (0, 0), (5, 1)]),
                End {
                    phase: Some(InstallPhase::Failed),
                    returned: true,
                    tried: Some(version),
                    notice: true,
                    opened: false,
                }
            );
            // And a failed swap stays visible too.
            assert_eq!(
                play(
                    true,
                    &[(0, 0), (1, 0), (2, 0), (3, 2), (0, 0), (5, 0), (6, 0)]
                ),
                End {
                    phase: Some(InstallPhase::Failed),
                    returned: true,
                    tried: Some(version),
                    notice: true,
                    opened: false,
                }
            );
            // Returned, disconnected, proved off, swapped and opened:
            // the thread takes `Decision::Swap` and hands over.
            assert_eq!(
                play(
                    true,
                    &[(0, 0), (1, 0), (2, 0), (3, 2), (0, 0), (5, 0), (7, 0)]
                ),
                End {
                    phase: Some(InstallPhase::Installing),
                    returned: true,
                    tried: Some(version),
                    notice: true,
                    opened: true,
                }
            );
        }

        #[test]
        fn automatic_does_nothing_while_a_person_installation_is_present() {
            let store = Memory::default();
            let mut updates = harness(store.clone());
            assert_eq!(
                updates.dispatch(&Command::SetUpdateMode { mode: Mode::Auto }),
                Some(Ok(()))
            );
            announce(&mut updates, &next().to_string());
            assert_eq!(
                updates.dispatch(&Command::InstallUpdate {
                    version: next().to_string(),
                }),
                Some(Ok(()))
            );
            assert_eq!(
                updates.publisher().view().install.unwrap().phase,
                InstallPhase::Downloading
            );
            let (wakes, auto, record) = (
                updates.wakes.load(Ordering::SeqCst),
                store.auto_text(),
                store.record_text(),
            );
            assert_eq!(updates.automatic(true), None);
            assert_eq!(updates.automatic(true), None);
            assert_eq!(updates.wakes.load(Ordering::SeqCst), wakes);
            assert_eq!(store.auto_text(), auto);
            assert_eq!(store.record_text(), record);
            assert_eq!(quiet_version(&updates), None);
            assert!(updates.inner().install.has_current());
            // The person's failure stays visible and records nothing.
            let taken = updates.inner().install.begin();
            let job = taken.unwrap();
            updates
                .inner()
                .install
                .failed(job.ticket, Some(InstallFailure::Download), "");
            assert_eq!(
                updates.publisher().view().install.unwrap().phase,
                InstallPhase::Failed
            );
            assert_eq!(store.clone().load_auto().tried, None);
            assert_eq!(updates.automatic(true), None);
            assert_eq!(updates.automatic(true), None);
            assert_eq!(
                updates.publisher().view().install.unwrap().phase,
                InstallPhase::Failed
            );
            assert_eq!(store.clone().load_auto().tried, None);
            assert_eq!(updates.wakes.load(Ordering::SeqCst), wakes);
            // Closing the dialog lets the automatic mode try it once.
            assert_eq!(updates.dispatch(&Command::CancelUpdate {}), Some(Ok(())));
            assert!(!updates.inner().install.has_current());
            assert_eq!(updates.automatic(true), None);
            assert_eq!(quiet_version(&updates), Some(next()));
        }
    }

    #[test]
    fn automatic_wakes_only_when_it_starts_or_discards() {
        let store = Memory::default();
        let (mut updates, _, _) = announced(store.clone(), Mode::Auto, auto_state(), next(), false);
        for _ in 0..200 {
            assert_eq!(updates.automatic(false), None);
        }
        assert_eq!(updates.wakes.load(Ordering::SeqCst), 0);
        assert_eq!(updates.automatic(true), None);
        assert_eq!(updates.wakes.load(Ordering::SeqCst), 1);
        wait_ready(&updates, &next().to_string());
        for _ in 0..200 {
            assert_eq!(updates.automatic(false), None);
        }
        assert_eq!(updates.wakes.load(Ordering::SeqCst), 1);
        assert_eq!(updates.automatic(true), Some(next().to_string()));
        assert_eq!(updates.wakes.load(Ordering::SeqCst), 1);
        // The next call discards the returned, unconfirmed quiet run.
        assert_eq!(updates.automatic(true), None);
        assert_eq!(updates.wakes.load(Ordering::SeqCst), 2);
        for _ in 0..200 {
            assert_eq!(updates.automatic(true), None);
        }
        assert_eq!(updates.wakes.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_mode_change_writes_the_auto_record_whenever_on_changes() {
        // Every disk state, every requested mode, and a failure in each
        // write: the mode in memory after the command is the mode a fresh
        // start reads from the same disk.
        for stored in [Mode::Off, Mode::Notify] {
            for on in [false, true] {
                for requested in [Mode::Notify, Mode::Off, Mode::Auto] {
                    for failure in ["none", "record", "auto"] {
                        let mut store = Memory::default();
                        store
                            .save(&Record {
                                mode: stored,
                                snoozed: None,
                            })
                            .unwrap();
                        store.save_auto(&AutoRecord { on, tried: None }).unwrap();
                        store.set_fail_record(failure == "record");
                        store.set_fail_auto(failure == "auto");
                        let updates = Updates::start(Box::new(store.clone()), Never, |_| {})
                            .unwrap()
                            .with_kit(
                                AutoKit {
                                    component: false,
                                    fail_prepare: Arc::new(AtomicBool::new(false)),
                                    prepared: Arc::new(AtomicUsize::new(0)),
                                },
                                Box::new(|_| {}),
                                Instant::now() + Duration::from_secs(3600),
                            );
                        let mut updates = updates;
                        let outcome = set_mode(&mut updates, requested);
                        let memory = updates.publisher().view().mode;
                        // The schedule follows the mode in force, even
                        // after a failed second write: a next check
                        // exists exactly when the mode is not `off`.
                        assert_eq!(
                            updates.inner().check.wake_at().is_some(),
                            memory != Mode::Off,
                            "stored={stored:?} on={on} requested={requested:?} failure={failure}: outcome={outcome:?}"
                        );
                        drop(updates);
                        store.set_fail_record(false);
                        store.set_fail_auto(false);
                        let restarted = Updates::start(Box::new(store.clone()), Never, |_| {})
                            .unwrap()
                            .with_kit(
                                AutoKit {
                                    component: false,
                                    fail_prepare: Arc::new(AtomicBool::new(false)),
                                    prepared: Arc::new(AtomicUsize::new(0)),
                                },
                                Box::new(|_| {}),
                                Instant::now() + Duration::from_secs(3600),
                            );
                        let read = restarted.publisher().view().mode;
                        assert_eq!(
                            memory, read,
                            "stored={stored:?} on={on} requested={requested:?} failure={failure}: outcome={outcome:?}"
                        );
                        let on_changes = on != (requested == Mode::Auto);
                        if failure == "none" || (failure == "auto" && !on_changes) {
                            assert_eq!(memory, requested);
                        } else {
                            assert_eq!(outcome, Some(Err("preferences_unavailable")));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_loaded_auto_record_reads_as_notify_without_an_installer() {
        let mut store = Memory::default();
        store
            .save(&Record {
                mode: Mode::Notify,
                snoozed: None,
            })
            .unwrap();
        store
            .save_auto(&AutoRecord {
                on: true,
                tried: Some(next()),
            })
            .unwrap();
        let (fetch, _requests, _answer) = scripted();
        let updates = Updates::start(Box::new(store), fetch, |_| {}).unwrap();
        assert_eq!(updates.publisher().view().mode, Mode::Notify);
        assert!(!updates.publisher().view().automatic);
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
