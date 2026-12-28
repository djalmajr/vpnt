use super::*;
use crate::helper::server::caller::Caller;
use crate::install::protocol;
use std::{
    ffi::OsString,
    io::{BufRead, BufReader, Read, Write},
    net::Shutdown,
    os::unix::{ffi::OsStringExt, net::UnixStream},
};
#[test]
fn removal_channel_uses_kernel_identity_and_refuses_an_extra_uid_or_second_document() {
    for case in ["uid", "duplicate", "valid"] {
        let mut f = Fixture::new();
        let uid = unsafe { libc::getuid() };
        let other = if uid == 601 { 602 } else { 601 };
        f.activate().unwrap();
        f.seed_users(&[other, uid]);
        f.executor.tree.account = |_| Ok(true);
        let (mut client, server) = UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(4)))
            .unwrap();
        std::thread::scope(|scope| {
            let executor = &mut f.executor;
            let sudo_uid = Some(uid.to_string().into());
            let task = scope.spawn(move || {
                let caller = Caller::from_fd(server.into()).unwrap();
                assert_eq!(caller.uid, unsafe { libc::getuid() });
                access::channel::serve(
                    caller,
                    executor,
                    access::channel::Action::Remove { sudo_uid },
                )
            });
            let mut read = BufReader::new(client.try_clone().unwrap());
            let mut ready = String::new();
            read.read_line(&mut ready).unwrap();
            let ready: serde_json::Value = serde_json::from_str(&ready).unwrap();
            assert_eq!(ready["type"], "ready");
            assert_eq!(ready["format"], 1);
            let document = match case {
                "uid" => format!("{{\"id\":\"remove-1\",\"uid\":{other}}}\n"),
                "duplicate" => "{\"id\":\"remove-1\"}\n{\"id\":\"remove-2\"}\n".into(),
                _ => "{\"id\":\"remove-1\"}\n".into(),
            };
            client.write_all(document.as_bytes()).unwrap();
            client.shutdown(Shutdown::Write).unwrap();
            let mut reply = String::new();
            read.read_line(&mut reply).unwrap();
            let reply: serde_json::Value = serde_json::from_str(&reply).unwrap();
            assert_eq!(
                reply["type"],
                if case == "valid" { "removed" } else { "failed" }
            );
            assert!(!reply.to_string().contains(&other.to_string()));
            let mut tail = Vec::new();
            read.read_to_end(&mut tail).unwrap();
            assert!(tail.is_empty());
            let result = task.join().unwrap();
            assert!(result.is_ok(), "{case}: {result:?}");
        });
        let receipt = Receipt::load(&f.executor.tree).unwrap().unwrap();
        assert!(receipt.users.contains_key(&other));
        assert_eq!(receipt.users.contains_key(&uid), case != "valid");
    }
}

#[test]
fn removal_channel_reports_controller_lock_timeout_distinctly() {
    let mut f = Fixture::new();
    let uid = unsafe { libc::getuid() };
    f.activate().unwrap();
    f.seed_users(&[uid]);
    let lock = f.executor.tree.bootstrap().unwrap();
    let (mut client, server) = UnixStream::pair().unwrap();
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(4)))
        .unwrap();
    std::thread::scope(|scope| {
        let executor = &mut f.executor;
        let sudo_uid = Some(uid.to_string().into());
        let task = scope.spawn(move || {
            let caller = Caller::from_fd(server.into()).unwrap();
            access::channel::serve(
                caller,
                executor,
                access::channel::Action::Remove { sudo_uid },
            )
        });
        let mut input = BufReader::new(client.try_clone().unwrap());
        let mut ready = String::new();
        input.read_line(&mut ready).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&ready).unwrap()["type"],
            "ready"
        );
        client.write_all(b"{\"id\":\"remove-locked\"}\n").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut reply = String::new();
        input.read_line(&mut reply).unwrap();
        let reply: serde_json::Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(reply["type"], "failed");
        assert_eq!(reply["id"], "remove-locked");
        assert_eq!(reply["error"], "previous_session_finishing");
        assert!(task.join().unwrap().is_ok());
    });
    drop(lock);
}

#[test]
fn removal_channel_refuses_a_sudo_uid_that_is_not_the_kernel_peer() {
    let uid = unsafe { libc::getuid() };
    assert_ne!(uid, 0);
    let different = if uid == 601 { 602 } else { 601 };
    let hostile: Vec<(&str, Option<OsString>)> = vec![
        ("missing", None),
        ("empty", Some(OsString::new())),
        ("signed", Some(format!("+{uid}").into())),
        ("zero-padded", Some(format!("0{uid}").into())),
        ("leading-space", Some(format!(" {uid}").into())),
        ("trailing-space", Some(format!("{uid} ").into())),
        ("trailing-newline", Some(format!("{uid}\n").into())),
        ("prefix-only", Some(format!("{uid}0").into())),
        ("other-uid", Some(different.to_string().into())),
        ("zero", Some("0".into())),
        ("non-utf8", Some(OsString::from_vec(vec![0xff]))),
    ];
    for (case, sudo_uid) in hostile {
        let mut f = Fixture::new();
        f.activate().unwrap();
        f.seed_users(&[uid, different]);
        f.executor.tree.account = |_| Ok(true);
        let before = super::invariants::files(&f.root);
        let (mut client, server) = UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(4)))
            .unwrap();
        std::thread::scope(|scope| {
            let executor = &mut f.executor;
            let task = scope.spawn(move || {
                let caller = Caller::from_fd(server.into()).unwrap();
                access::channel::serve(
                    caller,
                    executor,
                    access::channel::Action::Remove { sudo_uid },
                )
            });
            let mut read = BufReader::new(client.try_clone().unwrap());
            let mut line = String::new();
            read.read_line(&mut line).unwrap();
            assert!(matches!(
                serde_json::from_str::<protocol::Reply>(&line).unwrap(),
                protocol::Reply::Ready { format: protocol::FORMAT, version }
                    if version == crate::identifiers::COMPONENT_VERSION
            ));
            client.write_all(b"{\"id\":\"remove-1\"}\n").unwrap();
            client.shutdown(Shutdown::Write).unwrap();
            line.clear();
            read.read_line(&mut line).unwrap();
            let reply = serde_json::from_str::<protocol::Reply>(&line).unwrap();
            assert!(
                matches!(
                    &reply,
                    protocol::Reply::Failed {
                        id: Some(id),
                        error: Error::PermissionDenied
                    } if id == "remove-1"
                ),
                "{case}: expected PermissionDenied, got {reply:?}"
            );
            line.clear();
            assert_eq!(read.read_line(&mut line).unwrap(), 0, "{case}");
            assert!(task.join().unwrap().is_ok(), "{case}");
        });
        assert_eq!(super::invariants::files(&f.root), before, "{case}");
        let receipt = Receipt::load(&f.executor.tree).unwrap().unwrap();
        assert_eq!(receipt.users.len(), 2, "{case}");
        assert!(receipt.users.contains_key(&uid), "{case}");
        assert!(receipt.users.contains_key(&different), "{case}");
        assert!(!Journal::pending(&f.executor.tree).unwrap(), "{case}");
    }
}

#[test]
fn enrollment_channel_binds_reply_and_receipt_to_the_kernel_peer() {
    for (case, document) in [
        ("different-sudo-uid", "{\"id\":\"enroll-1\"}\n"),
        ("missing-sudo-uid", "{\"id\":\"enroll-1\"}\n"),
        ("signed-sudo-uid", "{\"id\":\"enroll-1\"}\n"),
        ("negative-sudo-uid", "{\"id\":\"enroll-1\"}\n"),
        ("zero-padded-sudo-uid", "{\"id\":\"enroll-1\"}\n"),
        ("leading-space-sudo-uid", "{\"id\":\"enroll-1\"}\n"),
        ("trailing-space-sudo-uid", "{\"id\":\"enroll-1\"}\n"),
        ("trailing-newline-sudo-uid", "{\"id\":\"enroll-1\"}\n"),
        ("prefix-sudo-uid", "{\"id\":\"enroll-1\"}\n"),
        ("zero-sudo-uid", "{\"id\":\"enroll-1\"}\n"),
        ("overflow-sudo-uid", "{\"id\":\"enroll-1\"}\n"),
        ("empty-sudo-uid", "{\"id\":\"enroll-1\"}\n"),
        ("non-utf8-sudo-uid", "{\"id\":\"enroll-1\"}\n"),
        ("uid", "{\"id\":\"enroll-1\",\"uid\":601}\n"),
        (
            "duplicate",
            "{\"id\":\"enroll-1\"}\n{\"id\":\"enroll-2\"}\n",
        ),
        ("bad-id", "{\"id\":\"enroll/1\"}\n"),
        ("trailing", "{\"id\":\"enroll-1\"}\n \n"),
        ("no-eof", "{\"id\":\"enroll-1\"}\n"),
        ("valid", "{\"id\":\"enroll-1\"}\n"),
    ] {
        let mut fixture = Fixture::new();
        fixture.activate().unwrap();
        let uid = unsafe { libc::geteuid() };
        let different_uid = if uid == 601 { 602u32 } else { 601u32 };
        let (sudo_uid, identity_refused) = match case {
            "missing-sudo-uid" => (None, true),
            "different-sudo-uid" => (Some(different_uid.to_string().into()), true),
            "signed-sudo-uid" => (Some(format!("+{uid}").into()), true),
            "negative-sudo-uid" => (Some(format!("-{uid}").into()), true),
            "zero-padded-sudo-uid" => (Some(format!("0{uid}").into()), true),
            "leading-space-sudo-uid" => (Some(format!(" {uid}").into()), true),
            "trailing-space-sudo-uid" => (Some(format!("{uid} ").into()), true),
            "trailing-newline-sudo-uid" => (Some(format!("{uid}\n").into()), true),
            "prefix-sudo-uid" => (Some(format!("{uid}0").into()), true),
            "zero-sudo-uid" => (Some("0".into()), true),
            "overflow-sudo-uid" => (Some("4294967296".into()), true),
            "empty-sudo-uid" => (Some(OsString::new()), true),
            "non-utf8-sudo-uid" => (Some(OsString::from_vec(vec![0xff])), true),
            _ => (Some(uid.to_string().into()), false),
        };
        fixture.executor.tree.account = |uid| Ok(uid == unsafe { libc::geteuid() });
        let before = super::invariants::files(&fixture.root);
        let user_dir = fixture
            .executor
            .tree
            .state
            .join("users")
            .join(uid.to_string());
        let user_dir_existed = user_dir.exists();
        let (mut client, server) = UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        std::thread::scope(|scope| {
            let executor = &mut fixture.executor;
            let task = scope.spawn(move || {
                let caller = Caller::from_fd(server.into()).unwrap();
                access::channel::serve(
                    caller,
                    executor,
                    access::channel::Action::Enroll { sudo_uid },
                )
            });
            let mut read = BufReader::new(client.try_clone().unwrap());
            let mut line = String::new();
            read.read_line(&mut line).unwrap();
            assert!(matches!(
                serde_json::from_str::<protocol::Reply>(&line).unwrap(),
                protocol::Reply::Ready { format: protocol::FORMAT, version }
                    if version == crate::identifiers::COMPONENT_VERSION
            ));
            client.write_all(document.as_bytes()).unwrap();
            if case != "no-eof" {
                client.shutdown(Shutdown::Write).unwrap();
            }
            line.clear();
            read.read_line(&mut line).unwrap();
            let reply = serde_json::from_str::<protocol::Reply>(&line).unwrap();
            if case == "valid" {
                assert!(matches!(
                    reply,
                    protocol::Reply::Enrolled { id, uid: enrolled }
                        if id == "enroll-1" && enrolled == uid
                ));
            } else if identity_refused {
                assert!(
                    matches!(
                        &reply,
                        protocol::Reply::Failed {
                            id: Some(id),
                            error: Error::PermissionDenied
                        } if id == "enroll-1"
                    ),
                    "{case}: expected PermissionDenied, got {reply:?}"
                );
            } else {
                assert!(
                    matches!(
                        reply,
                        protocol::Reply::Failed {
                            id: None,
                            error: Error::InvalidRequest
                        }
                    ),
                    "{case}: {reply:?}"
                );
            }
            line.clear();
            assert_eq!(read.read_line(&mut line).unwrap(), 0);
            task.join().unwrap().unwrap();
        });
        if case == "valid" {
            let tree = &fixture.executor.tree;
            let receipt = Receipt::load(tree).unwrap().unwrap();
            assert_eq!(receipt.users.keys().copied().collect::<Vec<_>>(), [uid]);
            assert!(fixture.policy(uid).is_file());
            receipt.verify(tree).unwrap();
        } else {
            assert_eq!(super::invariants::files(&fixture.root), before, "{case}");
            assert_eq!(user_dir.exists(), user_dir_existed, "{case}");
            assert!(!Journal::pending(&fixture.executor.tree).unwrap(), "{case}");
        }
    }
}

#[test]
fn enrollment_entrypoint_refuses_an_ordinary_user_before_answering() {
    assert_ne!(unsafe { libc::geteuid() }, 0);
    let (client, server) = UnixStream::pair().unwrap();
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let caller = Caller::from_fd(server.into()).unwrap();
    assert!(matches!(
        access::enroll_inherited(caller, None),
        Err(Error::PermissionDenied)
    ));
    let mut bytes = Vec::new();
    (&client).read_to_end(&mut bytes).unwrap();
    assert!(bytes.is_empty());
}

#[test]
fn enrollment_entrypoint_refuses_an_executable_other_than_the_installed_helper() {
    assert_ne!(
        std::env::current_exe().unwrap(),
        Path::new(crate::helper::paths::HELPER)
    );
    let (client, server) = UnixStream::pair().unwrap();
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let caller = Caller::from_fd(server.into()).unwrap();
    access::ROOT_ADMITTED.set(true);
    let result = access::enroll_inherited(caller, None);
    access::ROOT_ADMITTED.set(false);
    assert!(
        matches!(result, Err(Error::UntrustedPath)),
        "{:?}",
        result.err()
    );
    let mut bytes = Vec::new();
    (&client).read_to_end(&mut bytes).unwrap();
    assert!(bytes.is_empty());
}
