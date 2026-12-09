use super::*;
use crate::helper::server::caller::Caller;
use crate::install::protocol;
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::Shutdown,
    os::unix::net::UnixStream,
};
#[test]
fn removal_channel_uses_kernel_identity_and_refuses_an_extra_uid_or_second_document() {
    for case in ["uid", "duplicate", "valid"] {
        let mut f = Fixture::new();
        let uid = unsafe { libc::getuid() };
        let other = if uid == 601 { 602 } else { 601 };
        f.activate().unwrap();
        f.seed_users(&[other, uid]);
        let (mut client, server) = UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(4)))
            .unwrap();
        std::thread::scope(|scope| {
            let executor = &mut f.executor;
            let task = scope.spawn(move || {
                let caller = Caller::from_fd(server.into()).unwrap();
                assert_eq!(caller.uid, unsafe { libc::getuid() });
                access::channel::serve(caller, executor, access::channel::Action::Remove)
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
        let task = scope.spawn(move || {
            let caller = Caller::from_fd(server.into()).unwrap();
            access::channel::serve(caller, executor, access::channel::Action::Remove)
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
fn enrollment_channel_binds_reply_and_receipt_to_the_kernel_peer() {
    for (case, document) in [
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
        fixture.executor.account = |uid| {
            if uid == unsafe { libc::geteuid() } {
                Ok(())
            } else {
                Err(Error::InvalidManifest)
            }
        };
        let before = super::invariants::files(&fixture.root);
        let (mut client, server) = UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        std::thread::scope(|scope| {
            let executor = &mut fixture.executor;
            let task = scope.spawn(move || {
                let caller = Caller::from_fd(server.into()).unwrap();
                access::channel::serve(caller, executor, access::channel::Action::Enroll)
            });
            let mut read = BufReader::new(client.try_clone().unwrap());
            let mut line = String::new();
            read.read_line(&mut line).unwrap();
            assert!(matches!(
                serde_json::from_str::<protocol::Reply>(&line).unwrap(),
                protocol::Reply::Ready { format: protocol::FORMAT, version }
                    if version == env!("CARGO_PKG_VERSION")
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
        }
    }
}
