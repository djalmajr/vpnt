//! Round-trip and failure tests for the IPsec ownership witness.
//!
//! Inert: nothing here creates network, namespaces, privileges,
//! connections or subprocesses. Everything runs in a temporary root and
//! against the current namespace.
use super::super::protocol::CidrV4;
use super::witness::{WITNESS, WITNESS_TEMP, build, load, publish, write};
use super::{Egress, Namespace, Receipt, SetupCancellation, parse_cidr};
use crate::netlease::{NetworkGuard, NetworkLock};
use serde_json::json;
use std::{
    env,
    fs::{self},
    io,
    net::Ipv4Addr,
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};

const GENERATION: &str = "0123456789abcdef0123456789abcdef";
const REMOTE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 20);
const VIP: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 2);

struct Root {
    path: PathBuf,
}

impl Root {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = env::temp_dir().join(format!(
            "vpnt-witness-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self { path }
    }

    fn guard(&self) -> NetworkGuard {
        NetworkLock::acquire_test(&self.path, Instant::now() + Duration::from_secs(2)).unwrap()
    }

    fn directory(&self) -> PathBuf {
        let directory = self.path.join(GENERATION);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        directory
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn fixture(plan: Vec<CidrV4>) -> Receipt {
    let namespace = Namespace::current().unwrap();
    Receipt {
        generation: GENERATION.into(),
        boot: namespace.boot.clone(),
        netns: namespace.id,
        reqid: 1,
        if_id: 1,
        remote: REMOTE,
        egress: Egress {
            dev: "eth-fixture".into(),
            prefsrc: Ipv4Addr::new(192, 0, 2, 2),
            gateway: Some(Ipv4Addr::new(192, 0, 2, 1)),
            ifindex: 2,
        },
        routes: plan,
        vip: None,
        creating: false,
        ifindex: None,
        routes_intended: 0,
        address_intended: false,
        confirmed: false,
        complete: false,
    }
}

/// Save the durable pre-effect plan exactly as the admission path does,
/// then make the in-memory receipt carry the accepted selectors. The guard
/// is released before the witness is published: the publish path predates
/// the NetworkGuard.
fn prepared(plan: Vec<CidrV4>, selected: Vec<CidrV4>) -> (Root, PathBuf, Receipt) {
    let root = Root::new();
    let guard = root.guard();
    let directory = root.directory();
    let mut receipt = fixture(plan);
    receipt.save(&directory, &guard).unwrap();
    receipt.select_routes(selected).unwrap();
    (root, directory, receipt)
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(2)
}

fn cancel() -> SetupCancellation {
    SetupCancellation::default()
}

#[test]
fn round_trip_generation() {
    let selected = vec![
        parse_cidr("10.20.0.0/24").unwrap(),
        parse_cidr("10.20.1.0/24").unwrap(),
    ];
    let (root, directory, receipt) =
        prepared(vec![parse_cidr("10.20.0.0/16").unwrap()], selected.clone());
    let deadline = deadline();
    // No guard is held during publication: the owner publishes first.
    publish(&directory, &receipt, VIP, deadline, &cancel()).unwrap();
    let guard = root.guard();
    let durable = Receipt::load(&directory, &guard).unwrap();
    let found = load(&directory, &guard, &durable, deadline, &cancel())
        .unwrap()
        .unwrap();
    assert_eq!(found.generation(), GENERATION);
    assert_eq!(found.boot(), receipt.boot.as_str());
    assert_eq!(found.netns(), receipt.netns);
    assert_eq!(found.reqid(), receipt.reqid);
    assert_eq!(found.if_id(), receipt.if_id);
    assert_eq!(found.vip(), VIP);
    assert_eq!(found.selectors(), &selected[..]);
    let witness = directory.join(WITNESS);
    let meta = fs::metadata(&witness).unwrap();
    assert!(meta.is_file());
    assert_eq!(meta.mode() & 0o7777, 0o600);
    assert_eq!(meta.nlink(), 1);
    assert!(!directory.join(WITNESS_TEMP).exists());
    assert!(directory.join(super::RECEIPT).exists());
}

#[test]
fn max_selection_round_trips() {
    let selected: Vec<CidrV4> = (0..64)
        .map(|n| parse_cidr(&format!("10.0.{n}.0/24")).unwrap())
        .collect();
    let (root, directory, receipt) =
        prepared(vec![parse_cidr("10.0.0.0/8").unwrap()], selected.clone());
    let deadline = deadline();
    publish(&directory, &receipt, VIP, deadline, &cancel()).unwrap();
    let guard = root.guard();
    let durable = Receipt::load(&directory, &guard).unwrap();
    let found = load(&directory, &guard, &durable, deadline, &cancel())
        .unwrap()
        .unwrap();
    assert_eq!(found.selectors(), &selected[..]);
    let bytes = fs::read(directory.join(WITNESS)).unwrap();
    assert!(bytes.len() <= 4096, "witness is bounded by its cap");
}

#[test]
fn over_limit_selection_is_rejected() {
    let selected: Vec<CidrV4> = (0..65)
        .map(|n| parse_cidr(&format!("10.0.{n}.0/24")).unwrap())
        .collect();
    let (_root, directory, receipt) =
        prepared(vec![parse_cidr("10.0.0.0/8").unwrap()], selected.clone());
    let error = publish(&directory, &receipt, VIP, deadline(), &cancel())
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(!directory.join(WITNESS).exists());
    assert!(!directory.join(WITNESS_TEMP).exists());
}

#[test]
fn empty_selection_is_rejected() {
    let root = Root::new();
    let directory = root.directory();
    let mut receipt = fixture(vec![parse_cidr("10.20.0.0/16").unwrap()]);
    receipt.routes = vec![];
    let error = publish(&directory, &receipt, VIP, deadline(), &cancel())
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(!directory.join(WITNESS).exists());
}

#[test]
fn duplicate_selection_is_rejected_at_publish() {
    let root = Root::new();
    let directory = root.directory();
    let first = parse_cidr("10.20.0.0/24").unwrap();
    let mut receipt = fixture(vec![parse_cidr("10.20.0.0/16").unwrap()]);
    receipt.routes = vec![first, first];
    let error = publish(&directory, &receipt, VIP, deadline(), &cancel())
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(!directory.join(WITNESS).exists());
}

#[test]
fn selection_outside_the_plan_is_rejected_at_load() {
    let root = Root::new();
    let guard = root.guard();
    let directory = root.directory();
    let mut receipt = fixture(vec![parse_cidr("10.20.0.0/16").unwrap()]);
    receipt.save(&directory, &guard).unwrap();
    // Constructed directly: select_routes would refuse this shape.
    receipt.routes = vec![parse_cidr("10.30.0.0/24").unwrap()];
    let deadline = deadline();
    publish(&directory, &receipt, VIP, deadline, &cancel()).unwrap();
    let durable = Receipt::load(&directory, &guard).unwrap();
    let error = load(&directory, &guard, &durable, deadline, &cancel())
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn duplicate_selection_is_rejected_at_load() {
    let selected = vec![parse_cidr("10.20.0.0/24").unwrap()];
    let (root, directory, receipt) = prepared(vec![parse_cidr("10.20.0.0/16").unwrap()], selected);
    let deadline = deadline();
    publish(&directory, &receipt, VIP, deadline, &cancel()).unwrap();
    let path = directory.join(WITNESS);
    let mut document: serde_json::Value =
        serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let mut selectors = document["selectors"].as_array().unwrap().clone();
    selectors.push(selectors[0].clone());
    document["selectors"] = serde_json::Value::Array(selectors);
    fs::write(&path, serde_json::to_vec(&document).unwrap()).unwrap();
    let guard = root.guard();
    let durable = Receipt::load(&directory, &guard).unwrap();
    let error = load(&directory, &guard, &durable, deadline, &cancel())
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn future_version_is_rejected() {
    let selected = vec![parse_cidr("10.20.0.0/24").unwrap()];
    let (root, directory, receipt) = prepared(vec![parse_cidr("10.20.0.0/16").unwrap()], selected);
    let deadline = deadline();
    publish(&directory, &receipt, VIP, deadline, &cancel()).unwrap();
    let path = directory.join(WITNESS);
    let mut document: serde_json::Value =
        serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    document["version"] = json!(99);
    fs::write(&path, serde_json::to_vec(&document).unwrap()).unwrap();
    let guard = root.guard();
    let durable = Receipt::load(&directory, &guard).unwrap();
    let error = load(&directory, &guard, &durable, deadline, &cancel())
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn future_or_unknown_backend_is_rejected() {
    let selected = vec![parse_cidr("10.20.0.0/24").unwrap()];
    let (root, directory, receipt) = prepared(vec![parse_cidr("10.20.0.0/16").unwrap()], selected);
    let deadline = deadline();
    publish(&directory, &receipt, VIP, deadline, &cancel()).unwrap();
    let path = directory.join(WITNESS);
    let mut document: serde_json::Value =
        serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    document["backend"] = json!("fortinet");
    fs::write(&path, serde_json::to_vec(&document).unwrap()).unwrap();
    let guard = root.guard();
    let durable = Receipt::load(&directory, &guard).unwrap();
    let error = load(&directory, &guard, &durable, deadline, &cancel())
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn divergent_identity_is_rejected() {
    let selected = vec![parse_cidr("10.20.0.0/24").unwrap()];
    let (root, directory, receipt) = prepared(vec![parse_cidr("10.20.0.0/16").unwrap()], selected);
    let deadline = deadline();
    publish(&directory, &receipt, VIP, deadline, &cancel()).unwrap();
    let path = directory.join(WITNESS);
    let mut document: serde_json::Value =
        serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    document["boot"] = json!("bogus-boot-id");
    fs::write(&path, serde_json::to_vec(&document).unwrap()).unwrap();
    let guard = root.guard();
    let durable = Receipt::load(&directory, &guard).unwrap();
    let error = load(&directory, &guard, &durable, deadline, &cancel())
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn plan_with_different_generation_is_rejected() {
    let selected = vec![parse_cidr("10.20.0.0/24").unwrap()];
    let (root, directory, receipt) = prepared(vec![parse_cidr("10.20.0.0/16").unwrap()], selected);
    let deadline = deadline();
    publish(&directory, &receipt, VIP, deadline, &cancel()).unwrap();
    let mut divergent = fixture(vec![parse_cidr("10.20.0.0/16").unwrap()]);
    divergent.generation = "ffffffffffffffffffffffffffffffff".into();
    let guard = root.guard();
    let error = load(&directory, &guard, &divergent, deadline, &cancel())
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn plan_with_different_reqid_is_rejected() {
    let selected = vec![parse_cidr("10.20.0.0/24").unwrap()];
    let (root, directory, receipt) = prepared(vec![parse_cidr("10.20.0.0/16").unwrap()], selected);
    let deadline = deadline();
    publish(&directory, &receipt, VIP, deadline, &cancel()).unwrap();
    let mut divergent = fixture(vec![parse_cidr("10.20.0.0/16").unwrap()]);
    divergent.reqid = 2;
    divergent.if_id = 2;
    let guard = root.guard();
    let error = load(&directory, &guard, &divergent, deadline, &cancel())
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn plan_with_different_vip_is_rejected() {
    let selected = vec![parse_cidr("10.20.0.0/24").unwrap()];
    let (root, directory, receipt) = prepared(vec![parse_cidr("10.20.0.0/16").unwrap()], selected);
    let deadline = deadline();
    publish(&directory, &receipt, VIP, deadline, &cancel()).unwrap();
    let mut divergent = fixture(vec![parse_cidr("10.20.0.0/16").unwrap()]);
    divergent.vip = Some(Ipv4Addr::new(10, 99, 0, 3));
    let guard = root.guard();
    let error = load(&directory, &guard, &divergent, deadline, &cancel())
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn publication_never_replaces_a_colliding_destination() {
    let selected = vec![parse_cidr("10.20.0.0/24").unwrap()];
    let (_root, directory, receipt) = prepared(vec![parse_cidr("10.20.0.0/16").unwrap()], selected);
    let deadline = deadline();
    publish(&directory, &receipt, VIP, deadline, &cancel()).unwrap();
    let path = directory.join(WITNESS);
    let before = fs::read(&path).unwrap();
    let error = publish(&directory, &receipt, VIP, deadline, &cancel())
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(
        fs::read(&path).unwrap(),
        before,
        "a collision must not replace the destination"
    );
    assert!(
        !directory.join(WITNESS_TEMP).exists(),
        "a failed publish must not leave a new temp for readers"
    );
}

#[test]
fn a_reserved_temp_is_rejected_and_preserved() {
    let root = Root::new();
    let directory = root.directory();
    let temp = directory.join(WITNESS_TEMP);
    fs::write(&temp, b"junk").unwrap();
    let before = fs::read(&temp).unwrap();
    let receipt = fixture(vec![parse_cidr("10.20.0.0/16").unwrap()]);
    let error = publish(&directory, &receipt, VIP, deadline(), &cancel())
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(
        fs::read(&temp).unwrap(),
        before,
        "a pre-existing temp must be preserved and refused"
    );
    assert!(!directory.join(WITNESS).exists());
}

#[test]
fn a_residual_temp_is_rejected_on_load() {
    let root = Root::new();
    let directory = root.directory();
    let temp = directory.join(WITNESS_TEMP);
    fs::write(&temp, b"junk").unwrap();
    let durable = fixture(vec![parse_cidr("10.20.0.0/16").unwrap()]);
    let guard = root.guard();
    let error = load(&directory, &guard, &durable, deadline(), &cancel())
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(
        fs::read(&temp).unwrap(),
        b"junk",
        "a residual temp's content is preserved"
    );
}

#[test]
fn absence_is_explicit() {
    let root = Root::new();
    let directory = root.directory();
    let guard = root.guard();
    let durable = fixture(vec![parse_cidr("10.20.0.0/16").unwrap()]);
    let found = load(&directory, &guard, &durable, deadline(), &cancel()).unwrap();
    assert!(found.is_none());
}

#[test]
fn non_0600_mode_is_rejected() {
    let selected = vec![parse_cidr("10.20.0.0/24").unwrap()];
    let (root, directory, receipt) = prepared(vec![parse_cidr("10.20.0.0/16").unwrap()], selected);
    let deadline = deadline();
    publish(&directory, &receipt, VIP, deadline, &cancel()).unwrap();
    let path = directory.join(WITNESS);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    let guard = root.guard();
    let durable = Receipt::load(&directory, &guard).unwrap();
    let error = load(&directory, &guard, &durable, deadline, &cancel())
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn multiply_linked_witness_is_rejected() {
    let selected = vec![parse_cidr("10.20.0.0/24").unwrap()];
    let (root, directory, receipt) = prepared(vec![parse_cidr("10.20.0.0/16").unwrap()], selected);
    let deadline = deadline();
    publish(&directory, &receipt, VIP, deadline, &cancel()).unwrap();
    let path = directory.join(WITNESS);
    fs::hard_link(&path, directory.join("witness.alias")).unwrap();
    let guard = root.guard();
    let durable = Receipt::load(&directory, &guard).unwrap();
    let error = load(&directory, &guard, &durable, deadline, &cancel())
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn oversize_document_is_rejected() {
    let root = Root::new();
    let directory = root.directory();
    let path = directory.join(WITNESS);
    fs::write(&path, vec![b' '; 5000]).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let durable = fixture(vec![parse_cidr("10.20.0.0/16").unwrap()]);
    let guard = root.guard();
    let error = load(&directory, &guard, &durable, deadline(), &cancel())
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn expired_deadline_is_rejected_at_publish_and_load() {
    let selected = vec![parse_cidr("10.20.0.0/24").unwrap()];
    let (root, directory, receipt) = prepared(vec![parse_cidr("10.20.0.0/16").unwrap()], selected);
    let expired = Instant::now() - Duration::from_secs(60);
    let error = publish(&directory, &receipt, VIP, expired, &cancel())
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(!directory.join(WITNESS).exists());
    let guard = root.guard();
    let durable = Receipt::load(&directory, &guard).unwrap();
    let error = load(&directory, &guard, &durable, expired, &cancel())
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

#[test]
fn cancellation_is_rejected_at_publish_and_load() {
    let selected = vec![parse_cidr("10.20.0.0/24").unwrap()];
    let (root, directory, receipt) = prepared(vec![parse_cidr("10.20.0.0/16").unwrap()], selected);
    let publish_canceled = cancel();
    publish_canceled.cancel();
    let error = publish(&directory, &receipt, VIP, deadline(), &publish_canceled)
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
    assert!(!directory.join(WITNESS).exists());
    let guard = root.guard();
    let durable = Receipt::load(&directory, &guard).unwrap();
    let load_canceled = cancel();
    load_canceled.cancel();
    let error = load(&directory, &guard, &durable, deadline(), &load_canceled)
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
}

#[test]
fn invalid_vip_is_rejected_at_publish() {
    let root = Root::new();
    let directory = root.directory();
    let receipt = fixture(vec![parse_cidr("10.20.0.0/16").unwrap()]);
    let error = publish(
        &directory,
        &receipt,
        Ipv4Addr::new(255, 255, 255, 255),
        deadline(),
        &cancel(),
    )
    .err()
    .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(!directory.join(WITNESS).exists());
}

#[test]
fn fresh_directory_has_no_witness_or_temp() {
    let root = Root::new();
    let directory = root.directory();
    let guard = root.guard();
    let durable = fixture(vec![parse_cidr("10.20.0.0/16").unwrap()]);
    let found = load(&directory, &guard, &durable, deadline(), &cancel()).unwrap();
    assert!(found.is_none());
    assert!(!directory.join(WITNESS_TEMP).exists());
}

#[test]
fn symlinked_directory_is_rejected() {
    let root = Root::new();
    let directory = root.directory();
    let link = root.path.join("directory-link");
    std::os::unix::fs::symlink(&directory, &link).unwrap();
    let receipt = fixture(vec![parse_cidr("10.20.0.0/16").unwrap()]);
    let result = publish(&link, &receipt, VIP, deadline(), &cancel());
    // Opening a symlinked directory through a validated fd refuses the
    // write; the exact errno is platform-dependent, the refusal is the
    // invariant.
    assert!(result.is_err(), "a symlinked directory must be refused");
    assert!(!directory.join(WITNESS).exists());
}

#[test]
fn symlinked_witness_is_rejected() {
    let selected = vec![parse_cidr("10.20.0.0/24").unwrap()];
    let (root, directory, receipt) = prepared(vec![parse_cidr("10.20.0.0/16").unwrap()], selected);
    let deadline = deadline();
    publish(&directory, &receipt, VIP, deadline, &cancel()).unwrap();
    let path = directory.join(WITNESS);
    let alias = directory.join("witness.alias");
    fs::rename(&path, &alias).unwrap();
    std::os::unix::fs::symlink(&alias, &path).unwrap();
    let guard = root.guard();
    let durable = Receipt::load(&directory, &guard).unwrap();
    let result = load(&directory, &guard, &durable, deadline, &cancel());
    assert!(result.is_err(), "a symlinked witness must be refused");
}

#[test]
fn publication_failure_keeps_the_validated_evidence() {
    let root = Root::new();
    let directory = root.directory();
    let mut receipt = fixture(vec![parse_cidr("10.20.0.0/16").unwrap()]);
    receipt
        .select_routes(vec![parse_cidr("10.20.0.0/24").unwrap()])
        .unwrap();
    // Build and validate once, before the write, the way the owner does.
    let deadline = deadline();
    let evidence = build(&receipt, VIP).unwrap();
    assert_eq!(evidence.generation(), GENERATION);
    assert_eq!(
        evidence.selectors(),
        &[parse_cidr("10.20.0.0/24").unwrap()][..]
    );
    assert_eq!(evidence.vip(), VIP);
    // Refuse the write: a reserved temp made by an earlier interrupted
    // publish is never touched.
    fs::write(directory.join(WITNESS_TEMP), b"junk").unwrap();
    let result = write(&directory, &evidence, deadline, &cancel());
    assert!(
        result.is_err(),
        "a reserved temp must abort the write instead of replacing it"
    );
    // The proof survives the failed write: it was retained before the
    // write attempts, never derived from an error, and stays usable.
    assert_eq!(evidence.generation(), GENERATION);
    assert_eq!(
        evidence.selectors(),
        &[parse_cidr("10.20.0.0/24").unwrap()][..]
    );
}
