#!/usr/bin/env python3
"""Discriminating broker/client mutations with an unprivileged fictional peer."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
REPORTS = ROOT / "output/fixtures/broker-oracles"
spec = importlib.util.spec_from_file_location("rust_build_inputs", Path(__file__).with_name("rust_build_inputs.py"))
build_inputs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build_inputs)

def replace(source, before, after):
    if source.count(before) != 1:
        raise RuntimeError(f"Changed mutation anchor: {before!r}")
    return source.replace(before, after)

def expiry(source):
    start=source.index("    fn connect(")
    return source[:start]+replace(source[start:], "if Instant::now() >= expires {", "if false {")

def early_fault(source):
    start=source.index("        if let Err(error) = result {")
    end=source.index("        let _ = stream.shutdown",start)
    return source[:start]+source[end:]

def no_resume(source):
    start=source.index("    pub fn poll(")
    return source[:start]+replace(source[start:],"            self.resume();\n","")

def native_job_expiry(source):
    return replace(source, "let result = if Instant::now() >= work.expires {", "let result = if false {")

def quit_shutdown(source):
    finalize = "    pub(crate) fn finalize_quit(&mut self) -> Snapshot {\n"
    if finalize in source:
        start = source.index(finalize)
        end = source.index("\n    }\n", start)
        body = replace(source[start:end], "        self.component.close();\n        self.retry = None;\n", "")
        return source[:start] + body + source[end:]
    legacy = "            Command::Quit {} => {\n"
    return replace(source, legacy + "                self.component.close();\n                self.retry = None;\n", legacy)

def diagnostics(log,limit=80):
    """The failing tests and their panics, for the CI log: the full log stays
    in REPORTS, which a hosted runner discards when the job ends."""
    lines=log.decode("utf-8","replace").splitlines()
    keep=[]
    covered=0
    for index,line in enumerate(lines):
        if " ... FAILED" in line or "panicked at" in line or "(fail)" in line or line.startswith(("error:","error[")):
            # Each marker brings its next lines; overlapping windows are not repeated.
            keep.extend(lines[max(index,covered):index+6])
            covered=max(covered,index+6)
    return "\n".join((keep or lines[-30:])[:limit])

def report_unexpected(label,log):
    print(f"{label}: unexpected result; failing tests and panics:\n{diagnostics(log)}",file=sys.stderr,flush=True)

def run_ui(copy,label,failed=None,test_file="src/commandFlow.test.ts",test_name=None):
    command=["bun","test",test_file]
    if test_name:
        command += ["--test-name-pattern", test_name]
    result=subprocess.run(command,cwd=copy/"ui",capture_output=True,timeout=30)
    log=result.stdout+result.stderr
    (REPORTS/(label+".log")).write_bytes(log)
    if result.returncode!=(1 if failed else 0):
        report_unexpected(label,log)
        raise RuntimeError(f"{label}: unexpected exit {result.returncode}")
    if failed and (f"(fail) {failed}".encode() not in log or b"error: expect" not in log):
        report_unexpected(label,log)
        raise RuntimeError(f"{label}: expected executed UI assertion, not build/timeout failure")
    print(f"{label}: exit {result.returncode}",flush=True)
    return {"exit":result.returncode,"command":command,"assertion":failed}

def install_ui_dependencies(copy):
    command=["bun","install","--offline","--frozen-lockfile","--ignore-scripts"]
    result=subprocess.run(command,cwd=copy/"ui",capture_output=True,timeout=60)
    log=result.stdout+result.stderr
    (REPORTS/"enrollment-ui-dependencies.log").write_bytes(log)
    if result.returncode != 0:
        report_unexpected("enrollment-ui-dependencies", log)
        raise RuntimeError(f"enrollment-ui-dependencies: unexpected exit {result.returncode}")
    return {"exit":result.returncode,"command":command}

def run(copy,label,filter,failed=None,desktop=False):
    command=["cargo","test","--locked","--offline", "--all-features" if desktop else "--no-default-features","--lib",filter]
    result=subprocess.run(command,cwd=copy,capture_output=True,timeout=240)
    log=result.stdout+result.stderr
    (REPORTS/(label+".log")).write_bytes(log)
    expected=101 if failed else 0
    if result.returncode!=expected:
        report_unexpected(label,log)
        raise RuntimeError(f"{label}: expected {expected}, got {result.returncode}")
    if failed and (f"test {failed} ... FAILED".encode() not in log or b"panicked at" not in log or b"test result: FAILED." not in log):
        report_unexpected(label,log)
        raise RuntimeError(f"{label}: expected executed assertion, not compilation/unrelated failure")
    print(f"{label}: exit {result.returncode}",flush=True)
    return {"exit":result.returncode,"command":command,"assertion":failed}

def main():
    if sys.platform!="darwin" or os.getuid()==0 or os.geteuid()==0:
        raise SystemExit("Run on macOS as an ordinary user; no sudo, helper installation or real VPN")
    REPORTS.mkdir(parents=True,exist_ok=True)
    model="src/broker/mod.rs";commands="src/broker/commands.rs";worker="src/helper/client/worker.rs"
    flow="broker::tests::helper_acceptance_never_claims_traffic_and_cancel_rejects_late_connected_generations"
    denied="broker::tests::incompatible_helper_or_expired_keychain_load_cannot_receive_credentials_or_start_a_tunnel"
    cleanup="helper::client::tests::a_private_child_receives_the_request_and_shutdown_waits_for_its_cleanup_without_killing_it"
    actor="desktop::worker::tests::expired_native_requests_cannot_start_a_demo_or_replay_after_a_ui_timeout"
    recovery="broker::tests::recovery::runtime_restarts_only_after_its_child_exits_and_never_replays_a_connection"
    pacing="broker::tests::recovery::runtime_recovery_revalidates_every_snapshot_and_backs_off_on_unavailable_launchers"
    enrollment="broker::component::tests"
    tunnel_gate="enrollment blocks tunnel start and profile editing on the real panel fixture"
    component_preferences="native preferences wait for enroll_helper (success=true)"
    enrollment_ui=r"enrollment blocks tunnel start and profile editing on the real panel fixture|native preferences wait for"
    dom_tests="src/profileOrigin.test.tsx"
    mutations=[
        ("enroll-probe-ignored",worker,lambda s:replace(s,"Some(_) => Err(Error::EnrollmentRequired),","Some(_) => Ok(()),"),"helper::client::tests::enrollment_probe_uses_fixed_args_and_gates_runtime_on_exit_status",False),
        ("enroll-required-not-detected",model,lambda s:replace(s,"if error == Error::EnrollmentRequired {","if false && error == Error::EnrollmentRequired {"),enrollment+"::enrollment_probe_refusal_requires_authorization_while_other_failures_do_not",False),
        ("enroll-refusal-optimistic","src/broker/component.rs",lambda s:replace(s,"self.component.completion = Some((op.token, Err(operation_error(op.kind, error))));","if op.kind == Kind::Enroll { self.component.enrollment_required = false; } self.component.completion = Some((op.token, Err(operation_error(op.kind, error))));"),enrollment+"::enrollment_refusal_keeps_required_then_retry_waits_for_fresh_runtime",False),
        ("version-admission-omitted","src/broker/snapshot.rs",lambda s:replace(s,'if version != crate::identifiers::COMPONENT_VERSION {','if false {'),denied,False),
        ("accepted-substitutes-traffic-proof",model,lambda s:replace(s,"p.accepted = true;","p.accepted = true; set_state(c, State::Connected);"),flow,False),
        ("stale-generation-invalidates-session",model,lambda s:replace(s,"                if generation < c.generation {\n                    if !state.active() {\n                        self.revoke_suspended_signing(&profile_id, generation);\n                    }\n                    return Ok(());\n                }\n",""),flow,False),
        ("disconnect-all-only-first-profile",commands,lambda s:replace(s,"for id in ids {","for id in ids.into_iter().take(1) {"),flow,False),
        ("probe-disconnects-tunnel",commands,lambda s:replace(s,"protocol::Command::Probe {","protocol::Command::Disconnect {"),flow,False),
        ("expired-keychain-result-starts-tunnel",commands,expiry,denied,False),
        ("process-exit-becomes-off",model,lambda s:replace(s,"set_state(connection, State::HelperMissing);","set_state(connection, State::Off);"),"broker::tests::helper_loss_removes_connected_indications_without_turning_process_exit_into_off",False),
        ("initial-active-snapshot-accepted","src/broker/snapshot.rs",lambda s:replace(s,".any(|s| s.generation != 0 || s.state != State::Off)",".any(|_| false)"),"broker::tests::an_initial_connected_snapshot_is_rejected_before_any_credential_load",False),
        ("owned-helper-killed-during-cleanup",worker,lambda s:replace(s,"let waited = child.wait()","let _ = child.kill(); let waited = child.wait()"),cleanup,False),
        ("channel-fault-delayed-until-child-exit",worker,early_fault,"helper::client::tests::malformed_and_incompatible_replies_fail_the_channel_instead_of_becoming_snapshots",False),
        ("inherited-environment-reaches-helper",worker,lambda s:replace(s,"            .env_clear()\n",""),cleanup,False),
        ("expired-native-job-executed","src/desktop_actor.rs",native_job_expiry,actor,True),
        ("runtime-never-resumes",model,no_resume,recovery,False),
        ("runtime-replaced-before-reap","src/broker/retry.rs",lambda s:replace(s," || previous.is_some_and(|c| !c.finished())",""),recovery,False),
        ("runtime-retry-unpaced","src/broker/retry.rs",lambda s:replace(s,"Instant::now() < self.next || ",""),pacing,False),
        ("runtime-resumes-without-snapshot",model,lambda s:replace(s,"self.startup = Instant::now() + Duration::from_secs(5);\n                self.begin();","self.startup = Instant::now() + Duration::from_secs(5);"),recovery,False),
        # Either shutdown guard alone prevents restart. Remove both to test
        # the observable regression instead of an equivalent single-line edit.
        ("quit-relaunches-runtime",commands,quit_shutdown,recovery,False),
    ]
    ui="ui/src/commandFlow.ts"
    poll="a poll started before cancellation cannot restore the old snapshot or error"
    action="an earlier action cannot overwrite a newer action or authorize its navigation"
    ui_mutations=[
        ("old-poll-restores-snapshot",ui,lambda s:replace(s,"if (!live() || started !== revision || appliedPollSeq > seq) {","if (!live() || appliedPollSeq > seq) {"),poll),
        ("old-poll-restores-error",ui,lambda s:replace(s,"if (live() && started === revision && appliedPollSeq <= seq)","if (live() && appliedPollSeq <= seq)"),poll),
        ("old-action-overwrites-or-navigates",ui,lambda s:replace(s,"      const snapshot = await invoke(command);\n      if (!current()) return { ok: false, superseded: true };\n","      const snapshot = await invoke(command);\n"),action),
        ("late-error-of-an-action-lost",ui,lambda s:replace(s,"if (component || !issuedDuringComponent) report(code, identity);","if (!superseded) report(code, identity);"),"VPT-183 case 1: the first error survives a second command in either answer order"),
        ("error-during-component-change-shown",ui,lambda s:replace(s,"if (component || !issuedDuringComponent) report(code, identity);","report(code, identity);"),"component results survive unrelated preference commands"),
        ("polling-overlaps-actions",ui,lambda s:replace(s,"      if (running) return false;\n",""),"polling pauses for all pending actions and resumes after both success and failure"),
        ("disposed-poll-publishes-snapshot",ui,lambda s:replace(s,"if (!live() || started !== revision || appliedPollSeq > seq) {","if (started !== revision || appliedPollSeq > seq) {"),"disposed polling cannot affect the active page"),
        ("disposed-poll-publishes-error",ui,lambda s:replace(s,"if (live() && started === revision && appliedPollSeq <= seq)","if (started === revision && appliedPollSeq <= seq)"),"disposed polling cannot affect the active page"),
        ("stale-poll-overwrites-newer",ui,lambda s:replace(s,"if (!live() || started !== revision || appliedPollSeq > seq) {","if (!live() || started !== revision) {"),"VPT-127: a poll started earlier cannot overwrite a newer poll's snapshot"),
        ("component-result-superseded",ui,lambda s:replace(s,"? started === componentRevision","? started === revision"),"component results survive unrelated preference commands"),
    ]
    enrollment_ui_mutations=[
        ("enroll-tunnel-start-allowed","ui/src/App.tsx",lambda s:replace(s,"enrollmentBlocked={!!enrollment}","enrollmentBlocked={false}"),tunnel_gate,tunnel_gate),
        ("component-busy-preference-allowed","ui/src/screens/Preferences.tsx",lambda s:replace(s,"settings.preferencesPending || nativePreferencesBusy","settings.preferencesPending"),component_preferences,r"native preferences wait for enroll_helper \(success=true\)"),
    ]
    source = {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for base in ["src", "tests", "ui/src"] for p in sorted((ROOT / base).rglob("*")) if p.is_file()}
    for name in ["ui/package.json", "ui/bun.lock", "scripts/macos/check-broker.py"]:
        source[name] = hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
    for key, digest in build_inputs.source_hashes(ROOT).items():
        if key in source and source[key] != digest:
            raise RuntimeError(f"conflicting build input hash: {key}")
        source[key] = digest
    receipt = {"sourceSha256": dict(sorted(source.items()))}
    try:
        with tempfile.TemporaryDirectory(prefix="copy-", dir=REPORTS) as temporary:
            copy = Path(temporary)
            for name in ["Cargo.toml", "Cargo.lock"]: shutil.copy2(ROOT / name, copy / name)
            for name in ["src", "tests", "scripts/macos/patches", "ui/dist", "ui/src", "packaging/linux"]: shutil.copytree(ROOT / name, copy / name)
            for name in ["ui/package.json", "ui/bun.lock"]:
                shutil.copy2(ROOT / name, copy / name)
            build_inputs.copy_into(ROOT, copy)
            receipt["enrollment-ui-dependencies"]=install_ui_dependencies(copy)
            baselines = [("broker", "broker::tests", False), ("client", "helper::client", False), ("actor", actor, True), ("enrollment", enrollment, False)]
            for label,filter,desktop in baselines:receipt["baseline-"+label]=run(copy,"baseline-"+label,filter,desktop=desktop)
            for label,file,mutate,expected,desktop in mutations:
                path=copy/file;original=path.read_text()
                try:
                    path.write_text(mutate(original));receipt[label]=run(copy,label,expected,expected,desktop)
                finally:path.write_text(original)
            for label,filter,desktop in baselines:receipt["restored-"+label]=run(copy,"restored-"+label,filter,desktop=desktop)
            receipt["baseline-ui"]=run_ui(copy,"baseline-ui")
            for label,file,mutate,expected in ui_mutations:
                path=copy/file;original=path.read_text()
                try:
                    path.write_text(mutate(original));receipt[label]=run_ui(copy,label,expected)
                finally:path.write_text(original)
            receipt["restored-ui"]=run_ui(copy,"restored-ui")
            receipt["baseline-enrollment-ui"]=run_ui(copy,"baseline-enrollment-ui",test_file=dom_tests,test_name=enrollment_ui)
            for label,file,mutate,expected,test_name in enrollment_ui_mutations:
                path=copy/file;original=path.read_text()
                try:
                    path.write_text(mutate(original));receipt[label]=run_ui(copy,label,expected,dom_tests,test_name)
                finally:path.write_text(original)
            receipt["restored-enrollment-ui"]=run_ui(copy,"restored-enrollment-ui",test_file=dom_tests,test_name=enrollment_ui)
    finally:(REPORTS/"receipt.json").write_text(json.dumps(receipt,indent=2)+"\n")
    print(f"Killed {len(mutations)} broker and {len(ui_mutations) + len(enrollment_ui_mutations)} UI mutations; {len(baselines) * 2 + 4} baselines/restorations passed; copy removed")

if __name__=="__main__":main()
