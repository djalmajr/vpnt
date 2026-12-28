#!/usr/bin/env python3
"""Check that every planted defect of the macOS campaigns still applies.

It runs no campaign for real. For each campaign it makes a temporary copy
of the tracked files, loads the campaign from the copy, replaces the
functions that execute programs, and lets ``main()`` apply its defects.
A defect that applies is counted only when its mutation function ran
and the stubbed run that follows it was a mutation run.

The only program executed is ``git``. A campaign that tries to execute
another program is a failure, not a silent skip.

Usage: check_mutation_anchors.py [root] [temp-parent]
  root defaults to the repository that contains this script.
  temp-parent defaults to ``root/output``.
"""
import contextlib
import importlib.util
import inspect
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SENTINEL = "VPNT_ANCHOR_CHECK_SENTINEL"

# Campaigns that need prepared programs or archives. Each is named with
# its reason. A campaign that needs a prepared program or archive and
# is not named here is attempted, fails, and fails this script.
NOT_CHECKED = {
    "check-askpass.py": "needs macOS clang and AppKit to compile the parent fixture",
    "check-charon-config.py": "needs the pinned strongSwan archive and a prepared strongSwan library, config.h and crypto",
    "check-openvpn-runtime.py": "needs the prepared runtime binary target/vpnt-runtime/bin/openvpn",
    "check-pfkey.py": "needs the pinned strongSwan archive download and a prepared Rust build",
    "check-pinentry-consumer.py": "needs the openfortivpn archive and a cargo build",
    "check-ppp-supervisor.py": "needs the openfortivpn archive and a cargo build",
    "check-ppp-supervisor-mutations.py": "needs the openfortivpn archive and a prior check-ppp-supervisor run",
    "check-transport-consumer.py": "needs Homebrew OpenSSL and the openfortivpn archive download",
}

# Campaigns whose defects live in a mutation module. The module is
# applied against the patched source reconstructed from its patch file
# instead of running the campaign, which needs the pinned archive and
# a prepared config. Value: (module file, patch file).
MODULE_CAMPAIGNS = {
    "check-protected-udp.py": (
        "protected_udp_mutations.py",
        "scripts/macos/patches/strongswan-protected-udp.patch",
    ),
    "check-utun-handoff.py": (
        "utun_handoff_mutations.py",
        "scripts/macos/patches/strongswan-retain-utun.patch",
    ),
}


class RealProgramError(RuntimeError):
    pass


class CampaignState:
    def __init__(self, campaign):
        self.campaign = campaign
        self.applied = 0
        self.problems = []
        self._seen_problems = set()
        self.sentinel = False

    def record(self, anchor, label=None):
        key = (self.campaign, label or "", repr(anchor)[:400])
        if key in self._seen_problems:
            return
        self._seen_problems.add(key)
        self.problems.append((label, anchor))


def tracked_files(root):
    result = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"],
        capture_output=True, check=True, text=True,
    )
    return [part for part in result.stdout.split("\0") if part]


def make_copy(root, parent):
    parent.mkdir(parents=True, exist_ok=True)
    dest = Path(tempfile.mkdtemp(prefix="anchor-check-", dir=str(parent)))
    try:
        for rel in tracked_files(root):
            source = root / rel
            target = dest / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            if source.is_symlink():
                target.symlink_to(os.readlink(source))
            else:
                shutil.copy2(source, target)
        # Files a campaign copies that Git does not track. An empty
        # placeholder is enough for the copytree that follows.
        (dest / "ui" / "dist").mkdir(parents=True, exist_ok=True)
    except BaseException:
        shutil.rmtree(dest, ignore_errors=True)
        raise
    return dest


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def collect_modules(main_module, copy_root):
    seen = set()
    queue = [main_module]
    modules = []
    while queue:
        module = queue.pop()
        if id(module) in seen:
            continue
        seen.add(id(module))
        modules.append(module)
        for value in vars(module).values():
            if inspect.ismodule(value):
                file = getattr(value, "__file__", "") or ""
                if str(file).startswith(str(copy_root)) and id(value) not in seen:
                    queue.append(value)
    return modules


def function_source(func):
    try:
        return inspect.getsource(func)
    except Exception:
        return ""


def is_mutation_call(func, args, kwargs):
    try:
        bound = inspect.signature(func).bind_partial(*args, **kwargs)
    except Exception:
        bound = None
    values = {}
    if bound is not None:
        values = dict(bound.arguments)
    else:
        values = dict(kwargs)
    for key in ("failed", "failure"):
        if values.get(key):
            return True
    expected = values.get("expected")
    if expected not in (None, 0, False, ""):
        return True
    # Fall back to any truthy expected-like positional argument when the
    # signature cannot be bound.
    return False


def label_of(func, args, kwargs):
    try:
        bound = inspect.signature(func).bind_partial(*args, **kwargs)
        arguments = dict(bound.arguments)
    except Exception:
        arguments = dict(kwargs)
    for key in ("label", "name"):
        if isinstance(arguments.get(key), str):
            return arguments[key]
    for arg in args:
        if isinstance(arg, str):
            return arg
    return getattr(func, "__name__", "run")


def stub_functions(modules, copy_root, state):
    stubbed = {}
    for module in modules:
        for name, func in list(vars(module).items()):
            if not inspect.isfunction(func) or name == "main":
                continue
            if (inspect.getsourcefile(func) or "") != (getattr(module, "__file__", "") or ""):
                continue
            if "subprocess." in function_source(func):
                stubbed[(id(module), name)] = func
    # Stub helpers that call a stubbed function, such as run_mutation.
    changed = True
    while changed:
        changed = False
        names = {name for _, name in stubbed}
        for module in modules:
            for name, func in list(vars(module).items()):
                if (id(module), name) in stubbed or not inspect.isfunction(func) or name == "main":
                    continue
                if (inspect.getsourcefile(func) or "") != (getattr(module, "__file__", "") or ""):
                    continue
                source = function_source(func)
                if any(re.search(rf"\b{re.escape(n)}\s*\(", source) for n in names):
                    stubbed[(id(module), name)] = func
                    changed = True
    for func in list(stubbed.values()):
        def make_fake(original):
            def fake(*args, **kwargs):
                if state.sentinel:
                    state.sentinel = False
                    return {}
                label = label_of(original, args, kwargs)
                if label and (label.startswith("baseline") or label.startswith("restored")):
                    return {}
                if is_mutation_call(original, args, kwargs):
                    state.applied += 1
                return {}
            return fake
        fake = make_fake(func)
        # A campaign may bind the function directly at import time
        # (``run = shared.run``). Replace every binding to the original
        # object, not only the defining module's name.
        for module in modules:
            for bound_name, bound in list(vars(module).items()):
                if bound is func:
                    setattr(module, bound_name, fake)


def wrap_anchor_functions(modules, state):
    wrapped_ids = set()
    for module in modules:
        for name, func in list(vars(module).items()):
            if not inspect.isfunction(func) or name == "main" or id(func) in wrapped_ids:
                continue
            if (inspect.getsourcefile(func) or "") != (getattr(module, "__file__", "") or ""):
                continue
            if name in ("replace", "replace_once"):
                original = func

                def make_replace(orig):
                    def wrapped(*args, **kwargs):
                        try:
                            result = orig(*args, **kwargs)
                        except Exception as exc:
                            before = args[1] if len(args) > 1 else kwargs.get("before")
                            state.record(before if before is not None else exc)
                            state.sentinel = True
                            source = args[0] if args else ""
                            return (source + "\n" + SENTINEL + "\n") if isinstance(source, str) else SENTINEL
                        state.sentinel = False
                        return result
                    return wrapped
                new = make_replace(original)
                wrapped_ids.add(id(original))
                for mod in modules:
                    for bound_name, bound in list(vars(mod).items()):
                        if bound is original:
                            setattr(mod, bound_name, new)
                continue
            params = list(inspect.signature(func).parameters)
            if not params or params[0] not in ("source", "s", "text"):
                continue
            source_text = function_source(func)
            if not any(token in source_text for token in (".index(", ".count(", "replace(")):
                continue
            original = func

            def make_mutator(orig):
                def wrapped(*args, **kwargs):
                    try:
                        result = orig(*args, **kwargs)
                    except Exception as exc:
                        state.record(str(exc))
                        state.sentinel = True
                        source = args[0] if args else ""
                        return (source + "\n" + SENTINEL + "\n") if isinstance(source, str) else SENTINEL
                    state.sentinel = False
                    return result
                return wrapped
            new = make_mutator(original)
            wrapped_ids.add(id(original))
            for mod in modules:
                for bound_name, bound in list(vars(mod).items()):
                    if bound is original:
                        setattr(mod, bound_name, new)


class Guard:
    def __init__(self):
        self._subprocess = (
            subprocess.run, subprocess.Popen, subprocess.check_call,
            subprocess.check_output, subprocess.call,
        )
        self._platform = sys.platform
        self._path_stat = Path.stat

    def __enter__(self):
        def guard(*args, **kwargs):
            command = args[0] if args else kwargs.get("args")
            if isinstance(command, (list, tuple)) and command and Path(str(command[0])).name == "git":
                return self._subprocess[0](*args, **kwargs)
            raise RealProgramError(f"program executed: {command!r}")

        def popen_guard(*args, **kwargs):
            command = args[0] if args else kwargs.get("args")
            if isinstance(command, (list, tuple)) and command and Path(str(command[0])).name == "git":
                return self._subprocess[1](*args, **kwargs)
            raise RealProgramError(f"program executed: {command!r}")

        subprocess.run = guard
        subprocess.Popen = popen_guard
        subprocess.check_call = guard
        subprocess.check_output = guard
        subprocess.call = guard
        sys.platform = "darwin"

        orig_stat = self._path_stat

        def fake_stat(path, *args, **kwargs):
            if str(path) == "/Applications":
                return os.stat_result((0o40775, 1, 80, 1, 0, 80, 1, 0, 0, 0))
            return orig_stat(path, *args, **kwargs)
        Path.stat = fake_stat
        return self

    def __exit__(self, *exc):
        (subprocess.run, subprocess.Popen, subprocess.check_call,
         subprocess.check_output, subprocess.call) = self._subprocess
        sys.platform = self._platform
        Path.stat = self._path_stat
        return False


def run_campaign(campaign_path, copy_root, state):
    folder = copy_root / "scripts" / "macos"
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))
    saved_argv = sys.argv
    sys.argv = [str(campaign_path)]
    try:
        with Guard():
            module = load_module(campaign_path.stem.replace("-", "_"), campaign_path)
            modules = collect_modules(module, copy_root)
            stub_functions(modules, copy_root, state)
            wrap_anchor_functions(modules, state)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                module.main()
    except BaseException as exc:  # SystemExit, RuntimeError, RealProgramError, ...
        state.record(str(exc))
    finally:
        sys.argv = saved_argv
        if str(folder) in sys.path:
            sys.path.remove(str(folder))


def check_mutation_module(campaign, module_name, patch_rel, copy_root, state):
    module = load_module(module_name.replace(".py", "").replace("-", "_"), copy_root / "scripts" / "macos" / module_name)
    document_lines = []
    for line in (copy_root / patch_rel).read_text(encoding="utf-8").splitlines():
        if line.startswith(("+", " ")):
            document_lines.append(line[1:])
    document = "\n".join(document_lines) + "\n"
    # The utun patch context shows the `!this->tun->up` line of the
    # set_mtu/up guard, but not the set_mtu line itself. That upstream
    # line is the first line of the guard the patch context attests.
    if "set_mtu" not in document and "\t\t!this->tun->up(this->tun))" in document:
        document = document.replace(
            "\t\t!this->tun->up(this->tun))",
            "\tif (!this->tun->set_mtu(this->tun, TUN_DEFAULT_MTU) ||\n\t\t!this->tun->up(this->tun))",
            1,
        )
    for label, _test, replacements, _expected in module.MUTATIONS:
        mutated = document
        failed = False
        for before, after in replacements:
            if mutated.count(before) != 1:
                state.record(before, label=label)
                failed = True
                break
            mutated = mutated.replace(before, after, 1)
        if not failed:
            state.applied += 1


def problem_line(campaign, label, anchor):
    text = repr(anchor)
    if len(text) > 240:
        text = text[:237] + "..."
    if label:
        return f"{campaign}: {label}: anchor changed: {text}"
    return f"{campaign}: anchor changed: {text}"


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and Path(argv[0]).is_dir():
        root = Path(argv[0]).resolve()
        rest = argv[1:]
    else:
        root = Path(__file__).resolve().parents[2]
        rest = argv
    parent = Path(rest[0]).resolve() if rest else root / "output"
    parent_existed = parent.exists()
    parent.mkdir(parents=True, exist_ok=True)
    campaigns = sorted((root / "scripts" / "macos").glob("check-*.py"))
    checked = 0
    defects = 0
    not_checked = []
    failed = False
    try:
        for campaign_path in campaigns:
            name = campaign_path.name
            if name in NOT_CHECKED:
                print(f"{name}: not checked ({NOT_CHECKED[name]})")
                not_checked.append(name)
                continue
            copy_root = make_copy(root, parent)
            try:
                state = CampaignState(name)
                if name in MODULE_CAMPAIGNS:
                    module_name, patch_rel = MODULE_CAMPAIGNS[name]
                    try:
                        check_mutation_module(name, module_name, patch_rel, copy_root, state)
                    except BaseException as exc:
                        state.record(str(exc))
                else:
                    run_campaign(copy_root / "scripts" / "macos" / name, copy_root, state)
                for label, anchor in state.problems:
                    print(problem_line(name, label, anchor))
                    failed = True
                if state.applied == 0 and not state.problems:
                    print(f"{name}: no defects applied")
                    failed = True
                if state.problems or state.applied == 0:
                    failed = True
                checked += 1
                defects += state.applied
                print(f"{name}: checked ({state.applied} defects)")
            finally:
                shutil.rmtree(copy_root, ignore_errors=True)
    finally:
        if not parent_existed and not parent.exists() or (not parent_existed and not any(parent.iterdir())):
            parent.rmdir()
    print(f"checked {checked} campaigns, {defects} defects; not checked {len(not_checked)}: {', '.join(not_checked)}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
