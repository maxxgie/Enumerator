"""Isolated ``Updater.exe`` helper entry point.

This tiny program is built as a separate frozen executable so the
running application can exit while the install is replaced:

1. wait for the parent application PID to exit;
2. run the downloaded installer silently (or restore a backup);
3. record the outcome in a JSON state file;
4. optionally relaunch the application.

It deliberately imports as little as possible and never touches the
database or network.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

_STILL_ACTIVE = 259


def _utcnow() -> str:
    return datetime.now(UTC).isoformat()


def pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return False
        try:
            code = ctypes.c_ulong(0)
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return False
            return code.value == _STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def wait_for_exit(pid: int, timeout: float = 120.0, poll: float = 0.25) -> bool:
    deadline = time.monotonic() + timeout
    while pid_alive(pid):
        if time.monotonic() >= deadline:
            return False
        time.sleep(poll)
    return True


def _write_state(path: Path | None, payload: dict) -> None:
    if path is None:
        return
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    except OSError:
        pass


def _log(log_file: Path | None, message: str) -> None:
    line = f"{_utcnow()} {message}"
    print(line, flush=True)
    if log_file is not None:
        try:
            log_file.parent.mkdir(parents=True, exist_ok=True)
            with open(log_file, "a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        except OSError:
            pass


def _installer_command(installer: Path, log_file: Path | None) -> list[str]:
    suffix = installer.suffix.lower()
    if suffix == ".msi":
        cmd = ["msiexec", "/i", str(installer), "/qn", "/norestart"]
        if log_file:
            cmd += ["/l*v", str(log_file)]
        return cmd
    cmd = [str(installer), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"]
    if log_file:
        cmd += [f"/LOG={log_file}"]
    return cmd


def run_install(args) -> int:
    log_file = Path(args.log_file) if args.log_file else None
    state_file = Path(args.state_file) if args.state_file else None
    installer = Path(args.installer)
    _log(log_file, f"waiting for pid {args.pid} to exit")
    if args.pid and not wait_for_exit(args.pid, timeout=args.wait_timeout):
        _log(log_file, f"timed out waiting for pid {args.pid}")
        _write_state(state_file, {"status": "failed", "reason": "parent did not exit",
                                  "installer": str(installer), "finished_at": _utcnow()})
        return 2
    if not installer.is_file():
        _log(log_file, f"installer not found: {installer}")
        _write_state(state_file, {"status": "failed", "reason": "installer missing",
                                  "installer": str(installer), "finished_at": _utcnow()})
        return 2
    cmd = _installer_command(installer, log_file)
    _log(log_file, f"running installer: {' '.join(cmd)}")
    try:
        result = subprocess.run(cmd, timeout=args.install_timeout, check=False)
        exit_code = result.returncode
    except (OSError, subprocess.TimeoutExpired) as exc:
        _log(log_file, f"installer failed to run: {exc}")
        _write_state(state_file, {"status": "failed", "reason": str(exc),
                                  "installer": str(installer), "finished_at": _utcnow()})
        return 3
    status = "installed" if exit_code == 0 else "failed"
    _log(log_file, f"installer exited with code {exit_code}")
    _write_state(state_file, {"status": status, "exit_code": exit_code,
                              "installer": str(installer), "finished_at": _utcnow()})
    if status == "installed" and args.relaunch and args.app_exe:
        app_exe = Path(args.app_exe)
        if app_exe.is_file():
            _log(log_file, f"relaunched {app_exe}")
            try:
                subprocess.Popen([str(app_exe)], close_fds=True)
            except OSError as exc:
                _log(log_file, f"relaunch failed: {exc}")
    return 0 if status == "installed" else 4


def run_rollback(args) -> int:
    try:
        from .installer import restore_backup
    except ImportError:  # frozen Updater.exe runs as __main__ (no package)
        from scanner.platform.updater.installer import restore_backup

    log_file = Path(args.log_file) if args.log_file else None
    state_file = Path(args.state_file) if args.state_file else None
    _log(log_file, f"waiting for pid {args.pid} to exit (rollback)")
    if args.pid and not wait_for_exit(args.pid, timeout=args.wait_timeout):
        _write_state(state_file, {"status": "failed", "reason": "parent did not exit",
                                  "finished_at": _utcnow()})
        return 2
    restore_backup(args.backup, args.install_dir or None)
    _log(log_file, f"restored backup {args.backup}")
    _write_state(state_file, {"status": "rolled_back", "backup": str(args.backup),
                              "finished_at": _utcnow()})
    if args.relaunch and args.app_exe and Path(args.app_exe).is_file():
        try:
            subprocess.Popen([str(args.app_exe)], close_fds=True)
        except OSError:
            pass
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="Updater", description="Enumerator isolated updater helper")
    parser.add_argument("--installer", default="")
    parser.add_argument("--backup", default="")
    parser.add_argument("--install-dir", default="")
    parser.add_argument("--pid", type=int, default=0)
    parser.add_argument("--wait-timeout", type=float, default=120.0)
    parser.add_argument("--install-timeout", type=float, default=1800.0)
    parser.add_argument("--app-exe", default="")
    parser.add_argument("--relaunch", action="store_true")
    parser.add_argument("--rollback", action="store_true")
    parser.add_argument("--log-file", default="")
    parser.add_argument("--state-file", default="")
    args = parser.parse_args(argv)
    if args.rollback:
        if not args.backup:
            parser.error("--backup is required for --rollback")
        return run_rollback(args)
    if not args.installer:
        parser.error("--installer is required unless --rollback is given")
    return run_install(args)


if __name__ == "__main__":
    sys.exit(main())
