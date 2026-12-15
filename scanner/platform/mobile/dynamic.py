"""Dynamic analysis helpers: ADB pull/probe and Frida scripts.

Everything here shells out only when the operator explicitly invokes
it and the tool is present on PATH; absence (or a dry run) returns a
structured result instead of raising, mirroring the platform's
capability-gating style.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

FRIDA_SCRIPTS: dict[str, str] = {
    "ssl-pinning-bypass": r"""
// Enumerator: OkHttp CertificatePinner + TrustManager bypass (lab use only)
try {
  const CP = Java.use('okhttp3.CertificatePinner');
  CP.check.overload('java.lang.String', 'java.util.List').implementation = function () { return; };
  CP.check.overload('java.lang.String', 'java.security.cert.Certificate[]').implementation = function () { return; };
} catch (e) { console.log('[enum] CertificatePinner hook skipped: ' + e); }
try {
  const TM = Java.use('javax.net.ssl.SSLContext');
  console.log('[enum] ssl-pinning-bypass armed');
} catch (e) {}
""",
    "root-detection-probe": r"""
// Enumerator: observe (do not bypass) root / instrumentation checks
const probes = ['/sbin/su', '/system/bin/su', 'com.topjohnwu.magisk', 'de.robv.android.xposed'];
Java.perform(function () {
  probes.forEach(function (p) {
    try {
      const F = Java.use('java.io.File');
      const exists = F.$new(p).exists();
      if (exists) console.log('[enum] root indicator present: ' + p);
    } catch (e) {}
  });
});
""",
    "crypto-observe": r"""
// Enumerator: log Cipher/Mac init parameters
Java.perform(function () {
  try {
    const C = Java.use('javax.crypto.Cipher');
    C.getInstance.overload('java.lang.String').implementation = function (t) {
      console.log('[enum] Cipher.getInstance(' + t + ')');
      return this.getInstance(t);
    };
  } catch (e) { console.log('[enum] Cipher hook skipped: ' + e); }
});
""",
}


def tool_status(adb: str | None = None, frida: str | None = None) -> dict:
    return {
        "adb": adb or shutil.which("adb") or "",
        "frida": frida or shutil.which("frida") or "",
    }


def list_packages(serial: str = "", adb: str | None = None, timeout: int = 30) -> dict:
    adb_bin = adb or shutil.which("adb")
    if not adb_bin:
        return {"available": False, "packages": [], "error": "adb not on PATH"}
    cmd = [adb_bin] + (["-s", serial] if serial else []) + ["shell", "pm", "list", "packages"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"available": True, "packages": [], "error": str(exc)}
    packages = sorted(
        line[8:].strip() for line in proc.stdout.splitlines() if line.startswith("package:")
    )
    return {"available": True, "packages": packages, "error": proc.stderr.strip()}


def pull_apk(
    package: str,
    out_dir: str,
    serial: str = "",
    adb: str | None = None,
    timeout: int = 300,
    dry_run: bool = False,
) -> dict:
    adb_bin = adb or shutil.which("adb")
    base = [adb_bin] + (["-s", serial] if serial else []) if adb_bin else []
    commands = [
        [*base, "shell", "pm", "path", package],
        [*base, "pull", "<device-apk-path>", str(Path(out_dir) / f"{package}.apk")],
    ]
    if dry_run:
        return {"available": bool(adb_bin), "dry_run": True, "commands": commands, "pulled": []}
    if not adb_bin:
        return {"available": False, "pulled": [], "error": "adb not on PATH"}
    try:
        proc = subprocess.run(
            [*base, "shell", "pm", "path", package],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        paths = [l[8:].strip() for l in proc.stdout.splitlines() if l.startswith("package:")]
        if not paths:
            return {
                "available": True,
                "pulled": [],
                "error": f"pm path returned nothing for {package}",
            }
        dest_dir = Path(out_dir)
        dest_dir.mkdir(parents=True, exist_ok=True)
        pulled = []
        for device_path in paths:
            dest = dest_dir / (
                f"{package}.apk"
                if len(paths) == 1
                else f"{package}-{Path(device_path).parent.name}.apk"
            )
            pull = subprocess.run(
                [*base, "pull", device_path, str(dest)],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            if pull.returncode == 0 and dest.exists():
                pulled.append(str(dest))
            else:
                return {
                    "available": True,
                    "pulled": pulled,
                    "error": (pull.stderr or pull.stdout).strip(),
                }
        return {"available": True, "pulled": pulled, "error": ""}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"available": True, "pulled": [], "error": str(exc)}


def run_frida(
    package: str,
    script_name: str,
    serial: str = "",
    frida: str | None = None,
    timeout: int = 60,
    dry_run: bool = False,
) -> dict:
    frida_bin = frida or shutil.which("frida")
    script = FRIDA_SCRIPTS.get(script_name, "")
    cmd = (
        ([frida_bin] if frida_bin else ["frida"])
        + (["-D", serial] if serial else [])
        + ["-n", package, "-e", script]
    )
    if dry_run:
        return {
            "available": bool(frida_bin),
            "dry_run": True,
            "command": cmd,
            "script": script_name,
            "output": "",
        }
    if not frida_bin:
        return {
            "available": False,
            "script": script_name,
            "output": "",
            "error": "frida not on PATH",
        }
    if not script:
        return {
            "available": True,
            "script": script_name,
            "output": "",
            "error": f"unknown script {script_name!r}; choices: {sorted(FRIDA_SCRIPTS)}",
        }
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return {
            "available": True,
            "script": script_name,
            "output": (proc.stdout + proc.stderr)[:20000],
            "returncode": proc.returncode,
            "error": "",
        }
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"available": True, "script": script_name, "output": "", "error": str(exc)}
