"""testssl.sh engine — TLS security testing via cygwin/bash streaming.

The engine runs the upstream `testssl.sh` script through `bash.exe` on
Windows/Cygwin, never through a direct `testssl.sh` invocation. Execution is
fully streaming: stdout and stderr are consumed line-by-line, progress is
yielded as StreamResult objects, and findings are parsed from the real
testssl.sh report text. After execution, results are written through the
standard recon-source flow: ``create_recon_source`` / ``record_recon_result``
/ ``finish_recon_source``.

Replaces the old `testssl_binary` configuration and `communicate()`-based execution.
"""

from __future__ import annotations

import asyncio
import logging
import re
import shutil
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, AsyncIterator

from ...core.db import Database
from ..contracts import (
    Engine,
    EngineConfig,
    EngineDescriptor,
    EngineExecutionContext,
    EngineExecutionResult,
    EngineHealth,
    StreamResult,
)

logger = logging.getLogger("enumerator.engine_ecosystem.engines.testssl")

# testssl.sh is always executed under bash.exe for Windows/Cygwin support.
# Direct `testssl.sh` discovery is intentionally no longer used.
_TESTSSL_SCRIPT_NAMES = ["testssl.sh", "testssl.sh.exe", "testssl"]
_BASH_NAMES = ["bash.exe", "bash"]


@dataclass
class TestsslEngineConfig:
    testssl_script: str | None = None
    testssl_bash: str | None = None
    testssl_timeout_seconds: float = 600.0
    record_to_db: bool = True
    confidence: float = 0.85
    color: bool = False  # --color 0 is the default for streaming

    @classmethod
    def from_engine_config(cls, config: EngineConfig) -> TestsslEngineConfig:
        values = config.values or {}
        return cls(
            testssl_script=values.get("testssl_script"),
            testssl_bash=values.get("testssl_bash"),
            testssl_timeout_seconds=float(
                values.get("testssl_timeout_seconds", 600.0)
            ),
            record_to_db=bool(values.get("record_to_db", True)),
            confidence=float(values.get("confidence", 0.85)),
            color=bool(values.get("testssl_color", False)),
        )


class TestsslEngine(Engine):
    output_format = "text"

    def __init__(
        self,
        descriptor: EngineDescriptor,
        config: EngineConfig | None = None,
        *,
        db: Database | None = None,
        program_id: int | None = None,
    ):
        super().__init__(
            descriptor,
            config or EngineConfig(engine_id=descriptor.engine_id),
        )
        self._config = TestsslEngineConfig.from_engine_config(self.config)
        self._db = db
        self._program_id = program_id
        self._bash_path: str | None = None
        self._testssl_script: str | None = None
        self._scan_logs: list[str] = []
        self._temp_script_paths: list[str] = []
        self._hash_buffers: set[str] = set()
        self._hash_buffers: set[str] = set()

    # -- lifecycle ---------------------------------------------------------

    async def install_check(self) -> bool:
        """Validate the cygwin/bash + testssl.sh integration.

        Returns True only when ``bash.exe`` is available on PATH, the
        ``testssl.sh`` script is discoverable, and ``bash.exe testssl.sh
        --help`` executes without error.
        """
        self._bash_path = self._discover_bash()
        if self._bash_path is None:
            self._health.mark_unhealthy(
                "bash.exe not found",
                errors=["bash.exe is required to run testssl.sh on Windows"],
            )
            return False

        self._testssl_script = self._discover_testssl_script()
        if self._testssl_script is None:
            self._health.mark_unhealthy(
                "testssl.sh script not found",
                errors=[
                    "testssl.sh script must be discoverable under cygwin or PATH",
                ],
            )
            return False

        if not await self._verify_help():
            self._health.mark_unhealthy(
                "bash.exe testssl.sh --help failed",
                errors=["testssl.sh did not respond to --help under bash.exe"],
            )
            return False

        self._health.mark_healthy(
            "testssl.sh ready",
            bash=self._bash_path,
            script=self._testssl_script,
        )
        return True

    async def configure(self, config: EngineConfig) -> None:
        """Validate and apply configuration."""
        self.config = config
        self._config = TestsslEngineConfig.from_engine_config(config)
        if self._config.testssl_script:
            self._testssl_script = self._config.testssl_script
        elif not self._testssl_script:
            self._testssl_script = self._discover_testssl_script()
        self._health.mark_healthy("Configured")

    async def start(self) -> None:
        """Ensure the integration is ready for streaming execution."""
        if self._bash_path is None:
            self._bash_path = self._discover_bash()
        if self._bash_path is None:
            raise RuntimeError("bash.exe not found; run install_check first")
        if self._testssl_script is None:
            self._testssl_script = self._discover_testssl_script()
        if self._testssl_script is None:
            raise RuntimeError("testssl.sh script not found; run install_check first")
        self._health.mark_healthy("testssl.sh ready")

    async def health_check(self) -> EngineHealth:
        """Re-validate the bash + testssl.sh integration."""
        if self._bash_path is None or self._testssl_script is None:
            self._health.mark_unhealthy(
                "testssl.sh not configured",
                errors=["bash.exe or testssl.sh script missing"],
            )
            return self._health

        try:
            if await self._verify_help():
                self._health.mark_healthy(
                    "testssl.sh healthy",
                    bash=self._bash_path,
                    script=self._testssl_script,
                )
            else:
                self._health.mark_unhealthy(
                    "bash.exe testssl.sh --help failed during health check"
                )
        except Exception as exc:  # pragma: no cover - defensive health path
            self._health.mark_unhealthy(
                "testssl.sh health check error", errors=[str(exc)]
            )
        return self._health

    async def stop(self, timeout_seconds: int = 30) -> None:
        """No long-running process to stop in this streaming model."""
        self._health.mark_healthy("testssl.sh stopped")

    async def shutdown(self) -> None:
        """Release any held resources."""
        self._hash_buffers.clear()
        self._health.mark_healthy("testssl.sh shut down", errors=[])

    # -- execution --------------------------------------------------------

    async def execute(self, context: EngineExecutionContext) -> EngineExecutionResult:
        """Run testssl.sh against every target and return the aggregated result.

        This delegates to ``execute_stream`` and buffers findings for the
        non-streaming contract path.
        """
        started_at = datetime.now(UTC)
        targets = context.targets or []
        if not targets:
            return EngineExecutionResult(
                execution_id=context.execution_id,
                engine_id=self.engine_id,
                status="failed",
                started_at=started_at,
                errors=["no targets provided"],
            )

        program_id = context.program_id or self._program_id
        discovered: list[dict[str, Any]] = []
        errors: list[str] = []
        targets_scanned = 0

        async for stream in self._run_targets_stream(context, targets):
            if stream.kind == "finding":
                discovered.append(stream.data)
            elif stream.kind == "log":
                errors.append(stream.data.get("error", ""))
            elif stream.kind == "status" and stream.data.get("final"):
                targets_scanned = stream.data.get("targets_scanned", 0)

        source_id = None
        if self._db is not None and program_id is not None and discovered:
            try:
                source_id = await self._record_to_database(
                    targets, discovered, program_id
                )
            except Exception as exc:
                logger.warning("failed to record testssl results to DB: %s", exc)
                errors.append(f"database: {exc}")

        completed_at = datetime.now(UTC)
        status = "completed" if not errors else "partial"
        return EngineExecutionResult(
            execution_id=context.execution_id,
            engine_id=self.engine_id,
            status=status,
            started_at=started_at,
            completed_at=completed_at,
            duration_ms=(completed_at - started_at).total_seconds() * 1000,
            targets_scanned=targets_scanned,
            raw_results=discovered,
            errors=errors,
            metrics={
                "tls_issues_found": len(discovered),
                "source_id": source_id,
            },
        )

    async def execute_stream(
        self, context: EngineExecutionContext
    ) -> AsyncIterator[StreamResult]:
        """Stream testssl.sh results for every target."""
        targets = context.targets or []
        if not targets:
            yield StreamResult(
                execution_id=context.execution_id,
                engine_id=self.engine_id,
                sequence=0,
                kind="status",
                data={"status": "failed", "targets_scanned": 0, "final": True},
            )
            return

        async for stream in self._run_targets_stream(context, targets):
            yield stream

    # -- streaming execution -----------------------------------------------

    async def _run_targets_stream(
        self, context: EngineExecutionContext, targets: list[str]
    ) -> AsyncIterator[StreamResult]:
        """Stream one target after another through bash.exe testssl.sh."""
        if self._bash_path is None:
            self._bash_path = self._discover_bash()
        if self._bash_path is None:
            yield StreamResult(
                execution_id=context.execution_id,
                engine_id=self.engine_id,
                sequence=0,
                kind="status",
                data={
                    "status": "failed",
                    "targets_scanned": 0,
                    "final": True,
                },
            )
            return

        if self._testssl_script is None:
            self._testssl_script = self._discover_testssl_script()
        if self._testssl_script is None:
            yield StreamResult(
                execution_id=context.execution_id,
                engine_id=self.engine_id,
                sequence=0,
                kind="status",
                data={
                    "status": "failed",
                    "targets_scanned": 0,
                    "final": True,
                },
            )
            return

        yield StreamResult(
            execution_id=context.execution_id,
            engine_id=self.engine_id,
            sequence=0,
            kind="status",
            data={
                "status": "running",
                "targets_scanned": 0,
                "final": False,
            },
        )

        scanned = 0
        errors: list[str] = []
        counter = [0]

        for target in targets:
            scanned += 1
            async for event in self._emit_target_stream(
                context, target, counter, errors
            ):
                yield event

        sequence = counter[0]
        if errors:
            for err in errors:
                sequence += 1
                counter[0] = sequence
                yield StreamResult(
                    execution_id=context.execution_id,
                    engine_id=self.engine_id,
                    sequence=sequence,
                    kind="log",
                    data={"error": err},
                )

        yield StreamResult(
            execution_id=context.execution_id,
            engine_id=self.engine_id,
            sequence=sequence + 1,
            kind="status",
            data={
                "status": "completed" if not errors else "partial",
                "targets_scanned": scanned,
                "final": True,
            },
        )

    async def _emit_target_stream(
        self,
        context: EngineExecutionContext,
        target: str,
        counter: list[int],
        errors: list[str],
    ) -> AsyncIterator[StreamResult]:
        """Stream one target and emit findings/status/logs."""
        self._log(f"testssl: starting {target}")

        try:
            async for fragment in self._run_testssl_stream(target):
                counter[0] += 1
                if fragment.kind == "finding":
                    yield StreamResult(
                        execution_id=context.execution_id,
                        engine_id=self.engine_id,
                        sequence=counter[0],
                        kind="finding",
                        data=fragment.data,
                    )
                elif fragment.kind == "log":
                    yield StreamResult(
                        execution_id=context.execution_id,
                        engine_id=self.engine_id,
                        sequence=counter[0],
                        kind="log",
                        data=fragment.data,
                    )
                else:
                    yield StreamResult(
                        execution_id=context.execution_id,
                        engine_id=self.engine_id,
                        sequence=counter[0],
                        kind="status",
                        data=fragment.data,
                    )
        except Exception as exc:
            self._log(f"testssl failed for {target}: {exc}")
            logger.exception("testssl failed for %s: %s", target, exc)
            errors.append(f"{target}: {exc}")
            counter[0] += 1
            yield StreamResult(
                execution_id=context.execution_id,
                engine_id=self.engine_id,
                sequence=counter[0],
                kind="log",
                data={"error": f"{target}: {exc}"},
            )
            return

        self._log(f"testssl: finished {target}")

    async def _run_testssl_stream(
        self, target: str
    ) -> AsyncIterator[StreamResult]:
        """Execute ``bash.exe testssl.sh --color 0 <target>`` and stream results.

        **stdout** and **stderr** are consumed line-by-line so the GUI and
        downstream consumers see live output. The report summary is parsed
        from the real testssl.sh text output, not from a JSON dump.
        """
        color_flag = "0" if not self._config.color else "1"
        cmd = [
            self._bash_path,
            self._testssl_script,
            "--color",
            color_flag,
            target,
        ]

        self._log(f"testssl: running {' '.join(cmd)}")

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError as exc:
            raise RuntimeError(
                f"bash.exe or testssl.sh not executable: {exc}"
            ) from exc

        yield StreamResult(
            execution_id="",  # caller replays execution_id per target
            engine_id=self.engine_id,
            sequence=0,
            kind="status",
            data={
                "status": "running",
                "target": target,
                "command": " ".join(cmd),
            },
        )

        stdout_buffer: list[str] = []
        stderr_buffer: list[str] = []
        read_timeout = 5.0
        deadline = asyncio.get_running_loop().time() + self._config.testssl_timeout_seconds
        stdout_task: asyncio.Task | None = None
        stderr_task: asyncio.Task | None = None

        try:
            if proc.stdout is not None:
                stdout_task = asyncio.ensure_future(_read_stream(proc.stdout))
            if proc.stderr is not None:
                stderr_task = asyncio.ensure_future(_read_stream(proc.stderr))

            started_sec = asyncio.get_running_loop().time()
            while True:
                remaining = deadline - asyncio.get_running_loop().time()
                if remaining <= 0:
                    raise TimeoutError(
                        f"testssl.sh timed out for {target} after "
                        f"{self._config.testssl_timeout_seconds}s"
                    )
                done, pending = await asyncio.wait(
                    [t for t in (stdout_task, stderr_task) if t is not None],
                    timeout=min(read_timeout, remaining),
                    return_when=asyncio.FIRST_COMPLETED,
                )

                if stdout_task in done:
                    lines = stdout_task.result()
                    if lines is _CLOSED:
                        proc.stdout = None
                        stdout_task = None
                    else:
                        stdout_buffer.extend(lines)
                        stdout_task = asyncio.ensure_future(_read_stream(proc.stdout))
                        for event in self._emit_stdout_lines(target, lines):
                            yield event

                if stderr_task in done:
                    lines = stderr_task.result()
                    if lines is _CLOSED:
                        proc.stderr = None
                        stderr_task = None
                    else:
                        stderr_buffer.extend(lines)
                        yield StreamResult(
                            execution_id="",
                            engine_id=self.engine_id,
                            sequence=0,
                            kind="log",
                            data={
                                "target": target,
                                "stream": "stderr",
                                "lines": lines,
                            },
                        )
                        stderr_task = asyncio.ensure_future(_read_stream(proc.stderr))

                if proc.stdout is None and proc.stderr is None:
                    break

            rc = await asyncio.wait_for(proc.wait(), timeout=max(0.25, remaining))
            leftover_stdout = _drain_task(stdout_task)
            leftover_stderr = _drain_task(stderr_task)
            if leftover_stdout:
                stdout_buffer.extend(leftover_stdout)
                for event in self._emit_stdout_lines(target, leftover_stdout):
                    yield event
            if leftover_stderr:
                stderr_buffer.extend(leftover_stderr)

            if rc != 0:
                raise RuntimeError(
                    f"testssl.sh exited with code {rc} for {target}"
                )

        except asyncio.CancelledError:
            try:
                proc.kill()
            except Exception:
                pass
            raise
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
            raise
        finally:
            await self._cleanup_temp_scripts()

        findings = self._parse_report_text(target, "\n".join(stdout_buffer))
        for finding in findings:
            yield StreamResult(
                execution_id="",
                engine_id=self.engine_id,
                sequence=0,
                kind="finding",
                data=finding,
            )

    def _emit_stdout_lines(self, target: str, lines: list[str]):
        """Yield one log StreamResult per stdout line."""
        for line in lines:
            yield StreamResult(
                execution_id="",
                engine_id=self.engine_id,
                sequence=0,
                kind="log",
                data={
                    "target": target,
                    "stream": "stdout",
                    "line": line,
                },
            )

    # -- parsing ----------------------------------------------------------

    def _parse_report_text(self, target: str, text: str) -> list[dict[str, Any]]:
        """Parse the real testssl.sh report text into normalized findings.

        testssl.sh prints a human-readable summary plus section headers such as
        ``Testing FTP over TLS`` and ``Checking SSL/TLS filters``. This
        parser extracts the meaningful TLS results and converts them into the
        standard finding envelope.
        """
        if not text:
            return []

        findings: list[dict[str, Any]] = []
        normalized_text = text.replace("\r\n", "\n").strip()
        lines = normalized_text.splitlines()

        # Simple section-based extraction: collect lines under known report
        # headings and turn each meaningful line into a finding.
        current_section = ""
        for raw_line in lines:
            line = raw_line.strip()
            if not line:
                continue

            # Detect section headers produced by testssl.sh.
            if re.match(r"^(Checking|Testing|Found|Certificate|\s*(Certificate|Chain|Trust|Protocol|Cipher|Key|Session|NPN|HTTP2|OCSP|DRUPAL|Stapling))", line):
                current_section = line
                continue

            # Skip banner/usage lines.
            if line.startswith("Usage:") or line.startswith("Generic"):
                continue
            if "testssl.sh" in line and "version" in line.lower():
                continue

            # Try to interpret a report line as a finding.
            parsed = self._parse_report_line(target, current_section, line)
            if parsed:
                findings.append(parsed)

        # If the parser found nothing, fall back to a summary finding per
        # target so callers still get a result for the run.
        if not findings and normalized_text:
            findings.append(
                self._normalize_entry(
                    {
                        "finding": "tls_report_generated",
                        "severity": "info",
                        "summary": normalized_text[:2000],
                    },
                    target,
                )
            )

        # Remove duplicate findings that share the same title and target.
        deduped: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        for item in findings:
            key = (item.get("target", ""), item.get("title", ""))
            if key in seen:
                continue
            seen.add(key)
            deduped.append(item)
        return deduped

    def _normalize_entry(
        self, entry: dict[str, Any], target: str
    ) -> dict[str, Any]:
        """Wrap a parsed report line in the standard finding envelope."""
        finding_text = str(entry.get("finding", "TLS finding")).strip()
        severity = str(entry.get("severity", "info")).lower()
        title = finding_text if len(finding_text) <= 200 else finding_text[:197] + "..."
        return {
            "result_id": str(uuid.uuid4()),
            "engine": "testssl",
            "engine_id": self.engine_id,
            "title": title,
            "description": finding_text,
            "target": target,
            "endpoint": target,
            "asset": target,
            "severity": severity,
            "confidence": "medium",
            "confidence_score": self._config.confidence,
            "finding": finding_text,
            "section": entry.get("section", ""),
            "raw": dict(entry),
        }

    def _parse_report_line(
        self, target: str, section: str, line: str
    ) -> dict[str, Any] | None:
        """Try to turn one report line into a finding, or return None."""
        lowered = line.lower()

        # Detection/report lines often read like: ``Certificate OK``,
        # ``CHAOS undefined``, ``POODLE TLS 1.0 vulnerable``, etc.
        if re.search(
            r"\b(vulnerable|not ok|fail|bad|weak|expired|revoked|missing|reject|error|insecure|deprecated|disabled|no \w+|does not support|not supported|not available|not ok|not valid)\b",
            lowered,
        ):
            severity = self._severity_from_line(line)
            return self._normalize_entry(
                {
                    "finding": line,
                    "severity": severity,
                    "section": section,
                },
                target,
            )

        # Positive / informational lines can still be findings, but at lower priority.
        if re.search(
            r"\b(ok|supported|available|present|enabled|accepted|valid|success|okay|match|found)\b",
            lowered,
        ) and len(line) > 6:
            return self._normalize_entry(
                {
                    "finding": line,
                    "severity": "info",
                    "section": section,
                },
                target,
            )

        return None

    def _severity_from_line(self, line: str) -> str:
        """Map a report line to a severity word."""
        lowered = line.lower()
        if re.search(r"\b(critical|urgent|emergency)\b", lowered):
            return "critical"
        if re.search(r"\b(high|severe|vulnerable|not ok|fail|error)\b", lowered):
            return "high"
        if re.search(r"\b(medium|moderate)\b", lowered):
            return "medium"
        if re.search(r"\b(low|minor)\b", lowered):
            return "low"
        return "info"

    # -- persistence -------------------------------------------------------

    async def _record_to_database(
        self,
        targets: list[str],
        results: list[dict[str, Any]],
        program_id: int,
    ) -> int | None:
        """Persist testssl.sh results through the recon-source flow."""
        if self._db is None:
            return None
        source_id = self._db.create_recon_source(
            program_id=program_id,
            kind="testssl",
            query=f"testssl {' '.join(targets)}",
            status="running",
        )
        count = 0
        for item in results:
            self._db.record_recon_result(
                source_id=source_id,
                asset_value=item.get("target", ""),
                confidence=item.get("confidence_score", 0.5),
                raw=item,
            )
            count += 1
        self._db.finish_recon_source(
            source_id=source_id,
            status="completed",
            result_count=count,
        )
        return source_id

    # -- discovery ---------------------------------------------------------

    def _discover_bash(self) -> str | None:
        """Locate bash.exe for cygwin-style testssl.sh execution."""
        # Explicit operator override first.
        explicit = self._config.testssl_bash
        if explicit and Path(str(explicit)).exists():
            return str(explicit)
        # Default Cygwin location on Windows.
        cygwin_bash = Path("C:/cygwin64/bin/bash.exe")
        if cygwin_bash.exists():
            return str(cygwin_bash)
        # Fall back to PATH discovery.
        # Request binary via EngineManager (dynamic discovery).
        try:
            from .. import manager as _manager_mod
            _mgr = getattr(self, "_manager", None) or getattr(self, "engine_manager", None) or getattr(self, "manager", None)
            if _mgr is None:
                _mgr = _manager_mod.EngineManager()
            _resolved = _mgr.get_binary(self.engine_id)
            if _resolved:
                return _resolved
        except Exception:
            pass
        return shutil.which("bash.exe") or shutil.which("bash") or None

    def _discover_testssl_script(self) -> str | None:
        """Locate the testssl.sh script."""
        explicit = self._config.testssl_script
        if explicit and Path(str(explicit)).exists():
            return str(explicit)

        for name in _TESTSSL_SCRIPT_NAMES:
            found = shutil.which(name)
            if found and Path(found).is_file():
                return found

        # Common cygwin/testssl.sh installation locations.
        candidates: list[Path] = []
        home = Path.home()
        candidates.extend([
            home / "cygwin" / "bin" / "testssl.sh",
            home / "bin" / "testssl.sh",
            home / "testssl.sh",
        ])
        for candidate in candidates:
            if candidate.exists() and candidate.is_file():
                return str(candidate)

        raise RuntimeError("testssl.sh script not found")

    async def _verify_help(self) -> bool:
        """Run ``bash.exe testssl.sh --help`` and return True on success."""
        if self._bash_path is None or self._testssl_script is None:
            return False

        cmd = [self._bash_path, self._testssl_script, "--help"]
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError:
            return False

        try:
            _stdout, _stderr = await asyncio.wait_for(
                proc.communicate(), timeout=30.0
            )
        except TimeoutError:
            try:
                proc.kill()
            except Exception:
                pass
            return False

        # This short --help health probe uses communicate() because it is a
        # synchronous validation call, not the long-running target scan path.
        if proc.returncode != 0:
            return False
        return True

    # -- temp script cleanup ----------------------------------------------

    async def _cleanup_temp_scripts(self) -> None:
        """Delete any temporary test scripts left behind."""
        for path in list(self._temp_script_paths):
            try:
                p = Path(path)
                if p.exists():
                    p.unlink()
                    self._log(f"removed temp script: {path}")
            except Exception:
                pass
        self._temp_script_paths.clear()

    # -- logs & helpers ---------------------------------------------------

    def get_logs(self) -> list[str]:
        return list(self._scan_logs)

    def _log(self, message: str) -> None:
        ts = datetime.now(UTC).isoformat()
        self._scan_logs.append(f"[{ts}] {message}")
        logger.info(message)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return (
            f"<TestsslEngine {self.engine_id} "
            f"bash={self._bash_path} script={self._testssl_script} "
            f"status={self.status.value}>"
        )


# -- internal streaming helpers -------------------------------------------

_CLOSED = object()


async def _read_stream(stream: Any) -> list[str] | object:
    """Read one line from an async stream reader.

    Returns ``_CLOSED`` when the stream is exhausted, otherwise a one-item
    list with the decoded line. Reading one line per call keeps output live
    instead of waiting for the process to close the stream.
    """
    try:
        line = await stream.readline()
    except Exception:
        return _CLOSED
    if not line:
        return _CLOSED
    try:
        decoded = line.decode("utf-8", errors="replace").rstrip("\r\n")
    except Exception:
        decoded = ""
    return [decoded]


def _drain_task(task: asyncio.Task | None) -> list[str]:
    """Drain remaining lines from a stream-read task."""
    if task is None:
        return []
    if task.done():
        result = task.result()
        if result is _CLOSED:
            return []
        return result if isinstance(result, list) else []
    return []
