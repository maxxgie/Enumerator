"""waybackurls engine adapter — Wayback Machine historical URLs."""

from __future__ import annotations

from typing import Any

from .cli_base import ExternalCliEngine, host_from


class WaybackurlsEngine(ExternalCliEngine):
    key = "waybackurls"
    binary_names = ("waybackurls", "waybackurls.exe")
    output_format = "text"
    version_args = ("--version",)
    default_timeout_seconds = 300.0

    def _build_command(self, domain: str) -> list[str]:
        return [str(self._binary_path), domain]

    def _parse_output(
        self, output: str, target: str
    ) -> list[dict[str, Any]]:
        root = host_from(target)
        results: list[dict[str, Any]] = []
        seen: set[str] = set()
        for record in self._run_parser(output or ""):
            line = str(record.get("line") or "")
            url = line.strip().split()[0] if line.strip() else ""
            if not url.startswith(("http://", "https://")):
                continue
            host = host_from(url)
            if not host or url in seen:
                continue
            if root and not (host == root or host.endswith("." + root)):
                continue
            seen.add(url)
            item = self._url_history_result(
                url,
                status_code=0,
                content_type="",
                provider="wayback",
                raw={"line": line.strip()[:2000]},
            )
            item["scope_host"] = host
            item["source_engine"] = "waybackurls"
            results.append(item)
        return results

    async def _collect(self, targets, context):
        results: list[dict[str, Any]] = []
        errors: list[str] = []
        scanned = 0
        timeout = self._float("waybackurls_timeout_seconds", 300)
        seen: set[str] = set()
        for target in targets:
            domain = (
                target.split("://")[-1].split("/")[0]
                .strip().lower().rstrip(".")
            )
            if not domain:
                continue
            scanned += 1
            cmd = self._build_command(domain)
            try:
                rc, out, err = await self._run_command(
                    cmd, timeout=timeout + 30
                )
                if rc not in (0, None) and not (out or "").strip():
                    errors.append(
                        f"{domain}: waybackurls exited with code {rc}: "
                        f"{(err or '').strip()[:300]}"
                    )
                    continue
                for item in self._parse_output(out or "", domain):
                    url = item.get("url", "")
                    if url and url not in seen:
                        seen.add(url)
                        results.append(item)
                if (err or "").strip():
                    self._log(
                        f"waybackurls stderr for {domain}: {err[:300]}"
                    )
            except Exception as exc:
                errors.append(f"{domain}: {exc}")
        return results, errors, scanned

    def _persist(self, targets, results, program_id):
        return self._persist_url_history(targets, results, program_id)

    def __repr__(self) -> str:  # pragma: no cover
        return (
            f"<WaybackurlsEngine {self.engine_id} "
            f"binary={self._binary_path} status={self.status.value}>"
        )
