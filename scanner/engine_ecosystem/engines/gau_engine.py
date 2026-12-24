"""gau engine adapter — historical URL discovery."""

from __future__ import annotations

import json
from typing import Any

from .cli_base import ExternalCliEngine, host_from


class GauEngine(ExternalCliEngine):
    key = "gau"
    binary_names = ("gau", "gau.exe")
    output_format = "text"
    version_args = ("--version",)
    default_timeout_seconds = 300.0

    def _providers(self) -> list[str]:
        raw = self._value(
            "gau_providers", ["wayback", "otx", "commoncrawl"]
        )
        if isinstance(raw, str):
            items = raw.split(",")
        elif isinstance(raw, (list, tuple)):
            items = [str(x) for x in raw]
        else:
            items = []
        return [x.strip() for x in items if x.strip()]

    def _build_command(self, target: str) -> list[str]:
        cmd = [
            str(self._binary_path),
            "--threads",
            str(max(1, self._int("gau_threads", 5))),
            "--timeout",
            str(max(1, int(self._float("gau_timeout_seconds", 300)))),
        ]
        providers = self._providers()
        if providers:
            cmd.extend(["--providers", ",".join(providers)])
        cmd.append(target)
        return cmd

    def _normalize(
        self, url: str, host: str, *, status: int, content_type: str,
        provider: str, raw: dict[str, Any]
    ) -> dict[str, Any]:
        item = self._url_history_result(
            url,
            status_code=status,
            content_type=content_type,
            provider=provider,
            raw=raw,
        )
        item["scope_host"] = host
        item["source_engine"] = "gau"
        return item

    def _parse_output(
        self, output: str, target: str
    ) -> list[dict[str, Any]]:
        root = host_from(target)
        results: list[dict[str, Any]] = []
        seen: set[str] = set()
        for line in (output or "").splitlines():
            line = line.strip()
            if not line:
                continue
            raw: dict[str, Any]
            if line.startswith("{"):
                from ..parsers import JsonlParser
                objs = list(JsonlParser().parse_stream(line))
                if not objs:
                    continue
                obj = objs[0]
                url = str(obj.get("url") or "")
                status = int(obj.get("status") or obj.get("status_code") or 0)
                content_type = str(
                    obj.get("mime") or obj.get("content_type") or ""
                )
                provider = str(obj.get("source") or obj.get("provider") or "")
                raw = obj
            else:
                url = line.split()[0]
                status = 0
                content_type = ""
                provider = ""
                raw = {"line": line[:2000]}
            if not url.startswith(("http://", "https://")):
                continue
            host = host_from(url)
            if not host or url in seen:
                continue
            if root and not (host == root or host.endswith("." + root)):
                continue
            seen.add(url)
            results.append(
                self._normalize(
                    url, host, status=status, content_type=content_type,
                    provider=provider, raw=raw
                )
            )
        return results

    async def _collect(self, targets, context):
        results: list[dict[str, Any]] = []
        errors: list[str] = []
        scanned = 0
        timeout = self._float("gau_timeout_seconds", 300)
        max_urls = max(1, self._int("gau_max_urls", 5000))
        seen: set[str] = set()
        for target in targets:
            if len(results) >= max_urls:
                break
            host = host_from(target)
            if not host:
                continue
            scanned += 1
            cmd = self._build_command(host)
            try:
                rc, out, err = await self._run_command(
                    cmd, timeout=timeout + 30
                )
                if rc not in (0, None) and not (out or "").strip():
                    errors.append(
                        f"{host}: gau exited with code {rc}: "
                        f"{(err or '').strip()[:300]}"
                    )
                    continue
                for item in self._parse_output(out or "", host):
                    url = item.get("url", "")
                    if url and url not in seen:
                        seen.add(url)
                        results.append(item)
                if (err or "").strip():
                    self._log(f"gau stderr for {host}: {err[:300]}")
            except Exception as exc:
                errors.append(f"{host}: {exc}")
        return results[:max_urls], errors, scanned

    def _persist(self, targets, results, program_id):
        return self._persist_url_history(targets, results, program_id)

    def __repr__(self) -> str:  # pragma: no cover
        return (
            f"<GauEngine {self.engine_id} binary={self._binary_path} "
            f"status={self.status.value}>"
        )
