"""Assetfinder engine adapter — passive subdomain discovery."""

from __future__ import annotations

from typing import Any

from ...core.hostname import valid_hostname
from .cli_base import ExternalCliEngine


class AssetfinderEngine(ExternalCliEngine):
    key = "assetfinder"
    binary_names = ("assetfinder", "assetfinder.exe")
    output_format = "text"
    version_args = ("--version",)
    default_timeout_seconds = 300.0

    def _build_command(self, domain: str) -> list[str]:
        cmd = [str(self._binary_path)]
        if self._bool("assetfinder_subs_only", False):
            cmd.append("--subs-only")
        cmd.append(domain)
        return cmd

    def _normalize_host(
        self, host: str, root: str, raw: Any
    ) -> dict[str, Any]:
        item = self._base_result(
            title=f"Assetfinder discovered {host}",
            description=f"{host} discovered by assetfinder for {root}",
            target=host,
            endpoint=host,
            asset_type="subdomain",
            scope_host=host,
            confidence_label="medium",
        )
        item["source_engine"] = "assetfinder"
        item["discovery_method"] = "passive_recon"
        item["subdomain_source"] = "assetfinder"
        item["parent"] = root
        item["raw_assetfinder_entry"] = raw
        return item

    def _parse_output(self, output: str, root: str) -> list[dict[str, Any]]:
        root = root.strip().lower().rstrip(".")
        results: list[dict[str, Any]] = []
        seen: set[str] = set()
        for record in self._run_parser(output or ""):
            line = str(record.get("line") or "")
            candidate = line.strip().split()[0].strip("(),") if line.strip() else ""
            host = candidate.lower().rstrip(".")
            if not host or host in seen or host == root:
                continue
            if not valid_hostname(host):
                continue
            if root and not (host == root or host.endswith("." + root)):
                continue
            seen.add(host)
            results.append(
                self._normalize_host(
                    host, root, {"line": line.strip()[:2000]}
                )
            )
        return results

    async def _collect(self, targets, context):
        results: list[dict[str, Any]] = []
        errors: list[str] = []
        scanned = 0
        timeout = self._float("assetfinder_timeout_seconds", 300)
        for target in targets:
            domain = target.split("://")[-1].split("/")[0].strip().lower().rstrip(".")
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
                        f"{domain}: assetfinder exited with code {rc}: "
                        f"{(err or '').strip()[:300]}"
                    )
                    continue
                results.extend(self._parse_output(out or "", domain))
                if (err or "").strip():
                    self._log(f"assetfinder stderr for {domain}: {err[:300]}")
            except Exception as exc:
                errors.append(f"{domain}: {exc}")
        return results, errors, scanned

    def _persist(self, targets, results, program_id):
        return self._persist_host_discovery(
            targets, results, program_id, discovery_method="passive_recon"
        )

    def __repr__(self) -> str:  # pragma: no cover
        return (
            f"<AssetfinderEngine {self.engine_id} binary={self._binary_path} "
            f"status={self.status.value}>"
        )
