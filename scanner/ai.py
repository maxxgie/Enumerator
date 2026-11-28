"""AI intelligence — real OpenAI-compatible client with heuristic fallback."""

from __future__ import annotations

import json
import os

import httpx


def _heuristic_summary(findings: list[dict]) -> str:
    confirmed = [f for f in findings if f["status"] == "vulnerable"]
    manual = [f for f in findings if f["status"] == "needs_manual_verification"]
    lines = [f"{len(confirmed)} confirmed takeover(s), {len(manual)} need manual review."]
    for f in confirmed[:10]:
        lines.append(f"- {f['subdomain']} -> {f.get('final_target')} "
                     f"({f.get('matched_service')}, {(f.get('risk') or {}).get('severity')})")
    return "\n".join(lines)


def _remediation(finding: dict) -> str:
    svc = finding.get("matched_service") or "the provider"
    return (f"Remove the dangling CNAME for {finding['subdomain']} or re-claim the "
            f"resource on {svc}. Verify no other records depend on it.")


class AI:
    def __init__(self, cfg: dict | None = None):
        cfg = cfg or {}
        self.api_key = cfg.get("ai_api_key") or os.environ.get("OPENAI_API_KEY")
        self.model = cfg.get("ai_model", "gpt-4o-mini")
        self.endpoint = cfg.get("ai_endpoint") or os.environ.get(
            "OPENAI_BASE_URL", "https://api.openai.com/v1/chat/completions")

    def enabled(self) -> bool:
        return bool(self.api_key)

    def _chat(self, prompt: str) -> str | None:
        try:
            resp = httpx.post(self.endpoint, timeout=60.0,
                              headers={"Authorization": f"Bearer {self.api_key}"},
                              json={"model": self.model,
                                    "messages": [{"role": "user", "content": prompt}]})
            return resp.json()["choices"][0]["message"]["content"]
        except Exception:  # noqa: BLE001
            return None

    def summarize(self, findings: list[dict]) -> str:
        if self.enabled():
            out = self._chat("Summarize these subdomain takeover findings for a report:\n"
                             + _heuristic_summary(findings))
            if out:
                return out
        return _heuristic_summary(findings)

    def explain(self, finding: dict) -> str:
        if self.enabled():
            out = self._chat(f"Explain the risk and remediation for this takeover: "
                             f"{json.dumps(finding.get('risk', {}))}")
            if out:
                return out
        return _remediation(finding)

    def prioritize(self, findings: list[dict]) -> list[dict]:
        return sorted(findings, key=lambda f: (f.get("risk") or {}).get("priority", 0),
                      reverse=True)