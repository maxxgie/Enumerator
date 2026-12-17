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
    subject = (finding.get("subdomain") or finding.get("target")
               or finding.get("title") or "the affected asset")
    return (f"Remove the dangling CNAME for {subject} or re-claim the "
            f"resource on {svc}. Verify no other records depend on it.")


class AI:
    def __init__(self, cfg: dict | None = None,
                 transport: httpx.BaseTransport | None = None):
        cfg = cfg or {}
        ai_cfg = cfg.get("ai")
        nested = ai_cfg if isinstance(ai_cfg, dict) else {}
        self.transport = transport
        self.api_key = (cfg.get("ai_api_key") or nested.get("api_key")
                        or os.environ.get("OPENAI_API_KEY"))
        self.model = cfg.get("ai_model") or nested.get("model", "gpt-4o-mini")
        self.endpoint = (cfg.get("ai_endpoint") or nested.get("endpoint")
                         or os.environ.get(
                             "OPENAI_BASE_URL",
                             "https://api.openai.com/v1/chat/completions"))
        # Explicit opt-out gate: ai_enabled=false (or nested ai.enabled=false)
        # disables the LLM even when a key is present. Heuristic fallback
        # always remains available.
        if "ai_enabled" in cfg:
            self.opt_in = bool(cfg["ai_enabled"])
        elif "enabled" in nested:
            self.opt_in = bool(nested["enabled"])
        else:
            self.opt_in = True

    def enabled(self) -> bool:
        return bool(self.api_key) and self.opt_in

    def _chat(self, prompt: str) -> str | None:
        try:
            with httpx.Client(transport=self.transport,
                              timeout=60.0) as client:
                resp = client.post(
                    self.endpoint,
                    headers={"Authorization": f"Bearer {self.api_key}"},
                    json={"model": self.model,
                          "messages": [{"role": "user", "content": prompt}]})
            return resp.json()["choices"][0]["message"]["content"]
        except Exception:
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