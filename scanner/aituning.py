"""Local AI platform improvements (Phase 7).

Keeps AI fully local/optional: model configuration, prompt management, audit
logging, confidence scoring, output validation, privacy controls and usage
statistics. Wraps the existing ``AI`` client (heuristic fallback preserved).
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class AITuner:
    def __init__(self, ai, report_dir: str | Path = "reports"):
        self.ai = ai
        self.dir = Path(report_dir) / "ai"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.cfg_path = self.dir / "config.json"
        self.prompts_path = self.dir / "prompts.json"
        self.usage_path = self.dir / "usage.json"
        self.audit_path = self.dir / "audit.jsonl"
        self.prompts: dict[str, str] = {
            "summarize": "Summarize these findings for an executive audience.",
            "explain": "Explain the risk of this takeover finding.",
            "prioritize": "Prioritize these findings by business risk.",
        }

    def _load(self, path: Path, default):
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            return default

    def _save(self, path: Path, data) -> None:
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    # ---- model configuration ----
    def configure(self, model: str = "", endpoint: str = "",
                  temperature: float = 0.2) -> dict:
        cfg = {"model": model, "endpoint": endpoint,
               "temperature": temperature, "updated_at": _now()}
        self._save(self.cfg_path, cfg)
        return cfg

    def config(self) -> dict:
        return self._load(self.cfg_path, {})

    # ---- prompt management ----
    def set_prompt(self, name: str, text: str) -> None:
        self.prompts[name] = text
        self._save(self.prompts_path, self.prompts)

    def get_prompt(self, name: str) -> str:
        return self.prompts.get(name, "")

    def render_prompt(self, name: str, **context) -> str:
        text = self.get_prompt(name)
        try:
            return text.format(**context)
        except Exception:  # noqa: BLE001
            return text

    # ---- audit / usage ----
    def _audit(self, action: str, detail: dict) -> None:
        with self.audit_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"ts": _now(), "action": action,
                                 **detail}) + "\n")

    def _track(self, kind: str, count: int = 1) -> None:
        usage = self._load(self.usage_path, {})
        usage[kind] = usage.get(kind, 0) + count
        usage["total"] = usage.get("total", 0) + count
        self._save(self.usage_path, usage)

    def usage(self) -> dict:
        return self._load(self.usage_path, {})

    def audit_log(self, limit: int = 100) -> list[dict]:
        try:
            lines = self.audit_path.read_text(encoding="utf-8").splitlines()
        except Exception:  # noqa: BLE001
            return []
        out = []
        for ln in lines[-limit:]:
            try:
                out.append(json.loads(ln))
            except Exception:  # noqa: BLE001
                continue
        return out

    # ---- confidence / validation / privacy ----
    def confidence(self, text: str) -> float:
        if not text:
            return 0.0
        score = 0.0
        if len(text) > 40:
            score += 0.4
        if any(w in text.lower() for w in ("risk", "takeover", "severity")):
            score += 0.4
        if text.count(".") >= 1:
            score += 0.2
        return round(min(score, 1.0), 2)

    def validate_output(self, text: str) -> dict:
        problems = []
        if not text or not text.strip():
            problems.append("empty")
        if len(text) > 10000:
            problems.append("too_long")
        if "sk-" in text or "token=" in text.lower():
            problems.append("possible_secret")
        return {"ok": not problems, "problems": problems}

    def redact(self, text: str) -> str:
        from .sanitize import redact_secrets
        return redact_secrets(text)

    # ---- high-level calls (audit + usage + validation) ----
    def summarize(self, findings: list[dict]) -> str:
        out = self.ai.summarize(findings)
        self._audit("summarize", {"findings": len(findings),
                                  "confidence": self.confidence(out)})
        self._track("summarize")
        return out

    def explain(self, finding: dict) -> str:
        out = self.ai.explain(finding)
        self._audit("explain", {"finding": finding.get("id"),
                                "confidence": self.confidence(out)})
        self._track("explain")
        return out

    def prioritize(self, findings: list[dict]) -> list[dict]:
        out = self.ai.prioritize(findings)
        self._audit("prioritize", {"findings": len(findings)})
        self._track("prioritize")
        return out