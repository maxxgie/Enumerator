"""Technology intelligence engine (spec 16).

Passive signature detection across HTTP headers, body, JavaScript, and TLS
certificate fields. Maps frameworks, CMS, servers, JS libraries, cloud
platforms, CDNs, and databases to a version, confidence, risk, and testing
recommendation, then links them to assets. Local signature DB only — no
external API, no active version probing beyond in-scope requests.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ...core.db import Database

# Each rule: name, category, patterns (regex over the joined blob),
# version (optional regex with one capture group), risk, recommendation.
TECH_RULES: list[dict] = [
    # --- frameworks ---
    {"name": "Laravel", "category": "framework",
     "patterns": [r"laravel", r"laravel_session"],
     "version": r"laravel[^\d]{0,12}(\d+\.\d+\.\d+)",
     "risk": "medium",
     "recommendation": "Test for known Laravel debug-mode and mass-assignment issues; verify APP_DEBUG is off."},
    {"name": "Django", "category": "framework",
     "patterns": [r"csrftoken", r"django", r"dsf"],
     "version": r"django[^\d]{0,12}(\d+\.\d+\.\d+)",
     "risk": "medium",
     "recommendation": "Check DEBUG mode, SECRET_KEY exposure, and clickjacking/CSRF settings."},
    {"name": "Ruby on Rails", "category": "framework",
     "patterns": [r"_rails_session", r"rails", r"ruby on rails"],
     "version": r"rails[^\d]{0,12}(\d+\.\d+\.\d+)",
     "risk": "medium",
     "recommendation": "Review for mass-assignment and known Rails CVEs; check force_ssl."},
    {"name": "Express", "category": "framework",
     "patterns": [r"express", r"x-powered-by:\s*express"],
     "version": r"express[^\d]{0,12}(\d+\.\d+\.\d+)",
     "risk": "low",
     "recommendation": "Disable x-powered-by; review for prototype pollution and known Express CVEs."},
    {"name": "Spring", "category": "framework",
     "patterns": [r"spring", r"jsessionid"],
     "version": r"spring[^\d]{0,12}(\d+\.\d+\.\d+)",
     "risk": "medium",
     "recommendation": "Check for Spring4Shell / SpEL injection and actuator exposure."},
    {"name": "ASP.NET", "category": "framework",
     "patterns": [r"asp\.net", r"microsoft-asp", r"__viewstate"],
     "version": r"aspnet[^\d]{0,12}(\d+\.\d+)",
     "risk": "medium",
     "recommendation": "Review ViewState MAC, padding-oracle, and known ASP.NET CVEs."},
    {"name": "React", "category": "framework",
     "patterns": [r"react-dom", r"react[.-]", r"data-reactroot"],
     "version": r"react[^\d]{0,16}(\d+\.\d+\.\d+)",
     "risk": "low",
     "recommendation": "Check for dangerouslySetInnerHTML XSS sinks and outdated client bundles."},
    {"name": "Angular", "category": "framework",
     "patterns": [r"ng-version", r"angular"],
     "version": r"ng-version=\"([^\"]+)\"",
     "risk": "low",
     "recommendation": "Review for client-side template injection and outdated Angular XSS CVEs."},
    {"name": "Vue", "category": "framework",
     "patterns": [r"vue\.js", r"vue[.-]", r"data-v-"],
     "version": r"vue[^\d]{0,16}(\d+\.\d+\.\d+)",
     "risk": "low",
     "recommendation": "Check for v-html XSS sinks and outdated Vue releases."},
    # --- CMS ---
    {"name": "WordPress", "category": "cms",
     "patterns": [r"wp-content", r"wp-includes", r"wordpress"],
     "version": r"wordpress[^\d]{0,16}(\d+\.\d+\.\d+)",
     "risk": "high",
     "recommendation": "Enumerate plugins/themes, check xmlrpc, user enumeration, and known CVEs."},
    {"name": "Drupal", "category": "cms",
     "patterns": [r"drupal", r"sites/default/files"],
     "version": r"drupal[^\d]{0,16}(\d+\.\d+)",
     "risk": "high",
     "recommendation": "Check for Drupalgeddon-style RCE and exposed /user and /node routes."},
    {"name": "Joomla", "category": "cms",
     "patterns": [r"joomla", r"/media/jui/"],
     "version": r"joomla[^\d]{0,16}(\d+\.\d+\.\d+)",
     "risk": "high",
     "recommendation": "Review for known Joomla core and extension CVEs; check admin exposure."},
    {"name": "Magento", "category": "cms",
     "patterns": [r"magento", r"mage/"],
     "version": r"magento[^\d]{0,16}(\d+\.\d+\.\d+)",
     "risk": "high",
     "recommendation": "Check for Magento RCE/SQLi CVEs and exposed /downloader and /api."},
    {"name": "Shopify", "category": "cms",
     "patterns": [r"shopify", r"cdn.shopify.com"],
     "version": r"",
     "risk": "low",
     "recommendation": "Verify storefront and checkout hardening; review apps for over-permission."},
    {"name": "Ghost", "category": "cms",
     "patterns": [r"ghost", r"/ghost/api/"],
     "version": r"ghost[^\d]{0,16}(\d+\.\d+\.\d+)",
     "risk": "medium",
     "recommendation": "Check for Ghost privilege-escalation and SSRF CVEs; restrict /ghost."},
    # --- servers ---
    {"name": "Nginx", "category": "server",
     "patterns": [r"server:\s*nginx", r"nginx"],
     "version": r"nginx/(\d+\.\d+\.\d+)",
     "risk": "medium",
     "recommendation": "Review for path traversal via alias, CRLF, and known nginx CVEs."},
    {"name": "Apache", "category": "server",
     "patterns": [r"server:\s*apache", r"apache"],
     "version": r"apache/(\d+\.\d+\.\d+)",
     "risk": "medium",
     "recommendation": "Check for mod_ssl, path traversal, and known Apache httpd CVEs."},
    {"name": "Microsoft-IIS", "category": "server",
     "patterns": [r"microsoft-iis", r"iis"],
     "version": r"microsoft-iis/(\d+\.\d+)",
     "risk": "medium",
     "recommendation": "Review for short-name disclosure, web.config abuse, and known IIS CVEs."},
    {"name": "LiteSpeed", "category": "server",
     "patterns": [r"litespeed"],
     "version": r"litespeed/([^\s]+)",
     "risk": "low",
     "recommendation": "Check for known LiteSpeed CVEs and cache-poisoning vectors."},
    {"name": "Tomcat", "category": "server",
     "patterns": [r"apache-coyote", r"tomcat"],
     "version": r"tomcat[^\d]{0,12}(\d+\.\d+\.\d+)",
     "risk": "medium",
     "recommendation": "Check for Ghostcat, manager exposure, and known Tomcat CVEs."},
    # --- JS libs ---
    {"name": "jQuery", "category": "js-lib",
     "patterns": [r"jquery"],
     "version": r"jquery[^\d]{0,12}(\d+\.\d+\.\d+)",
     "risk": "low",
     "recommendation": "Check for known jQuery XSS/prototype CVEs in the detected version."},
    {"name": "Bootstrap", "category": "js-lib",
     "patterns": [r"bootstrap"],
     "version": r"bootstrap[^\d]{0,12}(\d+\.\d+\.\d+)",
     "risk": "low",
     "recommendation": "Review for known Bootstrap XSS CVEs."},
    {"name": "Modernizr", "category": "js-lib",
     "patterns": [r"modernizr"],
     "version": r"modernizr[^\d]{0,12}(\d+\.\d+\.\d+)",
     "risk": "informational",
     "recommendation": "No direct risk; informational fingerprint."},
    {"name": "Lodash", "category": "js-lib",
     "patterns": [r"lodash"],
     "version": r"lodash[^\d]{0,12}(\d+\.\d+\.\d+)",
     "risk": "low",
     "recommendation": "Check for known lodash prototype-pollution CVEs."},
    # --- cloud ---
    {"name": "Amazon S3", "category": "cloud",
     "patterns": [r"s3\.amazonaws\.com", r"noSuchBucket"],
     "version": r"",
     "risk": "medium",
     "recommendation": "Check bucket ACLs, public-write, and takeover of dangling buckets."},
    {"name": "Azure", "category": "cloud",
     "patterns": [r"azurewebsites\.net", r"cloudapp\.net", r"azure"],
     "version": r"",
     "risk": "medium",
     "recommendation": "Review exposed management endpoints and storage-account ACLs."},
    {"name": "Google Cloud", "category": "cloud",
     "patterns": [r"googleusercontent\.com", r"appspot\.com", r"google cloud"],
     "version": r"",
     "risk": "medium",
     "recommendation": "Check for public GCS buckets and exposed App Engine endpoints."},
    # --- CDN ---
    {"name": "Cloudflare", "category": "cdn",
     "patterns": [r"cloudflare", r"cf-ray", r"__cf_bm"],
     "version": r"",
     "risk": "informational",
     "recommendation": "Verify WAF rules and origin IP leakage; check for cache deception."},
    {"name": "Akamai", "category": "cdn",
     "patterns": [r"akamai", r"x-akamai"],
     "version": r"",
     "risk": "informational",
     "recommendation": "Review Akamai edge rules and origin exposure."},
    {"name": "Fastly", "category": "cdn",
     "patterns": [r"fastly", r"x-served-by:\s*cache-"],
     "version": r"",
     "risk": "informational",
     "recommendation": "Check for cache poisoning and VCL misconfiguration."},
    {"name": "Amazon CloudFront", "category": "cdn",
     "patterns": [r"cloudfront\.net", r"x-amz-cf-"],
     "version": r"",
     "risk": "informational",
     "recommendation": "Review CloudFront behaviors and origin access identity."},
    # --- database (via cookies/headers/errors) ---
    {"name": "MySQL", "category": "database",
     "patterns": [r"mysql", r"phpmyadmin"],
     "version": r"mysql[^\d]{0,12}(\d+\.\d+\.\d+)",
     "risk": "high",
     "recommendation": "Check for exposed DB ports, SQLi, and phpMyAdmin exposure."},
    {"name": "PostgreSQL", "category": "database",
     "patterns": [r"postgresql", r"pgadmin"],
     "version": r"postgresql[^\d]{0,12}(\d+\.\d+\.\d+)",
     "risk": "high",
     "recommendation": "Check for exposed PG ports and pgAdmin exposure."},
    {"name": "MongoDB", "category": "database",
     "patterns": [r"mongodb", r"mongo"],
     "version": r"mongodb[^\d]{0,12}(\d+\.\d+\.\d+)",
     "risk": "high",
     "recommendation": "Check for unauthenticated MongoDB and injection."},
    {"name": "Redis", "category": "database",
     "patterns": [r"redis"],
     "version": r"redis[^\d]{0,12}(\d+\.\d+\.\d+)",
     "risk": "high",
     "recommendation": "Check for unauthenticated Redis and known RCE vectors."},
]

RISK_ORDER = {"informational": 0, "low": 1, "medium": 2, "high": 3,
              "critical": 4}


def _normalize(text: str) -> str:
    return (text or "").lower()


def _evidence(blob: str, pattern: str) -> str:
    m = re.search(pattern, blob, re.IGNORECASE)
    if not m:
        return ""
    start = max(0, m.start() - 20)
    end = min(len(blob), m.end() + 20)
    return blob[start:end].strip()


@dataclass
class TechEngine:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)

    @classmethod
    def for_program(cls, db: Database, program_id: int,
                    cfg: dict | None = None) -> TechEngine:
        return cls(db, program_id, cfg or {})

    def _conf(self, name: str, default):
        data = self.cfg or {}
        tech = data.get("tech")
        nested = tech if isinstance(tech, dict) else {}
        return nested.get(name, default)

    def _rules(self) -> list[dict]:
        rules = list(TECH_RULES)
        for stored in self.db.list_tech_rules():
            sig = stored.get("signature") or {}
            rules.append({
                "name": stored["name"], "category": stored["category"],
                "patterns": sig.get("patterns") or [sig.get("pattern", "")],
                "version": sig.get("version", ""),
                "risk": stored.get("risk") or "informational",
                "recommendation": stored.get("recommendation") or "",
            })
        return rules

    def detect(self, sources: dict | None = None) -> list[dict]:
        """Detect technologies from a sources dict.

        ``sources`` keys: headers (dict), body (str), js (str), cert (dict).
        """
        sources = sources or {}
        headers = sources.get("headers") or {}
        parts = [f"{k}: {v}" for k, v in headers.items()]
        parts.append(sources.get("body") or "")
        parts.append(sources.get("js") or "")
        cert = sources.get("cert") or {}
        parts.append(" ".join(str(v) for v in cert.values()))
        blob = "\n".join(p for p in parts if p)
        strict = bool(self._conf("strict_version", False))
        min_conf = int(self._conf("min_confidence", 30))
        hits: list[dict] = []
        for rule in self._rules():
            matched = None
            for pat in rule.get("patterns") or []:
                if pat and re.search(pat, blob, re.IGNORECASE):
                    matched = pat
                    break
            if not matched:
                continue
            version = ""
            vpat = rule.get("version") or ""
            if vpat:
                m = re.search(vpat, blob, re.IGNORECASE)
                if m:
                    version = m.group(1)
            if strict and not version:
                continue
            confidence = 60 if version else 45
            confidence = min(100, confidence + 10 * RISK_ORDER.get(
                rule.get("risk", "informational"), 0))
            if confidence < min_conf:
                continue
            source = "header" if re.search(matched, "\n".join(
                f"{k}: {v}" for k, v in headers.items()), re.IGNORECASE) else "body"
            hits.append({
                "name": rule["name"], "category": rule["category"],
                "version": version, "source": source,
                "confidence": confidence, "risk": rule.get("risk",
                                                          "informational"),
                "recommendation": rule.get("recommendation", ""),
                "evidence": _evidence(blob, matched),
            })
        hits.sort(key=lambda h: (-h["confidence"], h["name"]))
        return hits

    def persist(self, asset_id: int, hits: list[dict]) -> list[dict]:
        out = []
        for h in hits:
            tid = self.db.upsert_technology(
                h["name"], h["category"], h["version"], h["source"],
                h["confidence"], h["risk"], h["recommendation"])
            self.db.link_tech_asset(int(asset_id), tid, h.get("evidence", ""))
            out.append({"technology_id": tid, **h})
        if hits:
            self.db.add_history(self.program_id, "tech_detected", "cli",
                                {"asset_id": asset_id,
                                 "count": len(hits)})
        return out

    def detect_and_store(self, asset_id: int,
                         sources: dict | None = None) -> list[dict]:
        return self.persist(asset_id, self.detect(sources))


__all__ = ["RISK_ORDER", "TECH_RULES", "TechEngine"]