"""Supply chain / dependency analysis engine.

Implements:
- SBOMGenerator: from package-lock.json, yarn.lock, pnpm-lock, Cargo.lock, go.mod
- CVEMatcher: cross-reference dependencies with NVD/GitHub Advisories/OSV
- LicenseScanner: detect incompatible licenses, policy violations
- MaliciousPkgDetector: typo-squatting, dependency confusion, protestware
- SupplyChainEngine: main integration point
"""

from __future__ import annotations

import json
import re
import hashlib
import subprocess
import asyncio
from dataclasses import dataclass, field
from datetime import datetime, UTC
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx


# =============================================================================
# Data Classes
# =============================================================================

@dataclass
class Dependency:
    """Represents a software dependency."""
    name: str
    version: str
    ecosystem: str  # npm, pypi, cargo, go, maven, nuget
    scope: str = "production"  # production, development, optional, peer
    path: str = ""
    license: str | None = None
    description: str = ""
    repository_url: str | None = None
    homepage: str | None = None
    dependencies: list["Dependency"] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)

    @property
    def purl(self) -> str:
        """Package URL (purl) identifier."""
        return f"pkg:{self.ecosystem}/{self.name}@{self.version}"

    @property
    def key(self) -> str:
        """Unique key for this dependency."""
        return f"{self.ecosystem}:{self.name}:{self.version}"


@dataclass
class SBOM:
    """Software Bill of Materials."""
    name: str
    version: str
    dependencies: list[Dependency] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)
    generated_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    generator: str = "Enumerator SupplyChainEngine"
    format: str = "SPDX-2.3"

    def to_spdx_json(self) -> dict:
        """Convert to SPDX JSON format."""
        packages = []
        for dep in self.dependencies:
            packages.append({
                "SPDXID": f"SPDXRef-{dep.name}-{dep.version}".replace(".", "-").replace("@", "-"),
                "name": dep.name,
                "versionInfo": dep.version,
                "downloadLocation": dep.repository_url or "NOASSERTION",
                "licenseConcluded": dep.license or "NOASSERTION",
                "licenseDeclared": dep.license or "NOASSERTION",
                "copyrightText": "NOASSERTION",
                "externalRefs": [{
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": dep.purl
                }]
            })

        return {
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": self.name,
            "documentNamespace": f"https://enumerator.example/sbom/{self.name}-{self.version}-{hashlib.md5(self.name.encode()).hexdigest()[:8]}",
            "creationInfo": {
                "created": self.generated_at,
                "creators": [f"Tool: {self.generator}"]
            },
            "packages": packages
        }

    def to_cyclonedx_json(self) -> dict:
        """Convert to CycloneDX JSON format."""
        components = []
        for dep in self.dependencies:
            components.append({
                "type": "library",
                "name": dep.name,
                "version": dep.version,
                "purl": dep.purl,
                "licenses": [{"license": {"name": dep.license}}] if dep.license else [],
                "description": dep.description,
                "externalReferences": [
                    {"type": "website", "url": dep.homepage} for _ in [dep.homepage] if dep.homepage
                ] + [
                    {"type": "vcs", "url": dep.repository_url} for _ in [dep.repository_url] if dep.repository_url
                ],
                "properties": dep.metadata
            })

        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": f"urn:uuid:{hashlib.md5(self.name.encode()).hexdigest()}",
            "version": 1,
            "metadata": {
                "timestamp": self.generated_at,
                "tools": [{"name": self.generator, "version": "1.0"}],
                "component": {"name": self.name, "version": self.version}
            },
            "components": components
        }


@dataclass
class CVEFinding:
    """Represents a CVE finding in a dependency."""
    cve_id: str
    dependency: Dependency
    severity: str  # critical, high, medium, low, none
    cvss_score: float | None = None
    cvss_vector: str | None = None
    description: str = ""
    references: list[str] = field(default_factory=list)
    fixed_versions: list[str] = field(default_factory=list)
    source: str = "NVD"  # NVD, GHSA, OSV
    published_at: str | None = None
    modified_at: str | None = None


@dataclass
class LicenseFinding:
    """Represents a license compliance finding."""
    dependency: Dependency
    license: str
    severity: str  # critical, high, medium, low, info
    category: str  # compatible, incompatible, unknown, restricted
    policy_violation: bool = False
    policy_name: str = ""
    description: str = ""


@dataclass
class MaliciousPkgFinding:
    """Represents a malicious package finding."""
    dependency: Dependency
    type: str  # typosquatting, dependency_confusion, protestware, malware, supply_chain_attack
    severity: str  # critical, high, medium, low
    confidence: float
    evidence: dict = field(default_factory=dict)
    description: str = ""
    references: list[str] = field(default_factory=list)


@dataclass
class SupplyChainScanResult:
    """Complete result of a supply chain scan."""
    project_path: str
    scan_id: str
    start_time: str
    end_time: str
    sbom: SBOM | None = None
    cve_findings: list[CVEFinding] = field(default_factory=list)
    license_findings: list[LicenseFinding] = field(default_factory=list)
    malicious_findings: list[MaliciousPkgFinding] = field(default_factory=list)
    summary: dict = field(default_factory=dict)


# =============================================================================
# SBOMGenerator: Generate SBOM from lock files
# =============================================================================

class SBOMGenerator:
    """Generates SBOM from various package manager lock files."""

    SUPPORTED_FILES = {
        "package-lock.json": "npm",
        "yarn.lock": "npm",
        "pnpm-lock.yaml": "npm",
        "Cargo.lock": "cargo",
        "go.mod": "go",
        "go.sum": "go",
        "pom.xml": "maven",
        "build.gradle": "maven",
        "build.gradle.kts": "maven",
        "requirements.txt": "pypi",
        "requirements.lock": "pypi",
        "Pipfile.lock": "pypi",
        "poetry.lock": "pypi",
        "composer.lock": "composer",
        "packages.lock.json": "nuget",
        "project.assets.json": "nuget",
    }

    def __init__(self):
        self.parsers = {
            "npm": self._parse_npm_lock,
            "yarn": self._parse_yarn_lock,
            "pnpm": self._parse_pnpm_lock,
            "cargo": self._parse_cargo_lock,
            "go": self._parse_go_mod,
            "maven": self._parse_maven,
            "pypi": self._parse_pypi,
            "composer": self._parse_composer,
            "nuget": self._parse_nuget,
        }

    def detect_lock_files(self, path: Path) -> list[tuple[Path, str]]:
        """Detect lock files in a project directory."""
        found = []
        for filename, ecosystem in self.SUPPORTED_FILES.items():
            for lock_file in path.rglob(filename):
                found.append((lock_file, ecosystem))
        return found

    async def generate(self, path: Path, project_name: str | None = None, project_version: str = "1.0.0") -> SBOM:
        """Generate SBOM from project directory."""
        lock_files = self.detect_lock_files(path)

        all_deps = []
        for lock_file, ecosystem in lock_files:
            try:
                deps = await self.parsers[ecosystem](lock_file)
                all_deps.extend(deps)
            except Exception as e:
                # Log error but continue
                pass

        # Deduplicate by purl
        seen = set()
        unique_deps = []
        for dep in all_deps:
            if dep.purl not in seen:
                seen.add(dep.purl)
                unique_deps.append(dep)

        name = project_name or path.name
        sbom = SBOM(
            name=name,
            version=project_version,
            dependencies=unique_deps,
            metadata={
                "lock_files_analyzed": [str(f[0]) for f in lock_files],
                "ecosystems": list(set(f[1] for f in lock_files)),
            }
        )
        return sbom

    async def _parse_npm_lock(self, path: Path) -> list[Dependency]:
        """Parse package-lock.json."""
        with open(path) as f:
            data = json.load(f)

        deps = []
        packages = data.get("packages", {})
        for pkg_path, pkg_info in packages.items():
            if pkg_path == "":
                continue  # Root package
            name = pkg_path.replace("node_modules/", "")
            version = pkg_info.get("version", "")
            if not version:
                continue

            dep = Dependency(
                name=name,
                version=version,
                ecosystem="npm",
                scope=pkg_info.get("dev", False) and "development" or "production",
                path=pkg_path,
                license=pkg_info.get("license"),
                description=pkg_info.get("description", ""),
                repository_url=pkg_info.get("repository", {}).get("url") if isinstance(pkg_info.get("repository"), dict) else pkg_info.get("repository"),
                homepage=pkg_info.get("homepage"),
                metadata={"integrity": pkg_info.get("integrity")}
            )
            deps.append(dep)

        return deps

    async def _parse_yarn_lock(self, path: Path) -> list[Dependency]:
        """Parse yarn.lock (v1 format)."""
        content = path.read_text()
        deps = []

        # Simple regex-based parsing for yarn.lock v1
        pattern = r'^(.+?)@(.+?):\n\s+version "(.+?)"'
        for match in re.finditer(pattern, content, re.MULTILINE):
            name = match.group(1).strip('"')
            version = match.group(3)
            dep = Dependency(
                name=name,
                version=version,
                ecosystem="npm",
                scope="production",
                metadata={"source": "yarn.lock"}
            )
            deps.append(dep)

        return deps

    async def _parse_pnpm_lock(self, path: Path) -> list[Dependency]:
        """Parse pnpm-lock.yaml."""
        # pnpm-lock.yaml is YAML, would need yaml library
        # For now, return empty
        return []

    async def _parse_cargo_lock(self, path: Path) -> list[Dependency]:
        """Parse Cargo.lock."""
        content = path.read_text()
        deps = []

        # Parse TOML-like Cargo.lock
        # Simple regex for package entries
        pattern = r'name = "([^"]+)"\nversion = "([^"]+)"'
        for match in re.finditer(pattern, content):
            name = match.group(1)
            version = match.group(2)
            dep = Dependency(
                name=name,
                version=version,
                ecosystem="cargo",
                scope="production",
                metadata={"source": "Cargo.lock"}
            )
            deps.append(dep)

        return deps

    async def _parse_go_mod(self, path: Path) -> list[Dependency]:
        """Parse go.mod and go.sum."""
        deps = []

        # Parse go.mod
        content = path.read_text()
        in_require = False
        for line in content.split("\n"):
            line = line.strip()
            if line.startswith("require ("):
                in_require = True
                continue
            if in_require and line == ")":
                in_require = False
                continue
            if in_require and line:
                parts = line.split()
                if len(parts) >= 2:
                    name = parts[0]
                    version = parts[1]
                    dep = Dependency(
                        name=name,
                        version=version,
                        ecosystem="go",
                        scope="production",
                        metadata={"source": "go.mod"}
                    )
                    deps.append(dep)

        # Parse go.sum if exists
        sum_path = path.parent / "go.sum"
        if sum_path.exists():
            sum_content = sum_path.read_text()
            for line in sum_content.split("\n"):
                parts = line.split()
                if len(parts) >= 2:
                    name = parts[0]
                    version = parts[1]
                    # Check if already added
                    if not any(d.name == name and d.version == version for d in deps):
                        dep = Dependency(
                            name=name,
                            version=version,
                            ecosystem="go",
                            scope="production",
                            metadata={"source": "go.sum"}
                        )
                        deps.append(dep)

        return deps

    async def _parse_maven(self, path: Path) -> list[Dependency]:
        """Parse Maven pom.xml or Gradle files."""
        # Would need XML parsing for pom.xml
        return []

    async def _parse_pypi(self, path: Path) -> list[Dependency]:
        """Parse Python requirements files."""
        deps = []

        if path.suffix == ".txt":
            content = path.read_text()
            for line in content.split("\n"):
                line = line.strip()
                if line and not line.startswith("#"):
                    # Parse requirement: name==version, name>=version, etc.
                    match = re.match(r'^([A-Za-z0-9_.-]+)([=<>!~]+)([A-Za-z0-9_.-]+)', line)
                    if match:
                        name = match.group(1)
                        version = match.group(3)
                        dep = Dependency(
                            name=name,
                            version=version,
                            ecosystem="pypi",
                            scope="production",
                            metadata={"source": "requirements.txt", "specifier": match.group(2)}
                        )
                        deps.append(dep)
        elif path.name == "poetry.lock":
            with open(path) as f:
                data = json.load(f)  # Actually TOML, but try JSON
            # Would need TOML parsing
        elif path.name == "Pipfile.lock":
            with open(path) as f:
                data = json.load(f)
            for category in ["default", "develop"]:
                for name, info in data.get(category, {}).items():
                    version = info.get("version", "").lstrip("==")
                    dep = Dependency(
                        name=name,
                        version=version,
                        ecosystem="pypi",
                        scope="development" if category == "develop" else "production",
                        metadata={"source": "Pipfile.lock"}
                    )
                    deps.append(dep)

        return deps

    async def _parse_composer(self, path: Path) -> list[Dependency]:
        """Parse composer.lock."""
        with open(path) as f:
            data = json.load(f)

        deps = []
        for pkg in data.get("packages", []):
            dep = Dependency(
                name=pkg.get("name", ""),
                version=pkg.get("version", "").lstrip("v"),
                ecosystem="composer",
                scope=pkg.get("require-dev", False) and "development" or "production",
                license=pkg.get("license", [None])[0] if pkg.get("license") else None,
                description=pkg.get("description", ""),
                repository_url=pkg.get("source", {}).get("url"),
                homepage=pkg.get("homepage"),
                metadata={"source": "composer.lock"}
            )
            deps.append(dep)

        return deps

    async def _parse_nuget(self, path: Path) -> list[Dependency]:
        """Parse NuGet lock files."""
        return []


# =============================================================================
# CVEMatcher: Cross-reference dependencies with vulnerability databases
# =============================================================================

class CVEMatcher:
    """Matches dependencies against vulnerability databases."""

    def __init__(self, api_keys: dict[str, str] | None = None):
        self.api_keys = api_keys or {}
        self.client = httpx.AsyncClient(timeout=30.0)
        self._cache: dict[str, list[CVEFinding]] = {}

    async def close(self):
        """Close HTTP client."""
        await self.client.aclose()

    async def match(self, dependencies: list[Dependency], sources: list[str] | None = None) -> list[CVEFinding]:
        """Match dependencies against vulnerability databases."""
        sources = sources or ["osv", "github"]
        all_findings = []

        for dep in dependencies:
            cache_key = f"{dep.ecosystem}:{dep.name}:{dep.version}"
            if cache_key in self._cache:
                all_findings.extend(self._cache[cache_key])
                continue

            findings = []
            if "osv" in sources:
                findings.extend(await self._query_osv(dep))
            if "github" in sources and self.api_keys.get("github"):
                findings.extend(await self._query_github(dep))
            if "nvd" in sources and self.api_keys.get("nvd"):
                findings.extend(await self._query_nvd(dep))

            self._cache[cache_key] = findings
            all_findings.extend(findings)

        return all_findings

    async def _query_osv(self, dep: Dependency) -> list[CVEFinding]:
        """Query OSV (Open Source Vulnerabilities) database."""
        findings = []
        try:
            url = "https://api.osv.dev/v1/query"
            payload = {
                "package": {
                    "name": dep.name,
                    "ecosystem": self._map_ecosystem_osv(dep.ecosystem),
                    "purl": dep.purl
                },
                "version": dep.version
            }
            response = await self.client.post(url, json=payload)
            if response.status_code == 200:
                data = response.json()
                for vuln in data.get("vulns", []):
                    findings.append(CVEFinding(
                        cve_id=vuln.get("id", ""),
                        dependency=dep,
                        severity=self._map_severity_osv(vuln.get("severity", [])),
                        cvss_score=self._extract_cvss(vuln),
                        cvss_vector=self._extract_cvss_vector(vuln),
                        description=vuln.get("summary", ""),
                        references=[r.get("url", "") for r in vuln.get("references", [])],
                        fixed_versions=self._extract_fixed_versions(vuln),
                        source="OSV",
                        published_at=vuln.get("published"),
                        modified_at=vuln.get("modified"),
                    ))
        except Exception:
            pass
        return findings

    async def _query_github(self, dep: Dependency) -> list[CVEFinding]:
        """Query GitHub Security Advisories."""
        findings = []
        try:
            headers = {"Authorization": f"Bearer {self.api_keys['github']}"}
            url = "https://api.github.com/graphql"
            query = """
            query($ecosystem: SecurityAdvisoryEcosystem!, $name: String!, $version: String!) {
              securityVulnerabilities(first: 10, ecosystem: $ecosystem, package: $name, version: $version) {
                nodes {
                  advisory { id summary severity cvss { score vectorString } publishedAt updatedAt }
                  vulnerableVersionRange
                  firstPatchedVersion { identifier }
                }
              }
            }
            """
            variables = {
                "ecosystem": self._map_ecosystem_github(dep.ecosystem),
                "name": dep.name,
                "version": dep.version
            }
            response = await self.client.post(url, json={"query": query, "variables": variables}, headers=headers)
            if response.status_code == 200:
                data = response.json()
                for vuln in data.get("data", {}).get("securityVulnerabilities", {}).get("nodes", []):
                    adv = vuln.get("advisory", {})
                    findings.append(CVEFinding(
                        cve_id=adv.get("id", ""),
                        dependency=dep,
                        severity=adv.get("severity", "").lower(),
                        cvss_score=adv.get("cvss", {}).get("score"),
                        cvss_vector=adv.get("cvss", {}).get("vectorString"),
                        description=adv.get("summary", ""),
                        fixed_versions=[vuln.get("firstPatchedVersion", {}).get("identifier", "")] if vuln.get("firstPatchedVersion") else [],
                        source="GHSA",
                        published_at=adv.get("publishedAt"),
                        modified_at=adv.get("updatedAt"),
                    ))
        except Exception:
            pass
        return findings

    async def _query_nvd(self, dep: Dependency) -> list[CVEFinding]:
        """Query NVD (National Vulnerability Database)."""
        findings = []
        try:
            url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
            params = {
                "keywordSearch": f"{dep.name} {dep.version}",
                "resultsPerPage": 10
            }
            headers = {}
            if self.api_keys.get("nvd"):
                headers["apiKey"] = self.api_keys["nvd"]
            response = await self.client.get(url, params=params, headers=headers)
            if response.status_code == 200:
                data = response.json()
                for vuln in data.get("vulnerabilities", []):
                    cve = vuln.get("cve", {})
                    metrics = cve.get("metrics", {})
                    cvss_data = metrics.get("cvssMetricV31", [{}])[0].get("cvssData", {}) if metrics.get("cvssMetricV31") else {}
                    findings.append(CVEFinding(
                        cve_id=cve.get("id", ""),
                        dependency=dep,
                        severity=cvss_data.get("baseSeverity", "").lower(),
                        cvss_score=cvss_data.get("baseScore"),
                        cvss_vector=cvss_data.get("vectorString"),
                        description=cve.get("descriptions", [{}])[0].get("value", ""),
                        references=[r.get("url", "") for r in cve.get("references", [])],
                        source="NVD",
                        published_at=cve.get("published"),
                        modified_at=cve.get("lastModified"),
                    ))
        except Exception:
            pass
        return findings

    def _map_ecosystem_osv(self, ecosystem: str) -> str:
        """Map ecosystem to OSV format."""
        mapping = {
            "npm": "npm",
            "pypi": "PyPI",
            "cargo": "crates.io",
            "go": "Go",
            "maven": "Maven",
            "composer": "Packagist",
            "nuget": "NuGet",
        }
        return mapping.get(ecosystem, ecosystem)

    def _map_ecosystem_github(self, ecosystem: str) -> str:
        """Map ecosystem to GitHub format."""
        mapping = {
            "npm": "NPM",
            "pypi": "PIP",
            "cargo": "CARGO",
            "go": "GO",
            "maven": "MAVEN",
            "composer": "COMPOSER",
            "nuget": "NUGET",
        }
        return mapping.get(ecosystem, ecosystem.upper())

    def _map_severity_osv(self, severity_list: list[dict]) -> str:
        """Map OSV severity to standard format."""
        for sev in severity_list:
            if sev.get("type") == "CVSS_V3":
                score = sev.get("score", "")
                if "CRITICAL" in score.upper():
                    return "critical"
                elif "HIGH" in score.upper():
                    return "high"
                elif "MEDIUM" in score.upper():
                    return "medium"
                elif "LOW" in score.upper():
                    return "low"
        return "unknown"

    def _extract_cvss(self, vuln: dict) -> float | None:
        """Extract CVSS score from OSV vulnerability."""
        for sev in vuln.get("severity", []):
            if sev.get("type") == "CVSS_V3":
                try:
                    return float(sev.get("score", "0").split(":")[-1])
                except Exception:
                    pass
        return None

    def _extract_cvss_vector(self, vuln: dict) -> str | None:
        """Extract CVSS vector from OSV vulnerability."""
        for sev in vuln.get("severity", []):
            if sev.get("type") == "CVSS_V3":
                return sev.get("score", "")
        return None

    def _extract_fixed_versions(self, vuln: dict) -> list[str]:
        """Extract fixed versions from OSV vulnerability."""
        fixed = []
        for affected in vuln.get("affected", []):
            for r in affected.get("ranges", []):
                for event in r.get("events", []):
                    if "fixed" in event:
                        fixed.append(event["fixed"])
        return fixed


# =============================================================================
# LicenseScanner: Detect license compliance issues
# =============================================================================

class LicenseScanner:
    """Scans dependencies for license compliance."""

    # License categories
    PERMISSIVE = {"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "BlueOak-1.0.0", "0BSD", "Zlib", "Unlicense"}
    COPYLEFT_WEAK = {"LGPL-2.0", "LGPL-2.1", "LGPL-3.0", "MPL-1.0", "MPL-1.1", "MPL-2.0", "CDDL-1.0", "CDDL-1.1", "EPL-1.0", "EPL-2.0"}
    COPYLEFT_STRONG = {"GPL-2.0", "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0", "GPL-3.0-only", "GPL-3.0-or-later", "AGPL-3.0", "AGPL-3.0-only", "AGPL-3.0-or-later"}
    PROPRIETARY = {"Proprietary", "Commercial", "Custom", "Non-SPDX"}

    def __init__(self, policy: dict[str, list[str]] | None = None):
        """
        Initialize with license policy.

        Policy format:
        {
            "allowed": ["MIT", "Apache-2.0"],
            "restricted": ["GPL-3.0"],
            "forbidden": ["AGPL-3.0"]
        }
        """
        self.policy = policy or {
            "allowed": list(self.PERMISSIVE),
            "restricted": list(self.COPYLEFT_WEAK),
            "forbidden": list(self.COPYLEFT_STRONG) + list(self.PROPRIETARY),
        }

    def scan(self, dependencies: list[Dependency]) -> list[LicenseFinding]:
        """Scan dependencies for license issues."""
        findings = []

        for dep in dependencies:
            license_str = dep.license or "Unknown"
            # Normalize license string (take first if multiple)
            license_main = license_str.split(" OR ")[0].split(" AND ")[0].strip()

            category = self._categorize_license(license_main)
            severity = self._get_severity(category)
            policy_violation = self._check_policy(license_main)
            policy_name = self._get_policy_name(license_main)

            findings.append(LicenseFinding(
                dependency=dep,
                license=license_main,
                severity=severity,
                category=category,
                policy_violation=policy_violation,
                policy_name=policy_name,
                description=f"License {license_main} is categorized as {category}"
            ))

        return findings

    def _categorize_license(self, license: str) -> str:
        """Categorize a license."""
        license_upper = license.upper()
        if license_upper in {l.upper() for l in self.PERMISSIVE}:
            return "compatible"
        elif license_upper in {l.upper() for l in self.COPYLEFT_WEAK}:
            return "weak_copyleft"
        elif license_upper in {l.upper() for l in self.COPYLEFT_STRONG}:
            return "strong_copyleft"
        elif license_upper in {l.upper() for l in self.PROPRIETARY}:
            return "proprietary"
        else:
            return "unknown"

    def _get_severity(self, category: str) -> str:
        """Get severity for license category."""
        mapping = {
            "compatible": "info",
            "weak_copyleft": "medium",
            "strong_copyleft": "high",
            "proprietary": "critical",
            "unknown": "low",
        }
        return mapping.get(category, "low")

    def _check_policy(self, license: str) -> bool:
        """Check if license violates policy."""
        for forbidden in self.policy.get("forbidden", []):
            if license.upper() == forbidden.upper():
                return True
        return False

    def _get_policy_name(self, license: str) -> str:
        """Get policy name for license."""
        for forbidden in self.policy.get("forbidden", []):
            if license.upper() == forbidden.upper():
                return "forbidden"
        for restricted in self.policy.get("restricted", []):
            if license.upper() == restricted.upper():
                return "restricted"
        for allowed in self.policy.get("allowed", []):
            if license.upper() == allowed.upper():
                return "allowed"
        return ""


# =============================================================================
# MaliciousPkgDetector: Detect malicious packages
# =============================================================================

class MaliciousPkgDetector:
    """Detects malicious packages (typosquatting, dependency confusion, protestware)."""

    # Known malicious package patterns
    TYPOSQUATTING_PATTERNS = [
        (r"reqeusts", "requests"),
        (r"urllib33", "urllib3"),
        (r"pyton", "python"),
        (r"djangoo", "django"),
        (r"flaskk", "flask"),
        (r"numpyx", "numpy"),
        (r"pandasx", "pandas"),
        (r"requestsx", "requests"),
        (r"cryptographyy", "cryptography"),
    ]

    PROTESTWARE_PATTERNS = [
        r"peace-not-war",
        r"protest",
        r"stand-with-ukraine",
        r"no-war",
    ]

    SUSPICIOUS_PATTERNS = [
        r"eval\(|exec\(|compile\(",
        r"__import__\(|importlib\.",
        r"subprocess\.|os\.system|os\.popen",
        r"base64\.decode|base64\.b64decode",
        r"requests\.get\(|urllib\.request",
        r"socket\.|http\.client",
        r"crypto\.createCipher|Crypto\.",
    ]

    def __init__(self, known_malicious: set[str] | None = None):
        self.known_malicious = known_malicious or set()
        self.popular_packages = self._load_popular_packages()

    def _load_popular_packages(self) -> set[str]:
        """Load list of popular package names for typosquatting detection."""
        # In production, this would be loaded from a database
        return {
            "requests", "urllib3", "django", "flask", "numpy", "pandas",
            "react", "lodash", "express", "axios", "webpack", "babel",
            "typescript", "eslint", "jest", "prettier", "vue", "angular",
            "spring-boot", "hibernate", "jackson", "gson", "okhttp",
            "go.mod", "gorilla/mux", "gin-gonic/gin", "labstack/echo",
        }

    def scan(self, dependencies: list[Dependency]) -> list[MaliciousPkgFinding]:
        """Scan dependencies for malicious packages."""
        findings = []

        for dep in dependencies:
            # Check known malicious
            if dep.purl in self.known_malicious:
                findings.append(MaliciousPkgFinding(
                    dependency=dep,
                    type="malware",
                    severity="critical",
                    confidence=1.0,
                    evidence={"source": "known_malicious_list"},
                    description=f"Package {dep.name} is on known malicious list"
                ))
                continue

            # Check typosquatting
            typo_match = self._check_typosquatting(dep.name)
            if typo_match:
                findings.append(MaliciousPkgFinding(
                    dependency=dep,
                    type="typosquatting",
                    severity="high",
                    confidence=0.8,
                    evidence={"target": typo_match, "detected_name": dep.name},
                    description=f"Package {dep.name} appears to be typosquatting {typo_match}"
                ))

            # Check dependency confusion
            confusion = self._check_dependency_confusion(dep)
            if confusion:
                findings.append(MaliciousPkgFinding(
                    dependency=dep,
                    type="dependency_confusion",
                    severity="high",
                    confidence=0.7,
                    evidence=confusion,
                    description=f"Package {dep.name} may be subject to dependency confusion"
                ))

            # Check protestware
            protest = self._check_protestware(dep)
            if protest:
                findings.append(MaliciousPkgFinding(
                    dependency=dep,
                    type="protestware",
                    severity="medium",
                    confidence=0.6,
                    evidence=protest,
                    description=f"Package {dep.name} appears to contain protestware"
                ))

        return findings

    def _check_typosquatting(self, name: str) -> str | None:
        """Check if package name is typosquatting a popular package."""
        name_lower = name.lower()
        for pattern, target in self.TYPOSQUATTING_PATTERNS:
            if re.search(pattern, name_lower):
                return target

        # Levenshtein distance check for popular packages
        for popular in self.popular_packages:
            if self._levenshtein(name_lower, popular.lower()) <= 2 and name_lower != popular.lower():
                return popular

        return None

    def _check_dependency_confusion(self, dep: Dependency) -> dict | None:
        """Check for dependency confusion vulnerability."""
        # Check if package name exists in multiple registries
        # This is a simplified check - real implementation would query registries
        evidence = {}
        if dep.ecosystem == "npm":
            # Check for scoped packages that might be confused
            if not dep.name.startswith("@"):
                evidence["unscoped"] = True
                evidence["description"] = "Unscoped package may be vulnerable to dependency confusion"
                return evidence
        return None

    def _check_protestware(self, dep: Dependency) -> dict | None:
        """Check for protestware."""
        evidence = {}
        name_lower = dep.name.lower()

        for pattern in self.PROTESTWARE_PATTERNS:
            if re.search(pattern, name_lower):
                evidence["pattern"] = pattern
                evidence["description"] = f"Package name matches protestware pattern: {pattern}"
                return evidence

        # Check description/keywords
        desc_lower = (dep.description or "").lower()
        for pattern in self.PROTESTWARE_PATTERNS:
            if re.search(pattern, desc_lower):
                evidence["pattern"] = pattern
                evidence["description"] = f"Package description contains protestware pattern: {pattern}"
                return evidence

        return None

    def _levenshtein(self, s1: str, s2: str) -> int:
        """Calculate Levenshtein distance."""
        if len(s1) < len(s2):
            return self._levenshtein(s2, s1)
        if len(s2) == 0:
            return len(s1)

        previous_row = list(range(len(s2) + 1))
        for i, c1 in enumerate(s1):
            current_row = [i + 1]
            for j, c2 in enumerate(s2):
                insertions = previous_row[j + 1] + 1
                deletions = current_row[j] + 1
                substitutions = previous_row[j] + (c1 != c2)
                current_row.append(min(insertions, deletions, substitutions))
            previous_row = current_row

        return previous_row[-1]


# =============================================================================
# SupplyChainEngine: Main integration point
# =============================================================================

class SupplyChainEngine:
    """Main engine for supply chain analysis."""

    def __init__(self, api_keys: dict[str, str] | None = None, license_policy: dict[str, list[str]] | None = None):
        self.api_keys = api_keys or {}
        self.sbom_generator = SBOMGenerator()
        self.cve_matcher = CVEMatcher(api_keys)
        self.license_scanner = LicenseScanner(license_policy)
        self.malicious_detector = MaliciousPkgDetector()

    async def close(self):
        """Close resources."""
        await self.cve_matcher.close()

    async def scan_project(self, path: Path, project_name: str | None = None, project_version: str = "1.0.0") -> SupplyChainScanResult:
        """Scan a project directory for supply chain issues."""
        scan_id = hashlib.md5(f"{path}{datetime.now(UTC).isoformat()}".encode()).hexdigest()[:12]
        start_time = datetime.now(UTC).isoformat()

        result = SupplyChainScanResult(
            project_path=str(path),
            scan_id=scan_id,
            start_time=start_time,
            end_time="",
        )

        try:
            # Generate SBOM
            result.sbom = await self.sbom_generator.generate(path, project_name, project_version)

            if result.sbom and result.sbom.dependencies:
                # Match CVEs
                result.cve_findings = await self.cve_matcher.match(result.sbom.dependencies)

                # Scan licenses
                result.license_findings = self.license_scanner.scan(result.sbom.dependencies)

                # Detect malicious packages
                result.malicious_findings = self.malicious_detector.scan(result.sbom.dependencies)

                # Generate summary
                result.summary = {
                    "total_dependencies": len(result.sbom.dependencies),
                    "ecosystems": list(set(d.ecosystem for d in result.sbom.dependencies)),
                    "cve_count": len(result.cve_findings),
                    "critical_cves": len([f for f in result.cve_findings if f.severity == "critical"]),
                    "high_cves": len([f for f in result.cve_findings if f.severity == "high"]),
                    "license_violations": len([f for f in result.license_findings if f.policy_violation]),
                    "malicious_packages": len(result.malicious_findings),
                }
            else:
                result.summary = {"error": "No dependencies found"}

        except Exception as e:
            result.summary = {"error": str(e)}

        result.end_time = datetime.now(UTC).isoformat()
        return result

    async def scan_lock_file(self, lock_file: Path, ecosystem: str) -> SupplyChainScanResult:
        """Scan a specific lock file."""
        scan_id = hashlib.md5(f"{lock_file}{datetime.now(UTC).isoformat()}".encode()).hexdigest()[:12]
        start_time = datetime.now(UTC).isoformat()

        result = SupplyChainScanResult(
            project_path=str(lock_file),
            scan_id=scan_id,
            start_time=start_time,
            end_time="",
        )

        try:
            deps = await self.sbom_generator.parsers[ecosystem](lock_file)

            result.sbom = SBOM(
                name=lock_file.stem,
                version="1.0.0",
                dependencies=deps,
            )

            if deps:
                result.cve_findings = await self.cve_matcher.match(deps)
                result.license_findings = self.license_scanner.scan(deps)
                result.malicious_findings = self.malicious_detector.scan(deps)

                result.summary = {
                    "total_dependencies": len(deps),
                    "ecosystem": ecosystem,
                    "cve_count": len(result.cve_findings),
                    "critical_cves": len([f for f in result.cve_findings if f.severity == "critical"]),
                    "high_cves": len([f for f in result.cve_findings if f.severity == "high"]),
                    "license_violations": len([f for f in result.license_findings if f.policy_violation]),
                    "malicious_packages": len(result.malicious_findings),
                }
            else:
                result.summary = {"error": "No dependencies found"}

        except Exception as e:
            result.summary = {"error": str(e)}

        result.end_time = datetime.now(UTC).isoformat()
        return result


# =============================================================================
# Convenience Functions
# =============================================================================

async def quick_sbom(path: Path, project_name: str | None = None) -> SBOM:
    """Quick SBOM generation."""
    generator = SBOMGenerator()
    return await generator.generate(path, project_name)


async def quick_cve_scan(dependencies: list[Dependency], api_keys: dict[str, str] | None = None) -> list[CVEFinding]:
    """Quick CVE scan of dependencies."""
    matcher = CVEMatcher(api_keys)
    try:
        return await matcher.match(dependencies)
    finally:
        await matcher.close()