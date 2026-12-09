"""Vulnerability chain builder and validator for exploit chaining."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Optional

from ...core.db import Database


@dataclass
class ChainStep:
    """A single step in a vulnerability chain."""
    finding_id: int
    name: str
    description: str
    preconditions: list[str] = field(default_factory=list)
    postconditions: list[str] = field(default_factory=list)
    cvss_vector: str = ""
    cvss_score: float = 0.0
    evidence_ids: list[int] = field(default_factory=list)
    order: int = 0


@dataclass
class VulnChain:
    """Complete vulnerability chain with metadata."""
    id: int = 0
    program_id: int = 0
    name: str = ""
    description: str = ""
    steps: list[ChainStep] = field(default_factory=list)
    preconditions: list[str] = field(default_factory=list)
    postconditions: list[str] = field(default_factory=list)
    cvss_aggregate: dict = field(default_factory=dict)
    blast_radius: dict = field(default_factory=dict)
    status: str = "discovered"
    validated_at: Optional[str] = None
    evidence_ids: list[int] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())


class ChainBuilder:
    """Build and manage vulnerability exploit chains."""

    # Common vulnerability types that can chain together
    CHAIN_PATTERNS = {
        "sqli_to_rce": ["sqli", "file_write", "rce"],
        "xss_to_csrf": ["xss", "csrf"],
        "ssrf_to_rce": ["ssrf", "rce"],
        "idor_to_priv_esc": ["idor", "privilege_escalation"],
        "auth_bypass_to_data_leak": ["auth_bypass", "information_disclosure"],
        "rce_to_lateral": ["rce", "lateral_movement"],
        "xxe_to_ssrf": ["xxe", "ssrf"],
        "deserialization_to_rce": ["deserialization", "rce"],
        "template_injection_to_rce": ["template_injection", "rce"],
        "prototype_pollution_to_rce": ["prototype_pollution", "rce"],
    }

    def __init__(self, db: Database):
        self.db = db

    def create_chain(
        self,
        program_id: int,
        name: str,
        description: str = "",
        finding_ids: list[int] = None,
        preconditions: list[str] = None,
        postconditions: list[str] = None,
        metadata: dict = None,
    ) -> int:
        """Create a new vulnerability chain."""
        chain_id = self.db.execute_sql("""
            INSERT INTO vuln_chains (program_id, name, description, finding_ids,
                                    preconditions, postconditions, cvss_aggregate,
                                    blast_radius, status, evidence_ids, metadata,
                                    created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            program_id, name, description,
            json.dumps(finding_ids or []),
            json.dumps(preconditions or []),
            json.dumps(postconditions or []),
            json.dumps({}),
            json.dumps({}),
            "discovered",
            json.dumps([]),
            json.dumps(metadata or {}),
            datetime.now(UTC).isoformat(),
            datetime.now(UTC).isoformat(),
        ))
        return chain_id

    def add_step(
        self,
        chain_id: int,
        finding_id: int,
        name: str,
        description: str = "",
        preconditions: list[str] = None,
        postconditions: list[str] = None,
        cvss_vector: str = "",
        cvss_score: float = 0.0,
        evidence_ids: list[int] = None,
        order: int = None,
    ) -> int:
        """Add a step to an existing chain."""
        if order is None:
            # Get current max order
            row = self.db.execute_sql(
                "SELECT MAX(order) as max_order FROM vuln_chain_steps WHERE chain_id = ?",
                (chain_id,)
            ).fetchone()
            order = (row[0] or 0) + 1

        step_id = self.db.execute_sql("""
            INSERT INTO vuln_chain_steps (chain_id, finding_id, name, description,
                                         preconditions, postconditions, cvss_vector,
                                         cvss_score, evidence_ids, "order")
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            chain_id, finding_id, name, description,
            json.dumps(preconditions or []),
            json.dumps(postconditions or []),
            cvss_vector, cvss_score,
            json.dumps(evidence_ids or []),
            order,
        ))
        return step_id

    def get_chain(self, program_id: int, chain_id: int) -> VulnChain | None:
        """Get a chain with all its steps."""
        row = self.db.execute_sql("""
            SELECT id, program_id, name, description, finding_ids, preconditions,
                   postconditions, cvss_aggregate, blast_radius, status,
                   validated_at, evidence_ids, metadata, created_at, updated_at
            FROM vuln_chains WHERE id = ? AND program_id = ?
        """, (chain_id, program_id)).fetchone()

        if not row:
            return None

        # Get steps
        steps = []
        step_rows = self.db.execute_sql("""
            SELECT finding_id, name, description, preconditions, postconditions,
                   cvss_vector, cvss_score, evidence_ids, "order"
            FROM vuln_chain_steps WHERE chain_id = ? ORDER BY "order"
        """, (chain_id,)).fetchall()

        for sr in step_rows:
            steps.append(ChainStep(
                finding_id=sr[0],
                name=sr[1],
                description=sr[2],
                preconditions=json.loads(sr[3] or "[]"),
                postconditions=json.loads(sr[4] or "[]"),
                cvss_vector=sr[5],
                cvss_score=sr[6],
                evidence_ids=json.loads(sr[7] or "[]"),
                order=sr[8],
            ))

        return VulnChain(
            id=row[0],
            program_id=row[1],
            name=row[2],
            description=row[3],
            steps=steps,
            preconditions=json.loads(row[4] or "[]"),
            postconditions=json.loads(row[5] or "[]"),
            cvss_aggregate=json.loads(row[6] or "{}"),
            blast_radius=json.loads(row[7] or "{}"),
            status=row[8],
            validated_at=row[9],
            evidence_ids=json.loads(row[10] or "[]"),
            metadata=json.loads(row[11] or "{}"),
            created_at=row[12],
            updated_at=row[13],
        )

    def list_chains(self, program_id: int, status: str = None) -> list[VulnChain]:
        """List all chains for a program."""
        sql = "SELECT id FROM vuln_chains WHERE program_id = ?"
        params = [program_id]
        if status:
            sql += " AND status = ?"
            params.append(status)

        rows = self.db.execute_sql(sql, params).fetchall()
        return [self.get_chain(program_id, r[0]) for r in rows]

    def auto_build_chains(
        self,
        program_id: int,
        min_cvss: float = 4.0,
    ) -> list[VulnChain]:
        """Automatically build chains from findings based on known patterns."""
        # Get all findings with sufficient severity
        findings = self.db.execute_sql("""
            SELECT id, title, class, cvss, evidence
            FROM findings
            WHERE program_id = ? AND json_extract(cvss, '$.score') >= ?
        """, (program_id, min_cvss)).fetchall()

        finding_types = {}
        for f in findings:
            f_id, title, f_class, cvss_json, evidence = f
            cvss = json.loads(cvss_json or "{}")
            finding_types[f_id] = {
                "id": f_id,
                "title": title,
                "class": f_class,
                "cvss": cvss,
                "evidence": json.loads(evidence or "{}"),
            }

        chains = []
        for pattern_name, pattern_types in self.CHAIN_PATTERNS.items():
            chain_findings = []
            for f_type in pattern_types:
                matches = [f for f in finding_types.values() if f_type.lower() in f["class"].lower()]
                if matches:
                    chain_findings.append(matches[0])

            if len(chain_findings) >= 2:
                # Build chain
                chain = self._build_chain_from_findings(
                    program_id, pattern_name, chain_findings
                )
                if chain:
                    chains.append(chain)

        return chains

    def _build_chain_from_findings(
        self,
        program_id: int,
        name: str,
        findings: list[dict],
    ) -> VulnChain | None:
        """Build a chain from a list of findings."""
        if len(findings) < 2:
            return None

        # Create chain
        finding_ids = [f["id"] for f in findings]
        chain_id = self.create_chain(
            program_id=program_id,
            name=f"Auto: {name}",
            description=f"Auto-discovered chain: {name}",
            finding_ids=finding_ids,
        )

        # Add steps
        for i, finding in enumerate(findings):
            cvss = finding.get("cvss", {})
            self.add_step(
                chain_id=chain_id,
                finding_id=finding["id"],
                name=finding["title"],
                description=f"{finding['class']} leading to next step",
                cvss_vector=cvss.get("vector", ""),
                cvss_score=cvss.get("score", 0.0),
                evidence_ids=[finding["id"]],
                order=i,
            )

        # Calculate aggregate CVSS
        self._calculate_aggregate_cvss(chain_id)

        return self.get_chain(program_id, chain_id)

    def _calculate_aggregate_cvss(self, chain_id: int) -> dict:
        """Calculate aggregate CVSS for a chain."""
        steps = self.db.execute_sql("""
            SELECT cvss_score, cvss_vector FROM vuln_chain_steps WHERE chain_id = ?
        """, (chain_id,)).fetchall()

        if not steps:
            return {}

        # Simple aggregation: use highest base score + environmental modifiers
        max_score = max(s[0] for s in steps)
        vectors = [s[1] for s in steps if s[1]]

        aggregate = {
            "max_base_score": max_score,
            "step_count": len(steps),
            "vectors": vectors,
            "aggregated_vector": self._merge_vectors(vectors) if vectors else "",
        }

        self.db.execute_sql("""
            UPDATE vuln_chains SET cvss_aggregate = ?, updated_at = ?
            WHERE id = ?
        """, (json.dumps(aggregate), datetime.now(UTC).isoformat(), chain_id))

        return aggregate

    def _merge_vectors(self, vectors: list[str]) -> str:
        """Merge multiple CVSS vectors (simplified)."""
        if not vectors:
            return ""
        # Return the highest severity vector
        return max(vectors, key=lambda v: self._cvss_severity(v))

    def _cvss_severity(self, vector: str) -> float:
        """Extract base score from CVSS vector."""
        try:
            if "AV:N" in vector:
                return 10.0
            elif "AV:A" in vector:
                return 8.0
            elif "AV:L" in vector:
                return 6.0
            elif "AV:P" in vector:
                return 4.0
        except Exception:
            pass
        return 0.0

    def validate_chain(self, program_id: int, chain_id: int) -> dict:
        """Validate a chain's exploitability."""
        chain = self.get_chain(program_id, chain_id)
        if not chain:
            return {"valid": False, "reason": "Chain not found"}

        issues = []
        warnings = []

        # Check preconditions
        for pc in chain.preconditions:
            if not self._check_precondition(program_id, pc):
                warnings.append(f"Precondition not verified: {pc}")

        # Check step connectivity
        for i in range(len(chain.steps) - 1):
            current = chain.steps[i]
            next_step = chain.steps[i + 1]
            if not self._steps_connect(current, next_step):
                issues.append(f"Step {i} ({current.name}) may not connect to step {i+1} ({next_step.name})")

        # Check evidence
        for step in chain.steps:
            if not step.evidence_ids:
                warnings.append(f"Step {step.name} has no supporting evidence")

        # Check CVSS
        if chain.cvss_aggregate.get("max_base_score", 0) < 4.0:
            warnings.append("Aggregate CVSS below medium threshold")

        valid = len(issues) == 0

        if valid:
            self.db.execute_sql("""
                UPDATE vuln_chains SET status = 'validated', validated_at = ?, updated_at = ?
                WHERE id = ?
            """, (datetime.now(UTC).isoformat(), datetime.now(UTC).isoformat(), chain_id))

        return {
            "valid": valid,
            "issues": issues,
            "warnings": warnings,
            "aggregate_cvss": chain.cvss_aggregate,
        }

    def _check_precondition(self, program_id: int, precondition: str) -> bool:
        """Check if a precondition is met (placeholder for actual logic)."""
        # In production, this would check actual state
        return True

    def _steps_connect(self, current: ChainStep, next_step: ChainStep) -> bool:
        """Check if two steps can connect."""
        # Check if postconditions of current match preconditions of next
        for pc in next_step.preconditions:
            if pc not in current.postconditions:
                return False
        return True

    def export_chain(self, program_id: int, chain_id: int, format: str = "json") -> str:
        """Export chain in various formats."""
        chain = self.get_chain(program_id, chain_id)
        if not chain:
            return ""

        data = {
            "id": chain.id,
            "program_id": chain.program_id,
            "name": chain.name,
            "description": chain.description,
            "steps": [
                {
                    "order": s.order,
                    "finding_id": s.finding_id,
                    "name": s.name,
                    "description": s.description,
                    "preconditions": s.preconditions,
                    "postconditions": s.postconditions,
                    "cvss_vector": s.cvss_vector,
                    "cvss_score": s.cvss_score,
                    "evidence_ids": s.evidence_ids,
                }
                for s in chain.steps
            ],
            "preconditions": chain.preconditions,
            "postconditions": chain.postconditions,
            "cvss_aggregate": chain.cvss_aggregate,
            "blast_radius": chain.blast_radius,
            "status": chain.status,
            "validated_at": chain.validated_at,
            "evidence_ids": chain.evidence_ids,
            "metadata": chain.metadata,
            "created_at": chain.created_at,
            "updated_at": chain.updated_at,
        }

        if format == "json":
            return json.dumps(data, indent=2)
        elif format == "mermaid":
            return self._to_mermaid(chain)
        elif format == "attack_tree":
            return self._to_attack_tree(chain)
        return json.dumps(data)

    def _to_mermaid(self, chain: VulnChain) -> str:
        """Generate Mermaid diagram for chain."""
        lines = ["graph TD"]
        for i, step in enumerate(chain.steps):
            node_id = f"S{i}"
            label = f"{step.name}\\n(CVSS: {step.cvss_score})"
            lines.append(f'    {node_id}["{label}"]')
            if i > 0:
                lines.append(f"    S{i-1} --> {node_id}")
        return "\n".join(lines)

    def _to_attack_tree(self, chain: VulnChain) -> str:
        """Generate attack tree representation."""
        lines = [f"Chain: {chain.name}"]
        for step in chain.steps:
            indent = "  " * step.order
            lines.append(f"{indent}└─ {step.name} (CVSS: {step.cvss_score})")
            if step.preconditions:
                lines.append(f"{indent}    Preconditions: {', '.join(step.preconditions)}")
            if step.postconditions:
                lines.append(f"{indent}    Postconditions: {', '.join(step.postconditions)}")
        return "\n".join(lines)

    def delete_chain(self, program_id: int, chain_id: int) -> bool:
        """Delete a chain and its steps."""
        self.db.execute_sql(
            "DELETE FROM vuln_chain_steps WHERE chain_id = ?", (chain_id,)
        )
        result = self.db.execute_sql(
            "DELETE FROM vuln_chains WHERE id = ? AND program_id = ?",
            (chain_id, program_id)
        )
        return result.rowcount > 0


class ChainValidator:
    """Validate vulnerability chains against runtime state."""

    def __init__(self, db: Database):
        self.db = db
        self.builder = ChainBuilder(db)

    def validate_all(self, program_id: int) -> list[dict]:
        """Validate all chains for a program."""
        chains = self.builder.list_chains(program_id)
        return [self.builder.validate_chain(program_id, c.id) for c in chains]

    def get_exploitable_chains(self, program_id: int, min_score: float = 7.0) -> list[VulnChain]:
        """Get chains that are validated and have high aggregate CVSS."""
        chains = self.builder.list_chains(program_id, status="validated")
        return [
            c for c in chains
            if c.cvss_aggregate.get("max_base_score", 0) >= min_score
        ]


def create_chain_builder(db: Database) -> ChainBuilder:
    """Factory function to create a ChainBuilder."""
    return ChainBuilder(db)


def create_chain_validator(db: Database) -> ChainValidator:
    """Factory function to create a ChainValidator."""
    return ChainValidator(db)