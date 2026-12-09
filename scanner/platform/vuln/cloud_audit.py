"""Credentialed cloud IAM audit (AWS/GCP/Azure) — read-only collectors.

Collectors use the caller's credentials over an injectable httpx transport
and never mutate cloud state. Static analyzers are pure (dict/XML/str in,
normalized findings out) so they can audit exported credential reports
(AWS credential report, ``gcloud projects get-iam-policy`` JSON, Azure role
assignment exports) without any network access.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import urllib.parse
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import httpx

from scanner.core.db import Database

__all__ = [
    "CloudIamAuditEngine",
    "analyze_aws_authorization_details",
    "analyze_aws_policy",
    "analyze_azure_assignments",
    "analyze_gcp_bindings",
    "analyze_k8s_rbac",
    "aws_sign_request",
    "parse_aws_policy_document",
    "sigv4_sign",
]

IAM_ENDPOINT = "https://iam.amazonaws.com/"
_GCP_BASE = "https://cloudresourcemanager.googleapis.com/v1"
_ARM_BASE = "https://management.azure.com"


def _finding(title: str, severity: str, detail: str, cls: str,
             location: str = "", cwe: str = "269") -> dict:
    return {"title": title, "severity": severity, "detail": detail,
            "class": cls, "location": location, "cwe": cwe,
            "confidence": "high"}


def _as_list(value: Any) -> list:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


# ------------------------------------------------------------- AWS SigV4 --

def _hmac(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


def sigv4_sign(method: str, url: str, headers: dict, body: bytes = b"",
               access_key: str = "", secret_key: str = "",
               region: str = "us-east-1", service: str = "iam",
               session_token: str | None = None,
               now: datetime | None = None) -> dict:
    """Minimal SigV4 signer (query-action IAM requests). Returns headers."""
    now = now or datetime.now(UTC)
    amzdate = now.strftime("%Y%m%dT%H%M%SZ")
    datestamp = now.strftime("%Y%m%d")
    parsed = urllib.parse.urlparse(url)
    payload_hash = hashlib.sha256(body).hexdigest()
    signed_headers = {"host": parsed.netloc, "x-amz-content-sha256": payload_hash,
                      "x-amz-date": amzdate}
    if session_token:
        signed_headers["x-amz-security-token"] = session_token
    for k, v in headers.items():
        signed_headers[k.lower()] = v
    canonical_headers = "".join(
        f"{k}:{signed_headers[k].strip()}\n" for k in sorted(signed_headers))
    signed_header_names = ";".join(sorted(signed_headers))
    query = sorted(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
    canonical_query = "&".join(
        f"{urllib.parse.quote(k, safe='')}={urllib.parse.quote(v, safe='')}"
        for k, v in query)
    canonical_request = "\n".join([
        method.upper(), parsed.path or "/", canonical_query,
        canonical_headers, signed_header_names, payload_hash])
    scope = f"{datestamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256", amzdate, scope,
        hashlib.sha256(canonical_request.encode()).hexdigest()])
    k_date = _hmac(("AWS4" + secret_key).encode(), datestamp)
    k_region = _hmac(k_date, region)
    k_service = _hmac(k_region, service)
    k_signing = _hmac(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode(),
                         hashlib.sha256).hexdigest()
    out = dict(headers)
    out["host"] = parsed.netloc
    out["x-amz-content-sha256"] = payload_hash
    out["x-amz-date"] = amzdate
    if session_token:
        out["x-amz-security-token"] = session_token
    out["Authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, "
        f"SignedHeaders={signed_header_names}, Signature={signature}")
    return out


def aws_sign_request(url: str, access_key: str, secret_key: str,
                     region: str = "us-east-1", session_token: str | None = None,
                     now: datetime | None = None) -> dict:
    return sigv4_sign("GET", url, {}, b"", access_key, secret_key,
                      region=region, service="iam",
                      session_token=session_token, now=now)


# --------------------------------------------------------- AWS IAM policy --

def parse_aws_policy_document(document: str | Any) -> list[dict]:
    """Parse an IAM policy document (JSON str or url-encoded JSON)."""
    if isinstance(document, dict):
        doc = document
    else:
        text = str(document or "")
        try:
            doc = json.loads(text)
        except (json.JSONDecodeError, TypeError):
            try:
                doc = json.loads(urllib.parse.unquote(text))
            except Exception:
                return []
    stmts = doc.get("Statement") if isinstance(doc, dict) else None
    if isinstance(stmts, dict):
        stmts = [stmts]
    return list(stmts or [])


_ESCALATION_ACTIONS = {
    "iam:passrole", "iam:createpolicyversion", "iam:setdefaultpolicyversion",
    "iam:attachuserpolicy", "iam:attachrolepolicy", "iam:createrole",
    "iam:updateassumerolepolicy", "sts:assumerole", "iam:createuser",
    "iam:updateloginprofile", "iam:createaccesskey", "lambda:updatefunctioncode",
    "ec2:runinstances", "codecommit:gitpush",
}

_ACTION_WILDCARD_RE = re.compile(r"^([a-z0-9\-]+|\*):(\*|[a-z0-9\-]+)$", re.IGNORECASE)


def analyze_aws_policy(document: Any, policy_name: str = "") -> list[dict]:
    findings: list[dict] = []
    who = policy_name or "policy"
    for stmt in parse_aws_policy_document(document):
        if str(stmt.get("Effect", "")).lower() != "allow":
            continue
        actions = [str(a).lower() for a in _as_list(stmt.get("Action"))]
        resources = [str(r) for r in _as_list(stmt.get("Resource"))]
        wildcard_resource = "*" in resources
        for action in actions:
            m = _ACTION_WILDCARD_RE.match(action)
            if action in ("*", "*:*"):
                findings.append(_finding(
                    f"IAM policy {who} allows full wildcard action",
                    "critical" if wildcard_resource else "high",
                    f"Statement allows Action {action} on Resource "
                    f"{resources or '(implicit)'} — effectively administrator "
                    "for the granted scope.", "cloud_iam_wildcard",
                    policy_name, "862"))
            elif m and m.group(2) == "*" and wildcard_resource:
                findings.append(_finding(
                    f"IAM policy {who} allows {m.group(1)}:* on all resources",
                    "high",
                    f"Service-wide wildcard ({action}) with Resource * in "
                    f"policy {who}.", "cloud_iam_wildcard",
                    policy_name, "862"))
            if action in _ESCALATION_ACTIONS:
                findings.append(_finding(
                    f"IAM policy {who} includes privilege-escalation action {action}",
                    "high",
                    f"Action {action} is a known IAM privilege-escalation "
                    "primitive (pass-role, policy attach, role assumption, "
                    "code deployment).", "cloud_iam_escalation",
                    policy_name, "269"))
    return findings


def _xml_local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _children(el, name: str) -> list:
    return [c for c in el if _localname(c.tag) == name] if el is not None else []


def _localname(tag: str) -> str:
    return _xml_local(tag)


def _text(el, name: str, default: str = "") -> str:
    for c in el:
        if _localname(c.tag) == name:
            return (c.text or "").strip()
    return default


def _find_path(el, *names: str):
    cur = el
    for name in names:
        nxt = None
        for c in cur:
            if _localname(c.tag) == name:
                nxt = c
                break
        if nxt is None:
            return None
        cur = nxt
    return cur


def _members(section, inner_names: tuple[str, ...] = ()) -> list:
    """AWS Query XML wraps list entries in <member> elements.

    Returns the inner entries (those matching ``inner_names`` when given,
    else the member elements themselves).
    """
    out = []
    for child in section:
        if _localname(child.tag) == "member":
            if not inner_names:
                out.append(child)
            else:
                for inner in child:
                    if _localname(inner.tag) in inner_names:
                        out.append(inner)
        elif not inner_names or _localname(child.tag) in inner_names:
            out.append(child)
    return out


def analyze_aws_authorization_details(xml_text: str) -> dict:
    """Analyze GetAccountAuthorizationDetails XML output."""
    findings: list[dict] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return {"findings": [], "principals": 0,
                "error": "response is not valid XML"}
    result_el = None
    for el in root.iter():
        if _localname(el.tag) == "GetAccountAuthorizationDetailsResult":
            result_el = el
            break
    if result_el is None:
        result_el = root
    principals = 0

    # Policies defined in the account. Real shape:
    # Policies/member/{PolicyName,Arn,PolicyVersionList/member/PolicyVersion/Document}
    for pol in _children(result_el, "Policies"):
        for entry in _members(pol):
            name = _text(entry, "PolicyName")
            arn = _text(entry, "Arn")
            for vl in _children(entry, "PolicyVersionList"):
                for ver in _members(vl, ("PolicyVersion",)):
                    doc_el = _find_path(ver, "Document")
                    if doc_el is not None:
                        findings.extend(analyze_aws_policy(
                            doc_el.text or "", name or arn))
            if "AdministratorAccess" in arn:
                findings.append(_finding(
                    f"Custom/admin policy {name} is AdministratorAccess-equivalent",
                    "critical", f"Policy {arn} grants full administrative access.",
                    "cloud_iam_admin", name))

    def _attached_admin(section: ET.Element, who: str) -> None:
        for att in _children(section, "AttachedManagedPolicies"):
            for m in _members(att):
                arn = _text(m, "PolicyArn")
                if arn.endswith("AdministratorAccess"):
                    findings.append(_finding(
                        f"{who} has AdministratorAccess attached", "critical",
                        f"{who} is attached to AWS-managed AdministratorAccess "
                        f"({arn}).", "cloud_iam_admin", who))
                elif "/poweruser" in arn.lower():
                    findings.append(_finding(
                        f"{who} has broad PowerUserAccess attached", "high",
                        f"{who} attached to {arn} (all actions except IAM).",
                        "cloud_iam_wildcard", who))

    for section_name, kind in (("UserDetailList", "User"),
                               ("GroupDetailList", "Group"),
                               ("RoleDetailList", "Role")):
        for section in _children(result_el, section_name):
            for entry in _members(section, ("UserDetail", "GroupDetail", "RoleDetail")):
                if _localname(entry.tag) not in ("UserDetail", "GroupDetail", "RoleDetail"):
                    continue
                principals += 1
                name = (_text(entry, "UserName") or _text(entry, "GroupName")
                        or _text(entry, "RoleName"))
                who = f"{kind} {name}".strip()
                if not name:
                    continue
                _attached_admin(entry, who)
                for inline in _children(entry, "UserPolicyList") + \
                        _children(entry, "GroupPolicyList") + \
                        _children(entry, "RolePolicyList"):
                    for p in _members(inline):
                        if _localname(p.tag) not in ("PolicyDetail", "PolicyNameDetail", "member"):
                            continue
                        doc_el = next((c for c in p
                                       if _localname(c.tag) == "PolicyDocument"), None)
                        if doc_el is not None:
                            findings.extend(analyze_aws_policy(
                                doc_el.text or "", f"{who} inline policy"))
                if kind == "User":
                    key_el = _find_path(entry, "AccessKeyDetailList")
                    last_used = None
                    if key_el is not None and len(key_el):
                        lu = _find_path(key_el[0], "AccessKeyLastUsed", "LastUsedDate")
                        if lu is not None:
                            last_used = lu.text
                    if last_used:
                        ts = _parse_iso(last_used)
                        if ts and (datetime.now(UTC) - ts).days > 90:
                            findings.append(_finding(
                                f"Unused access key for user {name}", "medium",
                                f"Access key last used {last_used} (>90 days). "
                                "Disable/remove stale credentials.",
                                "cloud_iam_stale_credential", name, "798"))
                if kind == "Role" and _text(entry, "AssumeRolePolicyDocument"):
                    findings.append(_finding(
                        f"Role {name} trust policy present (review principals)",
                        "low",
                        "Role has an inline trust policy; verify it does not "
                        "trust external accounts/services broadly.",
                        "cloud_iam_trust", name))
    return {"findings": findings, "principals": principals}


def _parse_iso(value: str):
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


# ------------------------------------------------------------------- GCP --

_GCP_DANGEROUS_ROLES = {
    "roles/owner": ("critical", "Project Owner is full control of the project."),
    "roles/editor": ("high", "Project Editor can modify most resources and IAM bindings."),
    "roles/iam.serviceAccountAdmin": ("high", "Can manage service accounts (key creation / impersonation paths)."),
    "roles/iam.serviceAccountKeyAdmin": ("high", "Can create service-account keys (impersonation)."),
    "roles/iam.serviceAccountTokenCreator": ("high", "Can mint access tokens for service accounts (impersonation)."),
    "roles/resourcemanager.projectIamAdmin": ("critical", "Can grant any role on the project (privilege escalation)."),
    "roles/compute.instanceAdmin.v1": ("medium", "Broad compute admin including instance creation."),
}


def analyze_gcp_bindings(policy: dict, resource: str = "") -> dict:
    findings: list[dict] = []
    for binding in policy.get("bindings") or []:
        role = binding.get("role", "")
        members = binding.get("members") or []
        for member in members:
            target = f"{member} -> {role}"
            if member in ("allUsers", "allAuthenticatedUsers"):
                findings.append(_finding(
                    f"Public principal {member} granted {role}", "high",
                    f"{member} is bound to {role}"
                    + (f" on {resource}" if resource else "")
                    + ". Public bindings expose the resource to the internet.",
                    "cloud_public_binding", target, "284"))
                continue
            if role in _GCP_DANGEROUS_ROLES:
                sev, detail = _GCP_DANGEROUS_ROLES[role]
                findings.append(_finding(
                    f"{member} holds {role}", sev,
                    detail + (f" Resource: {resource}." if resource else ""),
                    "cloud_iam_escalation" if "IamAdmin" in role or "TokenCreator" in role
                    else "cloud_iam_admin", target, "269"))
    return {"findings": findings, "bindings": len(policy.get("bindings") or [])}


# ----------------------------------------------------------------- Azure --

_AZURE_DANGEROUS = {
    "Owner": ("critical", "Azure Owner can assign roles and manage all resources."),
    "User Access Administrator": ("critical",
                                  "Can grant any Azure role (privilege escalation)."),
    "Contributor": ("high", "Azure Contributor can modify resources but not role assignments."),
    "Virtual Machine Contributor": ("medium", "Can modify VMs (potential privilege escalation via extensions)."),
    "Key Vault Administrator": ("high", "Full Key Vault control including secrets access."),
    "Application Administrator": ("high", "Can manage applications (credential addition paths)."),
}


def analyze_azure_assignments(assignments: Any, resource: str = "") -> dict:
    if isinstance(assignments, dict):
        items = assignments.get("value") or assignments.get("assignments") or []
    else:
        items = list(assignments or [])
    findings: list[dict] = []
    for item in items:
        role_name = item.get("roleDefinitionName") or ""
        principal = item.get("principalId") or item.get("principalDisplayName") or ""
        scope = item.get("scope") or resource or ""
        if role_name in _AZURE_DANGEROUS:
            sev, detail = _AZURE_DANGEROUS[role_name]
            subscription_scope = "/subscriptions/" in scope and scope.count("/") <= 4
            findings.append(_finding(
                f"{principal or 'principal'} holds Azure {role_name}",
                "critical" if (subscription_scope and sev == "high") else sev,
                detail + (f" Scope: {scope}" if scope else ""),
                "cloud_iam_admin", f"{principal} {role_name}", "269"))
    return {"findings": findings, "assignments": len(items)}


# ------------------------------------------------------------------ K8s --

_K8S_ESCALATION_VERBS = {"escalate", "bind", "impersonate"}
_K8S_DANGEROUS_VERBS = {"deletecollection"}


def analyze_k8s_rbac(roles: list, cluster_roles: list,
                     role_bindings: list, cluster_role_bindings: list) -> dict:
    findings: list[dict] = []

    def _analyze_role(role: dict, is_cluster: bool) -> None:
        meta = role.get("metadata") or {}
        name = meta.get("name", "?")
        ns = meta.get("namespace", "") if not is_cluster else "cluster"
        who = f"{'ClusterRole' if is_cluster else 'Role'} {ns}/{name}".strip("/")
        for rule in role.get("rules") or []:
            verbs = {str(v).lower() for v in rule.get("verbs") or []}
            resources = [str(r).lower() for r in rule.get("resources") or []]
            api_groups = rule.get("apiGroups") or []
            if "*" in verbs and "*" in resources:
                findings.append(_finding(
                    f"{who} grants wildcard verbs on all resources",
                    "critical" if is_cluster else "high",
                    f"apiGroups={api_groups} verbs=* resources=*",
                    "k8s_rbac_wildcard", who, "862"))
                continue
            esc = verbs & _K8S_ESCALATION_VERBS
            if esc:
                findings.append(_finding(
                    f"{who} includes RBAC escalation verbs {sorted(esc)}",
                    "critical",
                    "escalate/bind/impersonate let a subject mint more "
                    "privileged roles or impersonate users.",
                    "k8s_rbac_escalation", who, "269"))
            if "secrets" in resources and verbs & {"get", "list", "watch", "*"}:
                findings.append(_finding(
                    f"{who} can read Secrets", "high",
                    "Secret read access exposes service-account tokens and "
                    "any credentials stored in-cluster.",
                    "k8s_secrets_access", who, "359"))
            if "pods/exec" in resources and verbs & {"create", "*"}:
                findings.append(_finding(
                    f"{who} can exec into pods", "high",
                    "pods/exec create enables lateral movement inside "
                    "workloads and theft of mounted SA tokens.",
                    "k8s_pod_exec", who, "269"))
            if "pods" in resources and "*" in api_groups and verbs & {"create", "update", "patch", "*"}:
                findings.append(_finding(
                    f"{who} can create/modify pods in all API groups",
                    "medium",
                    "Pod creation with a privileged/hostPath service account "
                    "is a cluster-escalation path.",
                    "k8s_pod_create", who, "269"))

    for r in roles or []:
        _analyze_role(r, False)
    for r in cluster_roles or []:
        _analyze_role(r, True)

    def _subjects(binding: dict) -> list[str]:
        out = []
        for s in binding.get("subjects") or []:
            kind = s.get("kind", "")
            name = s.get("name", "")
            ns = s.get("namespace", "")
            out.append(f"{kind}:{ns}/{name}" if ns else f"{kind}:{name}")
        return out

    def _analyze_binding(binding: dict, is_cluster: bool) -> None:
        meta = binding.get("metadata") or {}
        name = meta.get("name", "?")
        role_ref = binding.get("roleRef") or {}
        ref_name = role_ref.get("name", "")
        subjects = _subjects(binding)
        who = f"{'ClusterRoleBinding' if is_cluster else 'RoleBinding'} {name}"
        if is_cluster and ref_name == "cluster-admin":
            findings.append(_finding(
                f"{who} binds cluster-admin to {subjects}", "critical",
                "cluster-admin subjects have unrestricted cluster access.",
                "k8s_cluster_admin", who, "269"))
        for s in subjects:
            if s == "Group:system:masters" or s.endswith(":system:masters"):
                findings.append(_finding(
                    f"{who} binds system:masters group", "critical",
                    "system:masters is implicitly cluster-admin.",
                    "k8s_cluster_admin", who, "269"))
            if s.startswith("User:") and s.split(":", 1)[-1].count("@") == 0 \
                    and "system:" not in s:
                findings.append(_finding(
                    f"{who} binds human User {s}", "medium",
                    "Direct user bindings bypass group management; prefer "
                    "group-based bindings.",
                    "k8s_direct_user_binding", who, "269"))

    for b in role_bindings or []:
        _analyze_binding(b, False)
    for b in cluster_role_bindings or []:
        _analyze_binding(b, True)
    return {"findings": findings,
            "roles": len(roles or []), "cluster_roles": len(cluster_roles or [])}


# ---------------------------------------------------------------- engine --

@dataclass
class CloudIamAuditEngine:
    db: Database | None = None
    program_id: int = 0
    transport: httpx.AsyncBaseTransport | None = None

    @classmethod
    def for_program(cls, db: Database, program_id: int, cfg: dict | None = None,
                    transport: httpx.AsyncBaseTransport | None = None) -> CloudIamAuditEngine:
        return cls(db=db, program_id=program_id, transport=transport)

    def _client(self, client: httpx.AsyncClient | None,
                headers: dict | None = None) -> httpx.AsyncClient:
        if client is not None:
            return client
        return httpx.AsyncClient(transport=self.transport, headers=headers or {},
                                 timeout=30.0)

    async def collect_aws(self, access_key: str, secret_key: str,
                          region: str = "us-east-1",
                          session_token: str | None = None,
                          client: httpx.AsyncClient | None = None) -> dict:
        url = IAM_ENDPOINT + "?Action=GetAccountAuthorizationDetails&Version=2010-05-08"
        headers = aws_sign_request(url, access_key, secret_key, region, session_token)
        own = client is None
        http = self._client(client)
        try:
            resp = await http.get(url, headers=headers)
        except httpx.HTTPError as exc:
            return {"findings": [], "error": str(exc)[:300]}
        finally:
            if own:
                await http.aclose()
        if resp.status_code != 200:
            return {"findings": [], "error": f"HTTP {resp.status_code}: {resp.text[:300]}"}
        return analyze_aws_authorization_details(resp.text)

    async def collect_gcp(self, project: str, access_token: str,
                          client: httpx.AsyncClient | None = None) -> dict:
        own = client is None
        http = self._client(client, {"Authorization": f"Bearer {access_token}"})
        try:
            resp = await http.get(
                f"{_GCP_BASE}/projects/{project}:getIamPolicy")
        except httpx.HTTPError as exc:
            return {"findings": [], "error": str(exc)[:300]}
        finally:
            if own:
                await http.aclose()
        if resp.status_code != 200:
            return {"findings": [], "error": f"HTTP {resp.status_code}: {resp.text[:300]}"}
        return analyze_gcp_bindings(resp.json(), f"projects/{project}")

    async def collect_azure(self, subscription_id: str, access_token: str,
                            api_version: str = "2021-04-01-preview",
                            client: httpx.AsyncClient | None = None) -> dict:
        own = client is None
        http = self._client(client, {"Authorization": f"Bearer {access_token}"})
        url = (f"{_ARM_BASE}/subscriptions/{subscription_id}"
               f"/providers/Microsoft.Authorization/roleAssignments"
               f"?api-version={api_version}")
        try:
            resp = await http.get(url)
        except httpx.HTTPError as exc:
            return {"findings": [], "error": str(exc)[:300]}
        finally:
            if own:
                await http.aclose()
        if resp.status_code != 200:
            return {"findings": [], "error": f"HTTP {resp.status_code}: {resp.text[:300]}"}
        return analyze_azure_assignments(resp.json())

    async def collect_k8s(self, api_base: str, token: str,
                          client: httpx.AsyncClient | None = None) -> dict:
        own = client is None
        http = self._client(client, {"Authorization": f"Bearer {token}",
                                     "Accept": "application/json"})
        base = api_base.rstrip("/")
        paths = {
            "roles": "/apis/rbac.authorization.k8s.io/v1/roles",
            "cluster_roles": "/apis/rbac.authorization.k8s.io/v1/clusterroles",
            "role_bindings": "/apis/rbac.authorization.k8s.io/v1/rolebindings",
            "cluster_role_bindings":
                "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
        }
        data: dict[str, list] = {}
        error = ""
        try:
            for key, path in paths.items():
                try:
                    resp = await http.get(base + path)
                except httpx.HTTPError as exc:
                    error = str(exc)[:300]
                    data[key] = []
                    continue
                if resp.status_code == 200:
                    data[key] = (resp.json() or {}).get("items") or []
                else:
                    error = f"{path} -> HTTP {resp.status_code}"
                    data[key] = []
        finally:
            if own:
                await http.aclose()
        out = analyze_k8s_rbac(data.get("roles") or [], data.get("cluster_roles") or [],
                               data.get("role_bindings") or [],
                               data.get("cluster_role_bindings") or [])
        if error:
            out["error"] = error
        return out

    def promote(self, findings: list[dict], source: str = "cloud-iam") -> dict:
        promoted = []
        if not self.db:
            return {"promoted": promoted, "count": 0}
        for f in findings:
            blob = json.dumps(f, default=str)
            evidence_id = self.db.create_evidence(
                self.program_id, source, f"{source}/{f.get('class', 'finding')}.json",
                hashlib.sha256(blob.encode()).hexdigest(), len(blob),
                mime="application/json",
                metadata={"class": f.get("class"), "severity": f.get("severity")})
            fid = self.db.create_finding_from_candidate(self.program_id, {
                "title": f["title"], "class": f.get("class", "cloud_iam"),
                "severity": f.get("severity", "medium"),
                "confidence": f.get("confidence", "high"),
                "location": f.get("location", ""),
            }, evidence_id=str(evidence_id))
            promoted.append({"title": f["title"], "finding_id": fid})
        return {"promoted": promoted, "count": len(promoted)}
