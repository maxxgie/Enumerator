import json
from datetime import UTC, datetime

import httpx
import pytest

from scanner.platform.ops.plugins import import_findings, ingest_findings_file
from scanner.platform.vuln.cloud_audit import (
    CloudIamAuditEngine,
    analyze_aws_authorization_details,
    analyze_aws_policy,
    analyze_azure_assignments,
    analyze_gcp_bindings,
    analyze_k8s_rbac,
    aws_sign_request,
)

AWS_XML = """<?xml version="1.0" encoding="UTF-8"?>
<GetAccountAuthorizationDetailsResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">
<GetAccountAuthorizationDetailsResult>
<UserDetailList>
<member><UserDetail><Path>/</Path><UserName>alice</UserName><UserId>AID1</UserId>
<AttachedManagedPolicies><member><PolicyName>AdministratorAccess</PolicyName><PolicyArn>arn:aws:iam::aws:policy/AdministratorAccess</PolicyArn></member></AttachedManagedPolicies>
<UserPolicyList><member><PolicyName>deploy</PolicyName><PolicyDocument>%7B%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C%22Action%22%3A%5B%22iam%3APassRole%22%2C%22s3%3A*%22%5D%2C%22Resource%22%3A%22*%22%7D%5D%7D</PolicyDocument></member></UserPolicyList>
</UserDetail></member>
</UserDetailList>
<RoleDetailList></RoleDetailList><GroupDetailList></GroupDetailList>
<Policies><member><PolicyName>breakglass</PolicyName><Arn>arn:aws:iam::123456789012:policy/breakglass</Arn>
<PolicyVersionList><member><PolicyVersion><Document>%7B%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C%22Action%22%3A%22*%22%2C%22Resource%22%3A%22*%22%7D%5D%7D</Document></PolicyVersion></member></PolicyVersionList>
</member></Policies>
</GetAccountAuthorizationDetailsResult>
</GetAccountAuthorizationDetailsResponse>"""


def test_sigv4_header_shape():
    headers = aws_sign_request(
        "https://iam.amazonaws.com/?Action=GetAccountAuthorizationDetails&Version=2010-05-08",
        "AKIDEXAMPLE", "secret",
        now=datetime(2026, 1, 1, tzinfo=UTC))
    auth = headers["Authorization"]
    assert auth.startswith("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20260101/us-east-1/iam/aws4_request")
    assert "SignedHeaders=host;x-amz-content-sha256;x-amz-date" in auth
    assert "Signature=" in auth


def test_analyze_aws_policy_wildcard_and_escalation():
    findings = analyze_aws_policy(
        {"Statement": [{"Effect": "Allow",
                        "Action": ["s3:*", "iam:PassRole"],
                        "Resource": "*"},
                       {"Effect": "Deny", "Action": "*", "Resource": "*"}]},
        "deploy")
    classes = {(f["class"]) for f in findings}
    assert "cloud_iam_wildcard" in classes
    assert "cloud_iam_escalation" in classes
    # Deny statement must not produce findings.
    assert all("Deny" not in f["detail"] for f in findings)


def test_analyze_aws_authorization_details():
    out = analyze_aws_authorization_details(AWS_XML)
    titles = " ".join(f["title"] for f in out["findings"])
    assert "alice" in titles and "AdministratorAccess" in titles
    assert any("passrole" in f["title"].lower() for f in out["findings"])
    assert any("breakglass" in f["title"] for f in out["findings"])
    assert out["principals"] == 1


def test_analyze_gcp_bindings():
    out = analyze_gcp_bindings({"bindings": [
        {"role": "roles/owner", "members": ["user:alice@example.test"]},
        {"role": "roles/viewer", "members": ["allUsers"]},
        {"role": "roles/viewer", "members": ["group:dev@example.test"]},
    ]}, "projects/demo")
    titles = [f["title"] for f in out["findings"]]
    assert any("alice" in t and "roles/owner" in t for t in titles)
    assert any("allUsers" in t for t in titles)
    assert len(out["findings"]) == 2


def test_analyze_azure_assignments():
    out = analyze_azure_assignments({"value": [
        {"roleDefinitionName": "Owner", "principalId": "p1",
         "scope": "/subscriptions/sub1"},
        {"roleDefinitionName": "Reader", "principalId": "p2",
         "scope": "/subscriptions/sub1"},
    ]})
    assert len(out["findings"]) == 1
    assert out["findings"][0]["severity"] == "critical"


def test_analyze_k8s_rbac():
    roles = [{"metadata": {"name": "ci", "namespace": "prod"},
              "rules": [{"apiGroups": [""], "resources": ["secrets"],
                         "verbs": ["get", "list"]},
                        {"apiGroups": [""], "resources": ["pods/exec"],
                         "verbs": ["create"]}]}]
    cluster_roles = [{"metadata": {"name": "deployer"},
                      "rules": [{"apiGroups": ["rbac.authorization.k8s.io"],
                                 "resources": ["roles"],
                                 "verbs": ["escalate"]}]}]
    crb = [{"metadata": {"name": "root-bind"},
            "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
            "subjects": [{"kind": "User", "name": "mallory"}]}]
    out = analyze_k8s_rbac(roles, cluster_roles, [], crb)
    classes = {f["class"] for f in out["findings"]}
    assert {"k8s_secrets_access", "k8s_pod_exec",
            "k8s_rbac_escalation", "k8s_cluster_admin"} <= classes


@pytest.mark.asyncio
async def test_collect_aws_with_mock_transport():
    seen = {}

    def handler(request):
        seen["auth"] = request.headers.get("Authorization", "")
        return httpx.Response(200, text=AWS_XML,
                              headers={"Content-Type": "text/xml"})

    engine = CloudIamAuditEngine(transport=httpx.MockTransport(handler))
    out = await engine.collect_aws("AKID", "SECRET")
    assert seen["auth"].startswith("AWS4-HMAC-SHA256")
    assert any("AdministratorAccess" in f["title"] for f in out["findings"])


@pytest.mark.asyncio
async def test_collect_k8s_with_mock_transport():
    def handler(request):
        path = request.url.path
        if path.endswith("/clusterroles"):
            return httpx.Response(200, json={"items": [
                {"metadata": {"name": "x"},
                 "rules": [{"apiGroups": ["*"], "resources": ["*"],
                            "verbs": ["*"]}]}]})
        if path.endswith("/clusterrolebindings"):
            return httpx.Response(200, json={"items": [
                {"metadata": {"name": "b"},
                 "roleRef": {"name": "cluster-admin"},
                 "subjects": [{"kind": "Group", "name": "system:masters"}]}]})
        return httpx.Response(200, json={"items": []})

    engine = CloudIamAuditEngine(transport=httpx.MockTransport(handler))
    out = await engine.collect_k8s("https://k8s.example.test", "token123")
    classes = {f["class"] for f in out["findings"]}
    assert "k8s_rbac_wildcard" in classes
    assert "k8s_cluster_admin" in classes


class FakeDB:
    def __init__(self):
        self.evidence = []
        self.findings = []

    def create_evidence(self, *a, **kw):
        self.evidence.append((a, kw))
        return len(self.evidence)

    def create_finding_from_candidate(self, pid, data, evidence_id=None):
        self.findings.append(data)
        return 100 + len(self.findings)


def test_ingest_json_jsonl_sarif(tmp_path):
    jf = tmp_path / "findings.json"
    jf.write_text(json.dumps({"findings": [
        {"title": "Weak TLS", "severity": "high", "type": "tls",
         "location": "https://x.test"}]}), encoding="utf-8")
    out = ingest_findings_file(jf)
    assert out[0]["severity"] == "high" and out[0]["class"] == "tls"

    jl = tmp_path / "r.jsonl"
    jl.write_text('{"title": "A", "severity": "error"}\nnot json\n'
                  '{"title": "B"}\n', encoding="utf-8")
    out = ingest_findings_file(jl)
    assert [o["title"] for o in out] == ["A", "B"]
    assert out[0]["severity"] == "high"

    sarif = tmp_path / "r.sarif"
    sarif.write_text(json.dumps({"runs": [{
        "tool": {"driver": {"rules": [
            {"id": "R1", "shortDescription": {"text": "Bad thing"},
             "defaultConfiguration": {"level": "error"}}]}},
        "results": [{"ruleId": "R1", "level": "error",
                     "message": {"text": "found it"},
                     "locations": [{"physicalLocation": {
                         "artifactLocation": {"uri": "src/main.py"},
                         "region": {"startLine": 42}}}]}],
    }]}), encoding="utf-8")
    out = ingest_findings_file(sarif)
    assert out[0]["title"] == "Bad thing"
    assert out[0]["location"] == "src/main.py:42"
    assert out[0]["severity"] == "high"


def test_import_findings_into_db(tmp_path):
    p = tmp_path / "f.json"
    p.write_text(json.dumps([{"title": "SQLi", "severity": "critical",
                              "class": "sqli", "location": "/search"}]),
                 encoding="utf-8")
    db = FakeDB()
    out = import_findings(db, 7, p)
    assert out["count"] == 1
    assert db.findings[0]["class"] == "sqli"


def test_cloud_promote():
    db = FakeDB()
    engine = CloudIamAuditEngine(db=db, program_id=3)
    out = engine.promote([{"title": "bad", "severity": "high",
                           "class": "cloud_iam_admin", "location": "alice"}])
    assert out["count"] == 1 and db.findings[0]["title"] == "bad"
