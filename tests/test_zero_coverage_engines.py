"""Tests for previously-untested wired recon / attack-path / graph engines.

These modules are reachable from CLI commands (scanner.main, cli.operations,
security.packs) but had no direct test coverage. Tests exercise pure helpers
and offline paths only -- no network access.
"""

import base64
import os
import struct
import tempfile
from datetime import UTC, datetime

from conftest import make_database


def _db():
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    db = make_database(os.path.join(tempfile.mkdtemp(), "zero.db"))
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    return db, pid


# ---------------------------------------------------------------------------
# scanner.discovery.permutations
# ---------------------------------------------------------------------------

def test_permutation_engine_generates_in_scope_names():
    from scanner.discovery.permutations import PermutationConfig, PermutationEngine

    engine = PermutationEngine(PermutationConfig(max_permutations=5000))
    generated = engine.generate(["api.example.com", "www.example.com"], "example.com")
    assert generated
    assert all(name == "example.com" or name.endswith(".example.com") for name in generated)

    altdns = engine.altdns_permutations("api.example.com")
    assert altdns
    assert all(name.endswith(".example.com") for name in altdns)

    # dnsgen/reciprocal techniques need an external wordlist file; with the
    # default config they return an (empty) set rather than raising.
    assert isinstance(engine.dnsgen_permutations(["api.example.com"]), set)
    assert isinstance(
        engine.reciprocal_permutations(["api.example.com", "www.example.com"]), set
    )

    tlds = engine.tld_permutations("api.example.com")
    assert tlds
    assert all("." in name for name in tlds)


# ---------------------------------------------------------------------------
# scanner.platform.attack_paths (graph / scorer / exporter / builder)
# ---------------------------------------------------------------------------

def _attack_graph():
    from scanner.platform.attack_paths.graph import AttackPathGraph

    graph = AttackPathGraph()
    graph.add_node("a", label="api.example.com", node_type="asset")
    graph.add_node("b", label="CVE-2024-0001", node_type="finding")
    graph.add_node("c", label="prod-db", node_type="crown_jewel")
    graph.add_edge("a", "b", relation="exploits")
    graph.add_edge("b", "c", relation="chains_into")
    graph.add_edge("a", "c", relation="accesses")
    return graph


def test_attack_path_graph_find_paths_and_score():
    from scanner.platform.attack_paths.graph import calculate_path_score

    graph = _attack_graph()
    assert graph.get_node("a")["node_type"] == "asset"
    paths = graph.find_paths("a", "c")
    assert ["a", "c"] in paths
    assert ["a", "b", "c"] in paths

    data = graph.to_dict()
    assert {n["id"] for n in data["nodes"]} == {"a", "b", "c"}
    score = calculate_path_score(data["nodes"], data["edges"])
    assert score > 0


def test_attack_path_scorer_ranks_crown_jewel_paths_higher():
    from scanner.platform.attack_paths.scorer import PathScorer

    scorer = PathScorer()
    rich_nodes = [
        {"node_type": "asset", "severity": "low"},
        {"node_type": "finding", "severity": "high"},
        {"node_type": "crown_jewel", "severity": "critical"},
    ]
    rich_edges = [{"relation": "exploits"}, {"relation": "chains_into"}]
    trivial_nodes = [{"node_type": "asset", "severity": "info"}]

    rich_score = scorer.score_path(rich_nodes, rich_edges)
    trivial_score = scorer.score_path(trivial_nodes, [])
    assert rich_score > trivial_score > 0
    assert scorer.score_path([], []) == 0.0
    assert scorer.get_risk_level(500.0) != scorer.get_risk_level(1.0)

    ranked = scorer.rank_paths([
        {"id": "trivial", "nodes": trivial_nodes, "edges": []},
        {"id": "rich", "nodes": rich_nodes, "edges": rich_edges},
    ])
    assert ranked[0]["id"] == "rich"


def test_attack_path_exporter_formats():
    from scanner.platform.attack_paths.exporter import AttackPathExporter

    exporter = AttackPathExporter()
    exporter.add_path({
        "id": "path-1",
        "nodes": [
            {"id": "a", "node_type": "asset", "label": "api.example.com"},
            {"id": "c", "node_type": "crown_jewel", "label": "prod-db"},
        ],
        "edges": [{"source": "a", "target": "c", "relation": "accesses"}],
        "score": 55.0,
    })
    assert "path-1" in exporter.to_json() or '"a"' in exporter.to_json()
    assert "digraph" in exporter.to_dot()
    assert "graphml" in exporter.to_graphml().lower()
    assert "a" in exporter.to_cytoscape()
    assert "graph" in exporter.to_mermaid()
    assert exporter.to_markdown().strip()


def test_attack_path_builder_empty_program():
    from scanner.platform.attack_paths.builder import AttackPathBuilder

    db, pid = _db()
    try:
        paths = AttackPathBuilder.for_program(db, pid).build()
        assert paths == []
    finally:
        db.close()


# ---------------------------------------------------------------------------
# scanner.platform.graph (graph / analyzer / builder / exporter)
# ---------------------------------------------------------------------------

def _asset_graph():
    from scanner.platform.graph.graph import (
        AssetRelationshipGraph,
        EdgeType,
        GraphEdge,
        GraphNode,
        NodeType,
    )

    graph = AssetRelationshipGraph()
    graph.add_node(GraphNode(id="a", node_type=NodeType.ASSET, label="a.example.com", criticality=8))
    graph.add_node(GraphNode(id="b", node_type=NodeType.FINDING, label="CVE-2024-0001", criticality=7))
    graph.add_node(GraphNode(id="c", node_type=NodeType.CROWN_JEWEL, label="prod-db", criticality=10))
    graph.add_edge(GraphEdge(id="e1", source_id="a", target_id="b", edge_type=EdgeType.AFFECTS))
    graph.add_edge(GraphEdge(id="e2", source_id="b", target_id="c", edge_type=EdgeType.CHAINED_WITH))
    return graph


def test_asset_graph_paths_neighbors_subgraph():
    from scanner.platform.graph.analyzer import AssetGraphAnalyzer

    graph = _asset_graph()
    assert graph.find_paths("a", "c") == [["a", "b", "c"]]
    assert [n.id for n in graph.get_neighbors("a")] == ["b"]

    subgraph = graph.get_subgraph({"a", "b"})
    assert AssetGraphAnalyzer(subgraph).compute_metrics().node_count == 2


def test_asset_graph_analyzer_metrics_and_paths():
    from scanner.platform.graph.analyzer import AssetGraphAnalyzer
    from scanner.platform.graph.graph import NodeType

    graph = _asset_graph()
    analyzer = AssetGraphAnalyzer(graph)

    metrics = analyzer.compute_metrics()
    assert metrics.node_count == 3
    assert metrics.edge_count == 2
    assert metrics.crown_jewel_count == 1

    paths = analyzer.find_attack_paths(
        source_types=[NodeType.ASSET],
        target_types=[NodeType.CROWN_JEWEL],
        min_score=0,
    )
    assert paths
    assert paths[0].path[-1].id == "c"

    high_risk_ids = {n.id for n in analyzer.get_high_risk_assets(threshold=5)}
    assert high_risk_ids == {"a"}

    assert isinstance(analyzer.find_exposed_crown_jewels(), list)
    assert "3" in str(analyzer.export_summary().values())


def test_asset_graph_exporter_formats():
    from scanner.platform.graph.exporter import AssetGraphExporter

    exporter = AssetGraphExporter(_asset_graph())
    assert '"a"' in exporter.to_json()
    assert "digraph" in exporter.to_dot()
    assert "graph" in exporter.to_mermaid()
    assert exporter.to_markdown().strip()
    graphml = exporter.to_graphml()
    assert "graphml" in graphml.lower()


def test_asset_graph_builder_empty_program():
    from scanner.platform.graph.analyzer import AssetGraphAnalyzer
    from scanner.platform.graph.builder import AssetGraphBuilder

    db, pid = _db()
    try:
        graph = AssetGraphBuilder(db, pid).build()
        assert AssetGraphAnalyzer(graph).compute_metrics().node_count == 0
    finally:
        db.close()


# ---------------------------------------------------------------------------
# scanner.platform.recon.cloud_assets / passive_dns (scope helpers)
# ---------------------------------------------------------------------------

def test_cloud_asset_engine_scope_helpers():
    from scanner.platform.recon.cloud_assets import CloudAssetConfig, CloudAssetEngine

    db, pid = _db()
    try:
        engine = CloudAssetEngine(db, pid, CloudAssetConfig())
        assert engine._normalize("WWW.Example.COM.") == "www.example.com"
        assert engine._in_scope("api.example.com") is True
        assert engine._in_scope("evil.other") is False
        assert engine._enabled("aws") is True

        names = engine._generate_s3_names("example.com")
        assert names
        assert all("example" in name for name in names)
    finally:
        db.close()


def test_passive_dns_engine_scope_helpers():
    from scanner.platform.recon.passive_dns import PassiveDNSConfig, PassiveDNSEngine

    db, pid = _db()
    try:
        engine = PassiveDNSEngine(db, pid, PassiveDNSConfig())
        assert engine._normalize("API.Example.com.") == "api.example.com"
        assert engine._in_scope("www.example.com") is True
        assert engine._in_scope("evil.other") is False
        assert engine._enabled("securitytrails") is True
    finally:
        db.close()


def test_cloud_and_passive_dns_config_defaults():
    from scanner.platform.recon.cloud_assets import CloudAssetConfig
    from scanner.platform.recon.passive_dns import PassiveDNSConfig

    cloud = CloudAssetConfig()
    assert cloud.aws_region == "us-east-1"
    assert cloud.timeout == 30.0
    passive = PassiveDNSConfig()
    assert passive.rate_limit == 10.0
    assert passive.max_results_per_source == 5000


# ---------------------------------------------------------------------------
# scanner.platform.recon.ssl_history (offline certificate parsing)
# ---------------------------------------------------------------------------

def _self_signed_leaf_input():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import Encoding
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "example.com"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example"),
    ])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime(2024, 1, 1, tzinfo=UTC))
        .not_valid_after(datetime(2026, 1, 1, tzinfo=UTC))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("www.example.com"),
                x509.DNSName("api.example.com"),
                x509.DNSName("other.org"),
            ]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    der = cert.public_bytes(Encoding.DER)
    leaf = (
        bytes([0, 0])  # version 0 (x509_entry), leaf_type 0 (timestamped_entry)
        + struct.pack(">Q", 1_700_000_000_000)
        + struct.pack(">H", 0)
        + len(der).to_bytes(3, "big")
        + der
    )
    return base64.b64encode(leaf).decode()


def test_ssl_history_parse_entry_and_filter_sans():
    from scanner.platform.recon.ssl_history import SSLHistoryConfig, SSLHistoryEngine

    db, pid = _db()
    try:
        engine = SSLHistoryEngine(db, pid, SSLHistoryConfig())
        parsed = engine.parse_entry(
            {"leaf_input": _self_signed_leaf_input()},
            "https://ct.example.com/log",
            0,
        )
        assert parsed is not None
        assert parsed.fingerprint_sha256
        assert "www.example.com" in parsed.sans
        assert "api.example.com" in parsed.sans
        assert "example.com" in parsed.subject

        filtered = engine._filter_sans(
            ["www.example.com", "other.org", "*.example.com", "example.com"],
            "example.com",
        )
        assert "other.org" not in filtered
        assert "www.example.com" in filtered
    finally:
        db.close()


# ---------------------------------------------------------------------------
# scanner.platform.recon.cname_analysis
# ---------------------------------------------------------------------------

def test_cname_chain_extraction_loops_and_hijack_risk():
    from scanner.platform.recon.cname_analysis import (
        analyze_cname_chain,
        analyze_cname_security,
        detect_cname_hijacking_risks,
        extract_cname_chains,
        find_all_loops,
        get_root_domain,
        is_known_external_service,
    )

    assert get_root_domain("www.example.com") == "example.com"
    assert is_known_external_service("bucket.s3.amazonaws.com") is True
    assert is_known_external_service("www.example.com") is False

    chained = analyze_cname_chain(
        "www.example.com",
        {"www.example.com": "example.com"},
        {"example.com": ["93.184.216.34"]},
        {},
        {},
    )
    assert chained.chain == ["www.example.com", "example.com"]
    assert chained.has_loop is False
    assert chained.dangling is False

    dangling = analyze_cname_chain(
        "www.example.com",
        {"www.example.com": "gone.example.net"},
        {},
        {},
        {},
    )
    assert dangling.dangling is True

    loops = find_all_loops({"a": "b", "b": "a", "c": "d"})
    assert len(loops) == 1

    results = extract_cname_chains([
        {"record_type": "CNAME", "name": "www.example.com", "value": "example.com", "ttl": 300},
        {"record_type": "A", "name": "example.com", "value": "93.184.216.34", "ttl": 300},
    ])
    assert results["www.example.com"].chain == ["www.example.com", "example.com"]
    assert results["www.example.com"].dangling is False

    risks = detect_cname_hijacking_risks({"www.example.com": "example.azurewebsites.net"})
    assert isinstance(risks, list)
    summary = analyze_cname_security([
        {"record_type": "CNAME", "name": "www.example.com", "value": "example.com"},
        {"record_type": "A", "name": "example.com", "value": "93.184.216.34"},
    ])
    assert isinstance(summary, dict) and summary


# ---------------------------------------------------------------------------
# scanner.platform.recon.dnssec_intel
# ---------------------------------------------------------------------------

def test_dnssec_algorithm_and_record_parsing():
    from scanner.platform.recon.dnssec_intel import (
        DnssecAlgorithm,
        analyze_algorithm,
        check_key_rollover,
        check_nsec3_parameters,
        estimate_key_size,
        get_algorithm_name,
        parse_dnskey_record,
        parse_ds_record,
        parse_nsec3_record,
        parse_rrsig_record,
        validate_chain_of_trust,
    )

    # Regression: DnssecAlgorithm must be an IntEnum (StrEnum + int crashed import).
    assert DnssecAlgorithm.RSASHA256 == 8
    assert get_algorithm_name(8) == "RSASHA256"
    assert get_algorithm_name(9999) is None
    assert analyze_algorithm(8)["strength"] == "strong"
    assert analyze_algorithm(5)["strength"] == "weak"

    key_b64 = base64.b64encode(bytes(range(256))).decode()
    dnskey = parse_dnskey_record(f"257 3 8 {key_b64}")
    assert dnskey is not None
    assert dnskey["algorithm"] == 8
    assert parse_dnskey_record("257 3") is None

    ds = parse_ds_record("12345 8 2 " + "AB" * 32)
    assert ds is not None
    assert 8 in ds.values()

    # estimate_key_size is a documented rough approximation: (b64_len * 6) // 8.
    assert estimate_key_size(key_b64, 8) == (len(key_b64) * 6) // 8

    rollover = check_key_rollover([dnskey])
    assert isinstance(rollover, dict)
    nsec3_check = check_nsec3_parameters([])
    assert isinstance(nsec3_check, dict)
    chain = validate_chain_of_trust("example.com", [dnskey], [ds])
    assert isinstance(chain, dict) and chain

    rrsig = parse_rrsig_record(
        "A 8 2 3600 20260101000000 20251201000000 12345 example.com. " + key_b64
    )
    assert rrsig is None or isinstance(rrsig, dict)
    nsec3 = parse_nsec3_record("1 0 10 aabbccdd " + "EE" * 16 + " " + key_b64)
    assert nsec3 is None or isinstance(nsec3, dict)


# ---------------------------------------------------------------------------
# scanner.platform.recon.fastflux_dga
# ---------------------------------------------------------------------------

def test_fastflux_dga_entropy_and_detection():
    from scanner.platform.recon.fastflux_dga import (
        calculate_entropy,
        consonant_vowel_ratio,
        detect_dga,
        detect_fast_flux,
        dictionary_match_score,
        generate_dga_domains,
        is_legitimate_high_entropy,
    )

    assert calculate_entropy("aaaa") == 0.0
    assert calculate_entropy("xqzvk9f3pzmw8") > calculate_entropy("abababab")
    assert consonant_vowel_ratio("aeiou") < consonant_vowel_ratio("bcdfg")
    assert dictionary_match_score("school.example.com") > dictionary_match_score(
        "xqzvk9fz.example.com"
    )

    indicators = detect_dga(["xqzvk9f3pzqwerty.example.com", "www.github.com"])
    flagged = {i.domain for i in indicators}
    assert "xqzvk9f3pzqwerty.example.com" in flagged

    generated = generate_dga_domains("seed-1", count=5)
    assert len(generated) == 5
    assert generated == generate_dga_domains("seed-1", count=5)

    assert isinstance(is_legitimate_high_entropy("cdn-assets-01.example.com"), bool)

    history = [
        {"domain": "flux.example.com", "ip": f"203.0.113.{i}", "ttl": 60}
        for i in range(1, 9)
    ]
    assert isinstance(detect_fast_flux(history), list)


# ---------------------------------------------------------------------------
# scanner.platform.recon.mass_assignment
# ---------------------------------------------------------------------------

def test_mass_assignment_payloads_and_response_detection():
    from scanner.platform.recon.mass_assignment import (
        detect_mass_assignment_in_response,
        generate_api_test_cases,
        generate_mass_assignment_payloads,
        generate_rate_limit_bypass_payloads,
        parse_rate_limit_headers,
    )

    payloads = generate_mass_assignment_payloads()
    assert payloads
    assert any(
        "admin" in str(p.payload).lower() or "admin" in str(p.target_fields).lower()
        for p in payloads
    )
    assert generate_rate_limit_bypass_payloads()

    detected, fields = detect_mass_assignment_in_response(
        {"id": 1, "email": "a@example.com"},
        {"id": 1, "email": "a@example.com", "is_admin": True, "role": "admin"},
        {"is_admin": True, "role": "admin"},
    )
    assert detected is True
    assert any("is_admin" in msg or "role" in msg for msg in fields)

    parsed = parse_rate_limit_headers({
        "X-RateLimit-Limit": "100",
        "X-RateLimit-Remaining": "99",
    })
    assert "100" in str(parsed.values()) or 100 in parsed.values()

    cases = generate_api_test_cases()
    assert cases
    assert all(isinstance(case, dict) for case in cases)


# ---------------------------------------------------------------------------
# scanner.platform.recon.prototype_pollution
# ---------------------------------------------------------------------------

def test_prototype_pollution_helpers():
    from scanner.platform.recon.prototype_pollution import (
        check_library_version,
        detect_client_side_sinks,
        detect_pollution_in_response,
        detect_server_side_sinks,
        flatten_dict,
        generate_pollution_test_payloads,
        version_compare,
    )

    assert flatten_dict({"a": {"b": 1}, "c": 2}) == {"a.b": 1, "c": 2}

    payloads = generate_pollution_test_payloads()
    assert payloads
    assert any("__proto__" in str(p) or "prototype" in str(p) for p in payloads)

    assert version_compare("1.2.3", "1.2.4") < 0
    assert version_compare("2.0.0", "1.9.9") > 0
    assert version_compare("1.0.0", "1.0.0") == 0

    lodash_check = check_library_version("lodash", "4.17.20")
    assert isinstance(lodash_check, dict) and lodash_check

    assert detect_pollution_in_response(
        '{"polluted":"pwned"}', {"__proto__": {"polluted": "pwned"}}
    ) is True
    assert detect_pollution_in_response("plain text", {"__proto__": {"x": 1}}) is False

    assert isinstance(detect_server_side_sinks("Object.assign({}, req.body)"), list)
    assert isinstance(detect_client_side_sinks("$.extend({}, userInput)"), list)


# ---------------------------------------------------------------------------
# scanner.platform.recon.saml_sso
# ---------------------------------------------------------------------------

SAML_SAMPLE = (
    '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">'
    '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a1" Version="2.0" '
    'IssueInstant="2024-01-01T00:00:00Z">'
    "<saml:Issuer>https://idp.example.com</saml:Issuer>"
    "<saml:Subject><saml:NameID>alice@example.com</saml:NameID></saml:Subject>"
    '<saml:Conditions NotBefore="2024-01-01T00:00:00Z" NotOnOrAfter="2024-01-01T01:00:00Z"/>'
    "<saml:AttributeStatement>"
    '<saml:Attribute Name="role"><saml:AttributeValue>admin</saml:AttributeValue></saml:Attribute>'
    "</saml:AttributeStatement>"
    "</saml:Assertion>"
    "</samlp:Response>"
)


def test_saml_payloads_decode_and_parse():
    from scanner.platform.recon.saml_sso import (
        decode_saml_response,
        detect_saml_vulnerabilities,
        generate_saml_payloads,
        generate_sso_payloads,
        parse_saml_assertion,
    )

    saml_payloads = generate_saml_payloads()
    assert saml_payloads
    assert all(p.payload for p in saml_payloads)
    assert generate_sso_payloads()

    encoded = base64.b64encode(b"<samlp:Response/>").decode()
    assert decode_saml_response(encoded) == "<samlp:Response/>"
    assert decode_saml_response("!!!not-base64!!!") is None

    parsed = parse_saml_assertion(SAML_SAMPLE)
    assert parsed is not None
    assert "alice@example.com" in str(parsed)

    findings = detect_saml_vulnerabilities(parsed)
    assert isinstance(findings, list)


# ---------------------------------------------------------------------------
# scanner.platform.recon.ssti_payloads
# ---------------------------------------------------------------------------

def test_ssti_engine_detection_and_payloads():
    from scanner.platform.recon.ssti_payloads import (
        TemplateEngine,
        apply_waf_bypass,
        detect_engine_from_error,
        detect_engine_from_response,
        get_all_payloads,
        get_payloads_for_engine,
        is_blind_payload,
    )

    engines = detect_engine_from_error(
        "jinja2.exceptions.TemplateSyntaxError: unexpected end of template"
    )
    assert TemplateEngine.JINJA2 in engines

    assert isinstance(detect_engine_from_response("Welcome to our store"), list)

    jinja = get_payloads_for_engine(TemplateEngine.JINJA2)
    assert jinja
    assert any("{{" in p.payload for p in jinja)

    all_payloads = get_all_payloads()
    assert len(all_payloads) >= len(jinja)

    blind = [p for p in jinja if is_blind_payload(p.payload)]
    assert isinstance(blind, list)

    bypassed = apply_waf_bypass("{{7*7}}", "whitespace")
    assert bypassed != "{{7*7}}"
    assert "7*7" in bypassed


# ---------------------------------------------------------------------------
# scanner.platform.recon.websocket_security
# ---------------------------------------------------------------------------

def test_websocket_payloads_and_frame_roundtrip():
    from scanner.platform.recon.websocket_security import (
        analyze_websocket_response,
        create_frame,
        generate_websocket_payloads,
        parse_frame,
    )

    payloads = generate_websocket_payloads()
    assert payloads
    assert all(p.frames for p in payloads)

    frame = create_frame(opcode=1, data="hello websocket")
    parsed = parse_frame(frame)
    assert parsed.get("opcode") == 1
    assert "hello websocket" in str(parsed.values()) or b"hello" in str(parsed).encode()

    findings = analyze_websocket_response({
        "url": "wss://example.com/ws",
        "status": 101,
        "headers": {
            "connection": "Upgrade",
            "upgrade": "websocket",
            "sec-websocket-accept": "dGhlIHNhbXBsZSBub25jZQ==",
        },
    })
    assert isinstance(findings, list)
