"""Infrastructure intelligence: offline IP/ASN/cloud/CDN inference and graph."""

from __future__ import annotations

import ipaddress

CLOUD_CIDRS = {
    "aws": ["3.0.0.0/8", "52.0.0.0/8", "54.0.0.0/8"],
    "azure": ["13.0.0.0/8", "20.0.0.0/8", "40.0.0.0/8"],
    "gcp": ["34.0.0.0/8", "35.0.0.0/8"],
    "cloudflare": ["104.16.0.0/13", "172.64.0.0/13"],
    "fastly": ["151.101.0.0/16"],
}
ASN_ORGS = {
    "AS16509": "Amazon",
    "AS15169": "Google",
    "AS8075": "Microsoft",
    "AS13335": "Cloudflare",
    "AS54113": "Fastly",
}


def classify_ip(ip: str) -> dict:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return {"ip": ip, "cloud": "", "cdn": "", "asn": "", "org": "",
                "asn_source": "unavailable", "cloud_source": "unavailable"}
    cloud = cdn = ""
    for name, cidrs in CLOUD_CIDRS.items():
        for cidr in cidrs:
            if addr in ipaddress.ip_network(cidr):
                if name in ("cloudflare", "fastly"):
                    cdn = name
                else:
                    cloud = name
    return {"ip": ip, "cloud": cloud, "cdn": cdn, "asn": "", "org": "",
            "asn_source": "unavailable" if not cloud else "heuristic-cloud-prefix",
            "cloud_source": "heuristic-cloud-prefix" if (cloud or cdn) else "unavailable"}


def infrastructure_graph(relations: list[dict]) -> dict:
    nodes: dict[str, dict] = {}
    edges = []
    for r in relations:
        for t, v in ((r["src_type"], r["src_value"]),
                     (r["dst_type"], r["dst_value"])):
            nodes.setdefault(v, {"id": v, "type": t})
        edges.append({"source": r["src_value"], "target": r["dst_value"],
                      "relation": r["relation"]})
    return {"nodes": list(nodes.values()), "edges": edges}