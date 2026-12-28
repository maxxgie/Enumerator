from scanner.platform.recon.recon_capabilities import (
    RUN_KIND_TO_CAP,
    _RUN_KIND_TO_CAP,
    RUN_KIND_TO_CAPABILITY,
    RUN_KIND_TO_CAPABILITY_MAP,
    cap_for_run_kind,
)
from scanner import gui_server


def test_shared_mapping_contains_subfinder():
    assert RUN_KIND_TO_CAP == {"subfinder": "passive-subdomain-discovery"}


def test_aliases_are_same_object():
    assert _RUN_KIND_TO_CAP is RUN_KIND_TO_CAP
    assert RUN_KIND_TO_CAPABILITY is RUN_KIND_TO_CAP
    assert RUN_KIND_TO_CAPABILITY_MAP is RUN_KIND_TO_CAP


def test_cap_for_run_kind_maps_subfinder():
    assert cap_for_run_kind("subfinder") == "passive-subdomain-discovery"


def test_cap_for_run_kind_passthrough():
    assert cap_for_run_kind("dns-enumeration") == "dns-enumeration"
    assert cap_for_run_kind("") == ""


def test_gui_server_reexports_same_mapping():
    assert gui_server.RUN_KIND_TO_CAP is RUN_KIND_TO_CAP
    assert gui_server._RUN_KIND_TO_CAP is RUN_KIND_TO_CAP
