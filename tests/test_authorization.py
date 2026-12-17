"""Authorization gate tests — covers(), from_config(), enforce(), enforce_user()."""

from __future__ import annotations

from scanner.platform.auth.authorization import (
    Authorization,
    AuthorizationError,
    enforce,
    enforce_user,
)


def _cfg(roots=None, actions=None, expires=None, require_auth=False,
         authorized_flag=False, max_depth=5):
    if actions is None:
        actions = {"scan", "scan:run", "scan:read", "report:read"}
    auth = {}
    if roots is not None:
        auth["roots"] = roots
    if actions is not None:
        auth["actions"] = actions
    if expires is not None:
        auth["expires"] = expires
    if max_depth is not None:
        auth["max_depth"] = max_depth
    cfg = {"authorization": auth}
    if require_auth or authorized_flag:
        cfg["settings"] = {"require_authorization": require_auth}
    return cfg


# -- Authorization.covers() --------------------------------------------------

def test_covers_exact_host_and_path():
    auth = Authorization(program="p", roots=["https://example.com"],
                         actions={"scan"})
    assert auth.covers("https://example.com/", "scan") is True
    assert auth.covers("https://example.com/api", "scan") is True
    assert auth.covers("https://example.com/api/v1", "scan") is True


def test_covers_subdomain():
    auth = Authorization(program="p", roots=["https://example.com"],
                         actions={"scan"})
    assert auth.covers("https://api.example.com/", "scan") is True
    assert auth.covers("https://www.example.com/app", "scan") is True


def test_covers_parent_not_covered_by_child():
    auth = Authorization(program="p", roots=["https://api.example.com"],
                         actions={"scan"})
    assert auth.covers("https://example.com/", "scan") is False


def test_covers_different_host_rejected():
    auth = Authorization(program="p", roots=["https://example.com"],
                         actions={"scan"})
    assert auth.covers("https://evil.com/", "scan") is False


def test_covers_action_mismatch_rejected():
    auth = Authorization(program="p", roots=["https://example.com"],
                         actions={"scan"})
    assert auth.covers("https://example.com/", "exploit") is False


def test_covers_expired_rejected():
    auth = Authorization(program="p", roots=["https://example.com"],
                         actions={"scan"}, expires="2000-01-01T00:00:00Z")
    assert auth.covers("https://example.com/", "scan") is False


def test_covers_no_expires_never_expires():
    auth = Authorization(program="p", roots=["https://example.com"],
                         actions={"scan"}, expires=None)
    assert auth.covers("https://example.com/", "scan") is True


def test_covers_malformed_expires_rejected():
    auth = Authorization(program="p", roots=["https://example.com"],
                         actions={"scan"}, expires="not-a-date")
    assert auth.covers("https://example.com/", "scan") is False


def test_covers_max_depth_blocks_deep_paths():
    auth = Authorization(program="p", roots=["https://example.com"],
                         actions={"scan"}, max_depth=2)
    assert auth.covers("https://example.com/a", "scan") is True
    assert auth.covers("https://example.com/a/b", "scan") is True
    assert auth.covers("https://example.com/a/b/c", "scan") is False


def test_covers_max_depth_default_five():
    auth = Authorization(program="p", roots=["https://example.com"],
                         actions={"scan"})
    assert auth.covers("https://example.com/a/b/c/d/e", "scan") is True
    assert auth.covers("https://example.com/a/b/c/d/e/f", "scan") is False


def test_covers_path_prefix_match():
    auth = Authorization(program="p", roots=["https://example.com/api"],
                         actions={"scan"})
    assert auth.covers("https://example.com/api/v1/users", "scan") is True
    assert auth.covers("https://example.com/api/", "scan") is True
    assert auth.covers("https://example.com/apix", "scan") is False


def test_covers_empty_host_rejected():
    auth = Authorization(program="p", roots=["https://example.com"],
                         actions={"scan"})
    assert auth.covers("/relative/path", "scan") is False
    assert auth.covers("", "scan") is False


# -- Authorization.from_config() ---------------------------------------------

def test_from_config_returns_none_without_roots():
    assert Authorization.from_config({}) is None
    assert Authorization.from_config({"authorization": {}}) is None
    assert Authorization.from_config({"authorization": {"roots": []}}) is None


def test_from_config_parses_roots_actions_expires():
    auth = Authorization.from_config({
        "authorization": {
            "program": "bugbounty-program",
            "roots": ["https://example.com", "https://*.example.com"],
            "actions": ["scan", "report:read"],
            "expires": "2099-12-31T23:59:59Z",
            "max_depth": 3,
        }
    })
    assert auth is not None
    assert auth.program == "bugbounty-program"
    assert auth.roots == ["https://example.com", "https://*.example.com"]
    assert auth.actions == {"scan", "report:read"}
    assert auth.expires == "2099-12-31T23:59:59Z"
    assert auth.max_depth == 3


def test_from_config_defaults():
    auth = Authorization.from_config({"authorization": {"roots": ["https://example.com"]}})
    assert auth is not None
    assert auth.program == "unspecified"
    assert auth.actions == {"scan"}
    assert auth.expires is None
    assert auth.max_depth == 5


# -- enforce() ---------------------------------------------------------------

def test_enforce_passes_when_authorization_not_required():
    auth = enforce("https://example.com/", _cfg(require_auth=False,
                                                 roots=["https://example.com"]))
    assert auth is not None


def test_enforce_passes_with_authorized_flag_and_no_require():
    auth = enforce("https://example.com/", _cfg(require_auth=False,
                                                 authorized_flag=True,
                                                 roots=["https://example.com"]))
    assert auth is not None


def test_enforce_raises_when_required_and_no_roots():
    try:
        enforce("https://example.com/", _cfg(require_auth=True))
        raise AssertionError("expected AuthorizationError")
    except AuthorizationError as exc:
        assert "no authorization.roots configured" in str(exc)


def test_enforce_raises_when_root_not_covered():
    try:
        enforce("https://evil.com/", _cfg(require_auth=True,
                                           roots=["https://example.com"]))
        raise AssertionError("expected AuthorizationError")
    except AuthorizationError as exc:
        assert "not covered by program" in str(exc)


def test_enforce_raises_when_action_not_covered():
    try:
        enforce("https://example.com/", _cfg(require_auth=True,
                                              roots=["https://example.com"],
                                              actions={"scan"}),
                 action="exploit")
        raise AssertionError("expected AuthorizationError")
    except AuthorizationError as exc:
        assert "not covered by program" in str(exc)


def test_enforce_passes_when_root_covered_and_required():
    auth = enforce("https://api.example.com/", _cfg(require_auth=True,
                                                     roots=["https://example.com"]))
    assert auth is not None


def test_enforce_raises_when_expired_and_required():
    try:
        enforce("https://example.com/", _cfg(require_auth=True,
                                              roots=["https://example.com"],
                                              expires="2000-01-01T00:00:00Z"))
        raise AssertionError("expected AuthorizationError")
    except AuthorizationError:
        pass


# -- enforce_user() -----------------------------------------------------------

def _identity(role: str, **extra) -> dict:
    ident = {"role": role}
    ident.update(extra)
    return ident


def test_enforce_user_passes_for_admin_any_action():
    auth = enforce_user("https://example.com/api", _cfg(require_auth=True,
                                                         roots=["https://example.com"]),
                        _identity("admin"), action="scan:run")
    assert auth is not None


def test_enforce_user_passes_for_operator_scan_read():
    auth = enforce_user("https://example.com/", _cfg(require_auth=True,
                                                      roots=["https://example.com"]),
                        _identity("operator"), action="scan:read")
    assert auth is not None


def test_enforce_user_raises_for_viewer_scan_run():
    try:
        enforce_user("https://example.com/", _cfg(require_auth=True,
                                                   roots=["https://example.com"]),
                     _identity("viewer"), action="scan:run")
        raise AssertionError("expected AuthorizationError")
    except AuthorizationError as exc:
        assert "not permitted" in str(exc)


def test_enforce_user_raises_for_viewer_exploit():
    try:
        enforce_user("https://example.com/", _cfg(require_auth=True,
                                                   roots=["https://example.com"]),
                     _identity("viewer"), action="exploit")
        raise AssertionError("expected AuthorizationError")
    except AuthorizationError:
        pass


def test_enforce_user_raises_for_unknown_role():
    try:
        enforce_user("https://example.com/", _cfg(require_auth=True,
                                                   roots=["https://example.com"]),
                     _identity("superuser"), action="scan:read")
        raise AssertionError("expected AuthorizationError")
    except AuthorizationError:
        pass


def test_enforce_user_raises_for_identity_without_role():
    try:
        enforce_user("https://example.com/", _cfg(require_auth=True,
                                                   roots=["https://example.com"]),
                     {"name": "anon"})
        raise AssertionError("expected AuthorizationError")
    except AuthorizationError as exc:
        assert "no role" in str(exc)


def test_enforce_user_fails_closed_when_root_not_covered():
    try:
        enforce_user("https://evil.com/", _cfg(require_auth=True,
                                                roots=["https://example.com"]),
                     _identity("admin"), action="scan:read")
        raise AssertionError("expected AuthorizationError")
    except AuthorizationError:
        pass


# -- property-based fuzz tests for Authorization.covers() ---------------------

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st


def _host() -> st.SearchStrategy[str]:
    return st.sampled_from(["example.com", "internal.example.com",
                            "evil.com", "localhost", "127.0.0.1"])


def _path() -> st.SearchStrategy[str]:
    return st.one_of(st.just(""), st.just("/"),
                     st.text(alphabet=st.characters(whitelist_categories=(
                         "Lu", "Ll", "Nd"), whitelist_characters="-_/"),
                              min_size=0, max_size=6).map(lambda p: "/" + p))


@given(
    root_host=_host(),
    root_path=_path(),
    root2_host=_host(),
    root2_path=_path(),
    action=st.sampled_from(["scan", "scan:run", "scan:read", "report:read", "deploy"]),
    max_depth=st.integers(min_value=0, max_value=8),
)
@settings(max_examples=200, suppress_health_check=(HealthCheck.too_slow,))
def test_covers_never_raises_for_any_input(root_host, root_path, root2_host,
                                           root2_path, action, max_depth):
    """covers() must not raise for any combination of inputs."""
    root = f"https://{root_host}{root_path}"
    auth = Authorization(program="p", roots=[f"https://{root2_host}{root2_path}"],
                         actions={"scan", "scan:run"}, max_depth=max_depth)
    result = auth.covers(root, action)
    assert isinstance(result, bool)


@given(
    root_host=_host(),
    root_path=_path(),
    root2_host=_host(),
    root2_path=_path(),
    action=st.sampled_from(["scan", "scan:run", "scan:read", "report:read", "deploy"]),
    max_depth=st.integers(min_value=0, max_value=8),
)
@settings(max_examples=200, suppress_health_check=(HealthCheck.too_slow,))
def test_covers_implied_invariants(root_host, root_path, root2_host, root2_path,
                                   action, max_depth):
    """Any True result implies: action in actions, host match, depth within limit."""
    root = f"https://{root_host}{root_path}"
    auth = Authorization(program="p", roots=[f"https://{root2_host}{root2_path}"],
                         actions={"scan", "scan:run"}, max_depth=max_depth)
    if not auth.covers(root, action):
        return
    # action must be authorized
    assert action in {"scan", "scan:run"}
    # host must match or be subdomain of the root host
    r_host = root_host
    a_host = root2_host
    assert r_host == a_host or r_host.endswith("." + a_host)
    # depth must be within max_depth
    r_path = root_path
    depth = len([s for s in r_path.split("/") if s])
    assert depth <= max_depth


@given(
    root_host=_host(),
    root_path=_path(),
    root2_host=_host(),
    root2_path=_path(),
    action=st.sampled_from(["scan", "scan:run", "scan:read", "report:read", "deploy"]),
)
@settings(max_examples=200, suppress_health_check=(HealthCheck.too_slow,))
def test_covers_is_deterministic(root_host, root_path, root2_host, root2_path,
                                 action):
    """Same inputs yield same output (no expiry configured)."""
    root = f"https://{root_host}{root_path}"
    auth = Authorization(program="p", roots=[f"https://{root2_host}{root2_path}"],
                         actions={"scan", "scan:run"})
    first = auth.covers(root, action)
    second = auth.covers(root, action)
    assert first == second
