"""Comprehensive integration audit: every frontend API call vs every backend route."""

import glob
import os
import re

API_SRC = open("scanner/platform/api/api.py", encoding="utf-8").read()
GUI_SRC = open("scanner/gui_server.py", encoding="utf-8").read()


def collect_routes(src):
    routes = []
    for m in re.finditer(
        r"@app\.(get|post|put|patch|delete)\(\s*[\"']([^\"']+)[\"']", src
    ):
        routes.append((m.group(1).upper(), m.group(2)))
    for m in re.finditer(
        r"@api_app\.(get|post|put|patch|delete)\(\s*[\"']([^\"']+)[\"']", src
    ):
        routes.append((m.group(1).upper(), m.group(2)))
    return routes


api_routes = collect_routes(API_SRC)
gui_routes = collect_routes(GUI_SRC)


def norm(p):
    p = p.split("?")[0].rstrip("/") or "/"
    p = re.sub(r"\{[^}]+\}", "{}", p)
    return p


def match(method, path, routes):
    np = norm(path)
    for m, p in routes:
        if m != method:
            continue
        if norm(p) == np:
            return True
        # template match: {} matches any segment count == 1
        ns = np.split("/")
        ps = norm(p).split("/")
        if len(ns) == len(ps) and all(a == b or b == "{}" for a, b in zip(ns, ps)):
            return True
    return False


# Frontend calls
calls = set()
for f in glob.glob("gui/src/**/*.ts*", recursive=True):
    txt = open(f, encoding="utf-8").read()
    for m in re.finditer(r"""(?:guiGet|guiPost|guiDelete)\(\s*[`'"]([^`'"]+)""", txt):
        path = m.group(1)
        meth = {"guiGet": "GET", "guiPost": "POST", "guiDelete": "DELETE"}[
            m.group(0).split("(")[0].strip()
        ]
        calls.add((os.path.basename(f), meth, path))
    for m in re.finditer(
        r"""platformCall\(\s*[`'"]([A-Z]+)[`'"]\s*,\s*[`'"]([^`'"]+)""", txt
    ):
        calls.add((os.path.basename(f), "PLATFORM-" + m.group(1), m.group(2)))
    for m in re.finditer(r"""fetch\(\s*`?([^`'"]+)""", txt):
        calls.add((os.path.basename(f), "FETCH", m.group(1)))

# /gui/platform/call allowlist
prefixes = [
    "/assets",
    "/findings",
    "/parameters",
    "/js",
    "/email",
    "/access",
    "/auth",
    "/programs",
    "/scans",
    "/schedule",
    "/quality",
    "/reports/bugcrowd",
    "/browser",
    "/http",
    "/intelligence",
    "/crawler",
    "/evidence",
]

print("=== MISSING FRONTEND CALLS (path not routed) ===")
for f, meth, path in sorted(calls):
    if meth == "PLATFORM-" + "GET" or meth.startswith("PLATFORM-"):
        real = meth.replace("PLATFORM-", "")
        ok = match(real, path, api_routes)
        allowed = any(
            norm(path) == p or norm(path).startswith(p + "/") for p in prefixes
        )
        if not ok:
            print(f"  PLATFORM {real} {path} [{f}] routed={ok} allowlisted={allowed}")
    elif meth == "FETCH":
        if path.startswith("/api/"):
            rest = path[4:]
            if rest.startswith(("modules/", "gui/", "websocket", "ws")):
                pass
            r = match("GET", rest, gui_routes) or match("GET", rest, api_routes)
            print(f"  FETCH {path} routed_any={r} [{f}]")
    else:
        rest = path[4:] if path.startswith("/api/") else path
        if rest.startswith("gui/"):
            ok = match(meth, "/" + rest, gui_routes)
        else:
            ok = match(meth, "/" + rest, gui_routes) or match(
                meth, "/" + rest, api_routes
            )
        if not ok:
            print(f"  {meth} {path} MISSING [{f}]")
