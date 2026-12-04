#!/usr/bin/env python3
"""Validate the generated drawio files: XML, ids, edge endpoints, bounds."""
import glob
import os
import sys
import xml.etree.ElementTree as ET

OUT = os.path.dirname(os.path.abspath(__file__))
problems = 0
total_cells = 0

for path in sorted(glob.glob(os.path.join(OUT, "*.drawio"))):
    name = os.path.basename(path)
    try:
        tree = ET.parse(path)
    except ET.ParseError as exc:
        print(f"FAIL {name}: XML parse error: {exc}")
        problems += 1
        continue

    model = tree.getroot().find("diagram/mxGraphModel")
    if model is None:
        print(f"FAIL {name}: no mxGraphModel")
        problems += 1
        continue
    pw = float(model.get("pageWidth", "0"))
    ph = float(model.get("pageHeight", "0"))
    root = model.find("root")
    cells = root.findall("mxCell")
    total_cells += len(cells)

    ids, verts, edges = set(), {}, []
    bad = []
    for c in cells:
        cid = c.get("id")
        if cid in ids:
            bad.append(f"duplicate id {cid}")
        ids.add(cid)
        geo = c.find("mxGeometry")
        if c.get("vertex") == "1":
            if geo is None:
                bad.append(f"{cid} vertex without geometry")
                continue
            x, y = float(geo.get("x", 0)), float(geo.get("y", 0))
            w, h = float(geo.get("width", 0)), float(geo.get("height", 0))
            verts[cid] = (x, y, w, h)
            if x < 0 or y < 0 or x + w > pw + 1 or y + h > ph + 1:
                bad.append(f"{cid} out of bounds ({x:.0f},{y:.0f},{w:.0f},{h:.0f})")
            if w <= 0 or h <= 0:
                bad.append(f"{cid} zero size")
        elif c.get("edge") == "1":
            if geo is None:
                bad.append(f"{cid} edge without geometry")
            edges.append((cid, c.get("source"), c.get("target")))

    for cid, s, t in edges:
        if s not in ids or t not in ids:
            bad.append(f"edge {cid} dangling ({s} -> {t})")

    if len(verts) < 20:
        bad.append(f"only {len(verts)} vertices")

    status = "OK  " if not bad else "FAIL"
    print(f"{status} {name:32s} cells={len(cells):4d} verts={len(verts):4d} "
          f"edges={len(edges):3d} page={pw:.0f}x{ph:.0f}")
    for b in bad[:8]:
        print(f"       - {b}")
    if bad:
        problems += 1

print(f"\nfiles={len(glob.glob(os.path.join(OUT, '*.drawio')))} total_cells={total_cells} "
      f"problems={problems}")
sys.exit(1 if problems else 0)
