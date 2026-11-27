#!/usr/bin/env python3
"""Make Figure 4 (gossip-sync.drawio.pdf) match its caption and the other DAG figures.

Usage: fig4_fix.py <author's original gossip-sync.drawio.pdf> <out.pdf> <scratch dir>

No draw.io source exists for this figure. The author's PDF is imported with
Inkscape (internal importer; text arrives as glyph outlines). Only the four
replica columns of the top panel are edited, and the result is exported back
to PDF. The bottom panel, the gossip arrows, the frames and all labels outside
the columns are unchanged.

Old drawing -> new drawing (reader round 4, finding S2):
- Every replica column drew parents below their children (W1 -> G1 -> C1 -> I1,
  arrows pointing down). Figures 3, 7 and A.1 draw parents above. Each column is
  flipped: I1 at the top, then C1, G1, and the writes, with arrows pointing up.
- Replica D showed C1 -> I1, then the label "missing parent chain" and a "?" box
  below I1, in the parent direction, although I1 has no parents. The caption and
  the bottom panel ("want: G1, W1, R1, W2") say that D lacks the later events.
  Now D shows I1, C1, the "?" box with a dashed arrow to its parent C1, and the
  label "missing later events" below the box.
The script checks the bounding box of every object it moves before editing.
"""
import sys, subprocess, copy, os
import xml.etree.ElementTree as ET

src, out, tmp = sys.argv[1:4]
os.makedirs(tmp, exist_ok=True)
svg_in = os.path.join(tmp, 'fig4-imported.svg'); svg_out = os.path.join(tmp, 'fig4-fixed.svg')
subprocess.run(['inkscape', src, '--pdf-poppler=false', '--export-type=svg', '--export-plain-svg',
                f'--export-filename={svg_in}'], check=True, capture_output=True)
q = subprocess.run(['inkscape', '--query-all', svg_in], check=True, capture_output=True, text=True).stdout
bb = {p[0]: tuple(map(float, p[1:])) for p in (l.split(',') for l in q.splitlines()) if len(p) == 5}

PX = 0.75          # query units (px) -> SVG user units (pt)
BOX = 20.16        # box height, px
# Columns A-C: box tops of rows 0-3 (top to bottom), the objects in each row
# (box, label, and two hidden shapes behind A's G1 box), and the arrow
# (line, head) between rows k and k+1. Rows hold W/R, G1, C1, I1.
COLS = {
    'A': ([45.84, 74.63, 103.43, 132.23],
          [['path302', 'g308'], ['path318', 'g324', 'path310', 'path312'], ['path330', 'g336'], ['path338', 'g344']],
          [['path298', 'path300'], ['path314', 'path316'], ['path326', 'path328']]),
    'B': ([45.36, 74.16, 102.95, 131.75],
          [['path350', 'g356'], ['path362', 'g368'], ['path374', 'g380'], ['path382', 'g388']],
          [['path346', 'path348'], ['path358', 'path360'], ['path370', 'path372']]),
    'C': ([45.84, 74.63, 103.43, 132.23],
          [['path394', 'g400'], ['path406', 'g412'], ['path418', 'g424'], ['path426', 'g432']],
          [['path390', 'path392'], ['path402', 'path404'], ['path414', 'path416']]),
}
for rows, boxes, arrows in COLS.values():   # each row's box sits at its row top
    for k, ids in enumerate(boxes):
        assert abs(bb[ids[0]][1] - rows[k]) < 0.05 and abs(bb[ids[0]][3] - BOX) < 0.05, (ids[0], bb[ids[0]])
    for k, (line, head) in enumerate(arrows):
        assert rows[k] + BOX - 1 < bb[line][1] < rows[k + 1] and bb[head][1] + bb[head][3] < rows[k + 1] + 1, (line, head)
EXPECT_D = {                    # replica D: id -> (x, y) in px
    'path228': (260.04, 43.20),   # frame
    'path438': (281.37, 45.84),   # C1 box
    'g444':    (284.65, 52.14),   # "C1"
    'path446': (281.37, 74.63),   # I1 box
    'g452':    (287.43, 81.04),   # "I1"
    'path434': (290.97, 65.52),   # C1 -> I1 line
    'path436': (287.67, 67.10),   # its arrow head
    'path454': (281.37, 122.63),  # "?" box
    'g458':    (288.35, 128.93),  # "?"
    'g474':    (271.23, 97.95),   # "missing"
    'g504':    (261.52, 111.38),  # "parent chain"
}
for i, (x, y) in EXPECT_D.items():
    assert i in bb and abs(bb[i][0] - x) < 0.05 and abs(bb[i][1] - y) < 0.05, (i, bb.get(i))

ET.register_namespace('', 'http://www.w3.org/2000/svg')
ET.register_namespace('xlink', 'http://www.w3.org/1999/xlink')
tree = ET.parse(svg_in); root = tree.getroot()
parent = {c: p for p in root.iter() for c in p}
byid = {e.get('id'): e for e in root.iter() if e.get('id')}
orig_tf = {i: e.get('transform', '') for i, e in byid.items()}

def shift(i, dy_px):
    byid[i].set('transform', f'translate(0,{dy_px * PX:.4f}) {orig_tf[i]}'.strip())

def mirror(e, i, c_from, c_to):
    """Mirror object i vertically, moving it from the gap centred at c_from to the one at c_to (px)."""
    e.set('transform', f'translate(0,{(c_from + c_to) * PX:.4f}) scale(1,-1) {orig_tf[i]}'.strip())

def gap(rows, k):               # centre of the gap between rows k and k+1
    return (rows[k] + BOX + rows[k + 1]) / 2

# Columns A-C: row k moves to row 3-k; the arrow between rows k and k+1 moves to
# the gap between rows 2-k and 3-k and turns to point up.
for rows, boxes, arrows in COLS.values():
    for k, ids in enumerate(boxes):
        for i in ids:
            shift(i, rows[3 - k] - rows[k])
    for k, ids in enumerate(arrows):
        for i in ids:
            mirror(byid[i], i, gap(rows, k), gap(rows, 2 - k))

# Replica D: I1 (row 0), C1 (row 1), "?" (row 2), label below.
D = [45.84, 74.63, 103.42]
for i in ('path438', 'g444'):            # C1: row 0 -> row 1
    shift(i, D[1] - D[0])
for i in ('path446', 'g452'):            # I1: row 1 -> row 0
    shift(i, D[0] - D[1])
for i in ('path434', 'path436'):         # C1 -> I1 arrow, now pointing up
    mirror(byid[i], i, gap(D, 0), gap(D, 0))
for i in ('path454', 'g458'):            # "?": to row 2
    shift(i, D[2] - 122.63)
for i in ('path434', 'path436'):         # dashed arrow from "?" up to its parent C1
    e = copy.deepcopy(byid[i]); e.set('id', i + '-q')
    mirror(e, i, gap(D, 0), gap(D, 1))
    if i == 'path434':
        e.set('style', e.get('style', '') + ';stroke-dasharray:1.2,1.2')
    p = parent[byid[i]]; p.insert(list(p).index(byid[i]) + 1, e)
for i in ('g474', 'g504'):               # old label "missing parent chain"
    parent[byid[i]].remove(byid[i])
cx = (260.04 + 60.28 / 2) * PX
base = D[2] + BOX + 10.80                 # first baseline 10.8 px below the box, as before
for k, txt in enumerate(('missing', 'later events')):
    t = ET.SubElement(root, '{http://www.w3.org/2000/svg}text', {
        'id': f'fig4fix-label{k}', 'x': f'{cx:.3f}', 'y': f'{(base + 13.54 * k) * PX:.3f}',
        'text-anchor': 'middle', 'style': 'font-family:Liberation Sans;font-size:7.84px;fill:#000000'})
    t.text = txt
tree.write(svg_out, encoding='unicode')
subprocess.run(['inkscape', svg_out, '--export-type=pdf', f'--export-filename={out}'], check=True, capture_output=True)
print('written', out)
