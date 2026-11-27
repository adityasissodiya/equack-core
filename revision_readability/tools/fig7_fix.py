#!/usr/bin/env python3
"""Make Figure 7 (graphical-abstract.drawio) follow the causal revocation rule.

Usage: fig7_fix.py <author's original .drawio> <out .drawio>

Content change, applied to the author's file (the baseline copy is in
revision_readability/baseline/):
- The log becomes the one in Figures 3 and 4: W1, R1 and W2 are concurrent
  children of G1, so R1 has seen neither write.
- Under the paper's rule, R1 overrides G1, so both writes are skipped.

Old drawing -> new drawing:
- Panel 1: replica B was drawn upside down (G1 -> C1 -> R1 -> W2, without I1).
  It is now I1 <- C1 <- G1 <- {R1, W2}. Column A moves 10 px left to make room.
- Panel 2: W2 was a child of R1. It is now a child of G1, laid out as in panel 4
  (W1 left, W2 right, R1 below).
- Panel 3: the 'policy check' entries explained verdicts by replay position
  ('open epoch', 'close matching epoch', 'closed/expired'). They now state the
  has-seen facts that decide each verdict. W1 changes from 'apply' to 'skip'.
  The 'permission epoch' diagram, which drew the epoch as a span of replay
  positions, is replaced by a one-sentence note. I1 and C1 shared position 1;
  they now take positions 1-2, and the later positions move up by one
  (reader round 4, finding 5.5).
- Panel 4: W1 changes from 'apply' to 'skip'; the note names both skipped writes.
- Bottom banner: 'and VC expiry' is removed. The example has no expiry, and
  credential windows rely on author timestamps, so the phrase read as a claim
  that expiry is enforced (reader rounds 5 and 6).
Every other cell, style and text is unchanged.
"""
import sys, copy
import xml.etree.ElementTree as ET

P = 'L6AvaTTDOkFRXEoH9vbz-'
tree = ET.parse(sys.argv[1]); root = tree.getroot()
model_root = root.find('diagram/mxGraphModel/root')
cells = {c.get('id'): c for c in model_root.findall('mxCell')}

def cell(n):
    return cells[P + str(n)]

def geo(n, **kv):
    g = cell(n).find('mxGeometry')
    for k, v in kv.items():
        g.set(k, str(v))

def pts(n, sx, sy, tx, ty):
    g = cell(n).find('mxGeometry')
    for p in g.findall('mxPoint'):
        if p.get('as') == 'sourcePoint': p.set('x', str(sx)); p.set('y', str(sy))
        if p.get('as') == 'targetPoint': p.set('x', str(tx)); p.set('y', str(ty))

def relabel(n, value, style_extra=None):
    c = cell(n); c.set('value', value)
    if style_extra:
        st = [s for s in c.get('style').split(';') if s and s.split('=')[0] not in style_extra]
        st += [f'{k}={v}' for k, v in style_extra.items()]
        c.set('style', ';'.join(st) + ';')

def add_after(ref_n, new_id, template_n, value=None, **g):
    """Copy cell template_n as new_id, insert it after ref_n, and set its geometry."""
    new = copy.deepcopy(cell(template_n)); new.set('id', new_id)
    if value is not None: new.set('value', value)
    for k, v in g.items(): new.find('mxGeometry').set(k, str(v))
    kids = list(model_root); model_root.insert(kids.index(cell(ref_n)) + 1, new)
    cells[new_id] = new
    return new

# Panel 1, replica A: move 10 px left.
for n in (2, 3, 4, 5): geo(n, x=137.5)
pts(6, 147.45, 547, 147.45, 557); pts(7, 147.45, 577, 147.45, 587)
geo(15, x=142.5)                      # label "A"
geo(55, x=152.5)                      # panel title, re-centred over both replicas
# Panel 1, replica B: I1 <- C1 <- G1 <- {R1, W2}.
add_after(98, 'fig7fix-B-I1', 2, x=187.5, y=497)          # new I1, copied from A's I1
geo(97, x=187.5, y=527)               # C1
geo(98, x=187.5, y=557)               # G1
geo(96, x=167.5, y=587)               # R1
geo(95, x=207.5, y=587)               # W2
# The free edges 8 (x=197.5, 517->527) and 13 (547->557) now join I1-C1 and C1-G1.
model_root.remove(cell(14)); del cells[P + '14']           # old C1-G1 link of the upside-down chain
elbow = ('edgeStyle=orthogonalEdgeStyle;rounded=0;orthogonalLoop=1;jettySize=auto;html=1;'
         'exitX={ex};exitY=0.75;exitDx=0;exitDy=0;entryX=0.5;entryY=0;entryDx=0;entryDy=0;'
         'endArrow=none;endFill=0;startArrow=open;startFill=0;fontSize=11;')
for eid, ex, tgt in (('fig7fix-B-G1-R1', 0, 96), ('fig7fix-B-G1-W2', 1, 95)):
    e = ET.Element('mxCell', {'id': eid, 'parent': '1', 'source': P + '98', 'target': P + str(tgt),
                              'edge': '1', 'style': elbow.format(ex=ex)})
    ET.SubElement(e, 'mxGeometry', {'relative': '1', 'as': 'geometry'})
    kids = list(model_root); model_root.insert(kids.index(cell(13)) + 1, e)
# Panel 2: W1 left, W2 right, R1 below G1 (as in panel 4).
geo(26, x=297, y=562)                 # W2
geo(27, x=277, y=587)                 # R1
pts(28, 287, 552, 287, 587)           # edge 28 now joins G1 and R1
# Panel 3: verdicts from the has-seen relation.
relabel(50, 'grant accepted')
relabel(52, 'R1 has not seen W1'); geo(52, x=430, width=120)
relabel(53, 'accepted; overrides G1')
relabel(54, 'R1 has not seen W2'); geo(54, x=430, width=120)
relabel(92, 'skip', {'fontColor': '#FF0000', 'fontStyle': '2'})
for n in (102, 104, 108, 109, 110, 111, 113, 114, 117, 118):   # the epoch-as-interval diagram
    model_root.remove(cell(n)); del cells[P + str(n)]
relabel(42, '1–2'); geo(42, x=350, width=20)          # one position per event
for n, v in ((43, '3'), (44, '4'), (45, '5'), (46, '6')):
    relabel(n, v)
note = add_after(101, 'fig7fix-note', 124,
                 value='Verdicts come from what R1 has seen, not from positions: W1 precedes R1 yet is skipped.',
                 x=405, y=615, width=185, height=40)
# Panel 4: same log, both writes skipped.
relabel(82, 'skip', {'fontColor': '#FF0000', 'fontStyle': '2'})
relabel(101, 'Every replica holds the same DAG. W1 and W2 stay in it; no state effect.')
# Bottom banner: drop 'and VC expiry' (same line break as the original).
relabel(126, 'deterministically replay an append-only event DAG; permission changes <br>'
             'become consistent APPLY/SKIP verdicts after sync.')

ET.indent(tree, space='  ')
tree.write(sys.argv[2], encoding='unicode', xml_declaration=False)
