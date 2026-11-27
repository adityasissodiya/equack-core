#!/usr/bin/env python3
"""Render the draw.io diagram of Figure 7 to SVG without a browser.

Usage: drawio2svg.py <in.drawio> <out.svg>
Convert to PDF with:  inkscape out.svg --export-type=pdf --export-filename=out.pdf

This renderer handles only the features that graphical-abstract.drawio uses:
- rectangles, which may be rounded;
- text cells with HTML labels (<br>, <i>, <b>, &nbsp;), wrapped at the cell width;
- straight and orthogonal edges, with open or classic arrow heads;
- the basic arc shape.

It follows draw.io's defaults:
- Helvetica, which on Linux is Liberation Sans, as in the author's export;
- line height 1.2;
- arrow size 6;
- rounding radius 15% of the shorter side;
- 1 diagram px = 0.72 pt, the scale of the author's app.diagrams.net export.

Shapes, labels and edges are drawn in document order, as draw.io does.
"""
import sys, re, html, math, zlib, base64, urllib.parse
import xml.etree.ElementTree as ET
from PIL import ImageFont

FONT = '/usr/share/fonts/truetype/liberation/LiberationSans-%s.ttf'
PT_PER_PX = 0.72
_fonts = {}

def font(bold, italic, size):
    key = ('Bold' if bold else '') + ('Italic' if italic else '') or 'Regular'
    if (key, size) not in _fonts:
        _fonts[key, size] = ImageFont.truetype(FONT % key, size)
    return _fonts[key, size]

def parse_style(s):
    d = {}
    for part in (s or '').split(';'):
        if not part:
            continue
        if '=' in part:
            k, v = part.split('=', 1); d[k] = v
        else:
            d[part] = '1'          # bare tokens such as "text"
    return d

def load(path):
    root = ET.parse(path).getroot()
    diag = root.find('diagram')
    model = diag.find('mxGraphModel')
    if model is None:          # compressed diagram
        raw = zlib.decompress(base64.b64decode(diag.text), -15)
        model = ET.fromstring(urllib.parse.unquote(raw.decode()))
    return model

def label_lines(value, width, wrap, bold, italic, size):
    """Split an HTML label into lines; each line is a list of (text, bold, italic)."""
    v = value.replace('&nbsp;', ' ')
    v = re.sub(r'<br\s*/?>', '\n', v)
    if re.fullmatch(r'\s*<i>(.*)</i>\s*', v, re.S):
        italic = True; v = re.sub(r'</?i>', '', v)
    if re.fullmatch(r'\s*<b>(.*)</b>\s*', v, re.S):
        bold = True; v = re.sub(r'</?b>', '', v)
    v = html.unescape(re.sub(r'<[^>]+>', '', v))
    f = font(bold, italic, size)
    out = []
    for para in v.split('\n'):
        words = para.split(' ')
        if not wrap or width <= 0:
            out.append(para); continue
        line = ''
        for w in words:
            cand = (line + ' ' + w) if line else w
            if f.getlength(cand) <= width + 0.5 or not line:
                line = cand
                # an over-long single word may break after a hyphen
                while f.getlength(line) > width + 0.5 and '-' in line[:-1]:
                    cut = line.rfind('-', 0, len(line) - 1) + 1
                    if cut <= 0 or f.getlength(line[:cut]) > width + 0.5:
                        break
                    out.append(line[:cut]); line = line[cut:]
            else:
                out.append(line); line = w
        out.append(line)
    return out, bold, italic

def esc(t):
    return html.escape(t, quote=True)

def color(v, default):
    if v is None:
        return default
    return 'none' if v == 'none' else v

def render(model):
    cells = list(model.iter('mxCell'))
    byid = {c.get('id'): c for c in cells}
    geo = {}
    for c in cells:
        g = c.find('mxGeometry')
        if g is not None and c.get('vertex'):
            geo[c.get('id')] = tuple(float(g.get(k, 0)) for k in ('x', 'y', 'width', 'height'))
    # Page bounds: union of vertex geometries and edge end points, as draw.io exports.
    xs, ys = [], []
    for (x, y, w, h) in geo.values():
        xs += [x, x + w]; ys += [y, y + h]
    for c in cells:
        g = c.find('mxGeometry')
        if c.get('edge') and g is not None:
            for p in g.findall('mxPoint'):
                xs.append(float(p.get('x', 0))); ys.append(float(p.get('y', 0)))
    x0, y0 = min(xs) - 1, min(ys) - 1
    W, H = max(xs) + 1 - x0, max(ys) + 1 - y0
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W*PT_PER_PX:.2f}pt" height="{H*PT_PER_PX:.2f}pt" '
           f'viewBox="{x0:.2f} {y0:.2f} {W:.2f} {H:.2f}">']

    def text_el(lines, cx, cy, size, bold, italic, colr, anchor='middle'):
        lh = 1.2 * size
        top = cy - lh * len(lines) / 2
        base = top + (lh - 1.117 * size) / 2 + 0.905 * size   # Liberation Sans ascent/descent
        attrs = (f'font-family="Liberation Sans, Helvetica, Arial, sans-serif" font-size="{size}" '
                 f'fill="{colr}" text-anchor="{anchor}" xml:space="preserve"')
        if bold: attrs += ' font-weight="bold"'
        if italic: attrs += ' font-style="italic"'
        for i, ln in enumerate(lines):
            out.append(f'<text x="{cx:.2f}" y="{base + i*lh:.2f}" {attrs}>{esc(ln)}</text>')

    def marker(kind, tip, frm, sw, colr):
        dx, dy = tip[0] - frm[0], tip[1] - frm[1]
        d = math.hypot(dx, dy) or 1
        ux, uy = dx / d * 6, dy / d * 6          # arrow length 6, half width 3
        a = (tip[0] - ux - uy / 2, tip[1] - uy + ux / 2)
        b = (tip[0] + uy / 2 - ux, tip[1] - uy - ux / 2)
        if kind == 'open':
            out.append(f'<path d="M{a[0]:.2f},{a[1]:.2f} L{tip[0]:.2f},{tip[1]:.2f} L{b[0]:.2f},{b[1]:.2f}" '
                       f'fill="none" stroke="{colr}" stroke-width="{sw}" stroke-linejoin="miter"/>')
        elif kind in ('classic', 'block'):
            n = (tip[0] - ux * 0.75, tip[1] - uy * 0.75) if kind == 'classic' else None
            pts = [a, tip, b] + ([n] if n else [])
            out.append('<path d="M' + ' L'.join(f'{p[0]:.2f},{p[1]:.2f}' for p in pts) +
                       f' Z" fill="{colr}" stroke="{colr}" stroke-width="{sw}" stroke-linejoin="miter"/>')

    for c in cells:
        st = parse_style(c.get('style'))
        cid = c.get('id')
        if c.get('vertex'):
            x, y, w, h = geo[cid]
            fill = color(st.get('fillColor'), '#ffffff')
            stroke = color(st.get('strokeColor'), '#000000')
            sw = float(st.get('strokeWidth', 1))
            dash = ' stroke-dasharray="3,3"' if st.get('dashed') == '1' else ''
            if st.get('shape') == 'mxgraph.basic.arc':
                cx, cy, rx, ry = x + w/2, y + h/2, w/2, h/2
                a0 = float(st.get('startAngle', 0)) * 2 * math.pi
                a1 = float(st.get('endAngle', 0.5)) * 2 * math.pi
                if a1 <= a0: a1 += 2 * math.pi
                p0 = (cx + rx*math.sin(a0), cy - ry*math.cos(a0)); p1 = (cx + rx*math.sin(a1), cy - ry*math.cos(a1))
                large = 1 if (a1 - a0) > math.pi else 0
                rot = float(st.get('rotation', 0))
                out.append(f'<path d="M{p0[0]:.2f},{p0[1]:.2f} A{rx:.2f},{ry:.2f} 0 {large} 1 {p1[0]:.2f},{p1[1]:.2f}" '
                           f'fill="none" stroke="{stroke}" stroke-width="{sw}"{dash} transform="rotate({rot} {cx:.2f} {cy:.2f})"/>')
            elif 'text' not in st and (fill != 'none' or stroke != 'none'):
                r = min(w, h) * 0.15 if st.get('rounded') == '1' else 0
                out.append(f'<rect x="{x:.2f}" y="{y:.2f}" width="{w:.2f}" height="{h:.2f}" rx="{r:.2f}" ry="{r:.2f}" '
                           f'fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{dash}/>')
            val = c.get('value') or ''
            if val:
                fs = int(float(st.get('fontStyle', 0)))
                size = float(st.get('fontSize', 11))
                lines, bold, italic = label_lines(val, w, st.get('whiteSpace') == 'wrap', bool(fs & 1), bool(fs & 2), size)
                text_el(lines, x + w/2, y + h/2, size, bold, italic, color(st.get('fontColor'), '#000000'))
        elif c.get('edge'):
            g = c.find('mxGeometry')
            pts = {p.get('as'): (float(p.get('x', 0)), float(p.get('y', 0))) for p in g.findall('mxPoint')}

            def term(tid, kx, ky, fallback):
                if tid and tid in geo and kx in st:
                    x, y, w, h = geo[tid]
                    return (x + float(st[kx]) * w, y + float(st[ky]) * h)
                return fallback
            s = term(c.get('source'), 'exitX', 'exitY', pts.get('sourcePoint'))
            t = term(c.get('target'), 'entryX', 'entryY', pts.get('targetPoint'))
            path = [s]
            if st.get('edgeStyle') == 'orthogonalEdgeStyle' and abs(s[0]-t[0]) > 0.5 and abs(s[1]-t[1]) > 0.5:
                vertical_first = st.get('exitY') in ('0', '1') and st.get('exitX') not in ('0', '1')
                path.append((s[0], t[1]) if vertical_first else (t[0], s[1]))
            path.append(t)
            stroke = color(st.get('strokeColor'), '#000000')
            sw = float(st.get('strokeWidth', 1))
            end = st.get('endArrow', 'classic'); start = st.get('startArrow', 'none')
            line = list(path)
            if end == 'classic':        # the line stops inside the arrow head
                (ax, ay), (bx, by) = line[-2], line[-1]; d = math.hypot(bx-ax, by-ay) or 1
                line[-1] = (bx - (bx-ax)/d*4.5, by - (by-ay)/d*4.5)
            out.append('<path d="M' + ' L'.join(f'{p[0]:.2f},{p[1]:.2f}' for p in line) +
                       f'" fill="none" stroke="{stroke}" stroke-width="{sw}"/>')
            if end != 'none': marker(end, path[-1], path[-2], sw, stroke)
            if start != 'none': marker(start, path[0], path[1], sw, stroke)
    out.append('</svg>')
    return '\n'.join(out)

if __name__ == '__main__':
    model = load(sys.argv[1])
    open(sys.argv[2], 'w').write(render(model))
