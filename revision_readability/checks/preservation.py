#!/usr/bin/env python3
"""Compare the readability revision with the frozen baseline (read-only).

Usage: preservation.py <baseline.tex> <revised.tex>

Checks: display maths, theorem statements and proof arguments, the
algorithm, table cells (numbers exactly; text cells listed when changed),
distinct numbers in the body, figures, citations, author-fill fields,
label/reference integrity, and required qualifications.
Prints a report; exit status 1 if a hard check fails.
"""
import re, sys
from collections import Counter

B = open(sys.argv[1], encoding='utf-8').read()
N = open(sys.argv[2], encoding='utf-8').read()
fail = []

def body(s):
    return s[s.index('\\begin{document}'):s.index('\\bibliographystyle')]

def section(title):
    print('\n== ' + title)

# 1. Display maths and math environments.
section('Display maths')
def disp(s):
    s = re.sub(r'\\begin\{tikzpicture\}.*?\\end\{tikzpicture\}', '', s, flags=re.S)
    s = re.sub(r'\\\\\[[^\]]*\]', ' ', s)  # line breaks such as \\[5pt]
    return re.findall(r'\\\[(.*?)\\\]', s, re.S)
bd, nd = Counter(disp(B)), Counter(disp(N))
missing = bd - nd
print(f'baseline {sum(bd.values())}, revised {sum(nd.values())}, missing {sum(missing.values())}')
for m in missing:
    fail.append('display maths changed: ' + m.strip()[:80])

# 2. Theorems, proof arguments, algorithm.
section('Theorems, proof arguments, algorithm')
thm = lambda s: re.findall(r'(\\begin\{theorem\}.*?\\end\{theorem\}\n[^\n]*)', s, re.S)
bt, nt = thm(B), thm(N)
print(f'theorem+proof blocks: baseline {len(bt)}, revised {len(nt)}, identical {sum(t in nt for t in bt)}')
for t in bt:
    if t not in nt:
        fail.append('theorem/proof changed: ' + t[:80])
alg = lambda s: re.findall(r'\\begin\{algorithm\}.*?\\end\{algorithm\}', s, re.S)
print('algorithm identical:', alg(B) == alg(N))
if alg(B) != alg(N):
    fail.append('algorithm changed')
gate = lambda s: re.search(r'\\mathsf\{Gate\}\(e\) :=.*?\\end\{aligned\}', s, re.S).group(0)
print('gate definition identical:', gate(B) == gate(N))

# 3. Tables.
section('Tables')
tabs = lambda s: re.findall(r'\\label\{(tab:[^}]*)\}(.*?)\\end\{tabular\}', s, re.S)
bT, nT = dict(tabs(B)), dict(tabs(N))
num = lambda s: re.findall(r'\d[\d{},.]*\d|\d', re.sub(r'\\(?:cite|ref)\{[^}]*\}|\\multicolumn\{\d\}|\{[LlrcRp]?\{?\d+(?:\.\d+)?(?:cm|pt|\\columnwidth)\}?\}|@\{\}|\\setlength\{[^}]*\}\{[^}]*\}|\\renewcommand\{[^}]*\}\{[^}]*\}|\\addlinespace|L\{[^}]*\}|0\.\d+\\columnwidth', '', s))
for k, v in bT.items():
    if k not in nT:
        print(f'{k}: REMOVED (baseline rows: {v.count(chr(92)*2)})')
        continue
    cells = lambda s: [c.strip() for r in s.split('\\\\') for c in r.split('&')]
    same_nums = Counter(num(v)) == Counter(num(nT[k]))
    changed = [c for c in cells(v) if c not in cells(nT[k])]
    print(f'{k}: numbers identical={same_nums}; changed text cells={len(changed)}')
    for c in changed:
        print('    baseline cell:', re.sub(r'\s+', ' ', c)[:110])
    if not same_nums:
        fail.append(f'numbers changed in {k}')
for k in nT:
    if k not in bT:
        fail.append('new table ' + k)

# 4. Distinct numbers in the body (outside tables).
section('Numbers in body text')
def strip_tables(s):
    return re.sub(r'\\begin\{tabular\}.*?\\end\{tabular\}', '', s, flags=re.S)
def nums(s):
    s = re.sub(r'\\(?:ref|label|cite|eqref|includegraphics|setcounter|Needspace|url)(\[[^]]*\])?\{[^}]*\}', '', s)
    s = re.sub(r'\{[0-9.]+(?:\\textwidth|\\columnwidth|\\textheight|mm|pt|cm|em|ex|in)\}', '', s)
    s = re.sub(r'(?:width|height|sep|length|x|y)=[0-9.]+', '', s)
    s = re.sub(r'at \([^)]*\)|\([0-9.,\- ]+\)', ' ', s)
    s = re.sub(r'[0-9.]+(?:mm|pt|cm|em|ex)\b', '', s)
    return Counter(x.replace('{,}', ',') for x in re.findall(r'\d+(?:\{,\}\d+)*(?:\.\d+)?', s))
bn, nn = nums(strip_tables(body(B))), nums(strip_tables(body(N)))
lost = sorted(set(bn) - set(nn), key=lambda x: float(x.replace(',', '')))
new = sorted(set(nn) - set(bn), key=lambda x: float(x.replace(',', '')))
fewer = sorted((x for x in bn if x in nn and nn[x] < bn[x]), key=lambda x: float(x.replace(',', '')))
print('distinct numbers: baseline', len(bn), 'revised', len(nn))
print('numbers no longer in body text:', lost)
print('numbers new in body text:', new)
print('numbers mentioned fewer times (still present):', fewer)
tab_nums = set(x.replace('{,}', ',') for v in nT.values() for x in num(v))
for x in lost:
    if x not in tab_nums:
        fail.append('number lost from text and tables: ' + x)

# 5. Figures.
section('Figures')
inc = lambda s: sorted(re.findall(r'\\includegraphics(?:\[[^]]*\])?\{([^}]*\.pdf)\}', body(s)))
tikz = lambda s: re.findall(r'\\begin\{tikzpicture\}.*?\\end\{tikzpicture\}', body(s), re.S)
# Documented edits inside TikZ figures.
# Figure 1, wording (reader test: "has seen" relates events only).
# Figure 6 (reader round 4, S3): the dashed "epoch of G1" region enclosed G1,
# which is not in G1's epoch; it now encloses W1 only, with its label moved to
# the region's left edge. Writes W4 and W5 are renumbered W3 and W4 (no W3 existed).
TIKZ_EDITS = [
    ('The operator revokes without having seen the update.', 'The operator revokes before the update reaches it.'),
    ('A second administrator re-grants without having seen the revocation.', 'A second administrator re-grants before the revocation reaches it.'),
    ('decides from the events it has seen.\\\\ Each decision is locally reasonable, but they disagree.',
     'decides from the events it holds.\\\\ Each decision is locally reasonable, but controllers can disagree.'),
    ('\\node[evW] (W4) at (3,1.2) {W4};', '\\node[evW] (W3) at (3,1.2) {W3};'),
    ('\\node[evW] (W5) at (4,0) {W5};', '\\node[evW] (W4) at (4,0) {W4};'),
    ('W5/G3, W2/G1, G2/W1, W4/G2}', 'W4/G3, W2/G1, G2/W1, W3/G2}'),
    ('\\node[fit=(G1)(W1), fill=diaggrant!7', '\\node[fit=(W1), fill=diaggrant!7'),
    ('\\node[evnote, text=diaggrant, anchor=south] at (ep.north) {epoch of G1};',
     '\\node[evnote, text=diaggrant, anchor=south west] at (ep.north west) {epoch of G1};'),
    ('\\node[nov, above=0.4mm of W4] {skip};', '\\node[nov, above=0.4mm of W3] {skip};'),
    ('\\node[okv, below=0.4mm of W5] {apply};', '\\node[okv, below=0.4mm of W4] {apply};'),
]
def tikz_base(s):
    out = []
    for t in tikz(s):
        for a, b in TIKZ_EDITS:
            t = t.replace(a, b)
        out.append(t)
    return out
# Figure 5 (author request 2026-11-27): the composite PDF is replaced by one new TikZ
# picture (tools/fig5_trustview.tex, marked by its tvstep style); the four-step prose
# it replaces is checked below by the REQ qualifications, now in Appendix A.1.
FIG5_PDF = 'vc-validation-trustview-composite.pdf'
inc_base = [f for f in inc(B) if f != FIG5_PDF]
fig5_new = [t for t in tikz(N) if 'tvstep/.style' in t]
tikz_rest = [t for t in tikz(N) if 'tvstep/.style' not in t]
print('included figure files (names; contents are checked by tools/finalize.sh) identical except the removed Figure 5 composite:',
      inc_base == inc(N), FIG5_PDF in inc(B), inc(N))
print('TikZ pictures identical after the documented Figure 1 and Figure 6 edits:', tikz_base(B) == tikz_rest, len(tikz_rest))
print('new Figure 5 TikZ pictures:', len(fig5_new))
nfig = lambda s: len(re.findall(r'\\begin\{figure\*?\}', s))
print('figure environments: baseline', nfig(B), 'revised', nfig(N))
if inc_base != inc(N) or FIG5_PDF not in inc(B) or len(fig5_new) != 1 or tikz_base(B) != tikz_rest or nfig(B) != nfig(N):
    fail.append('figures changed')

# 6. Citations, fill-in fields, labels.
section('Citations, author-fill fields, labels')
cites = lambda s: set(k.strip() for g in re.findall(r'\\cite\{([^}]*)\}', s) for k in g.split(','))
print('citation keys: baseline', len(cites(B)), 'revised', len(cites(N)),
      'dropped', sorted(cites(B) - cites(N)), 'added', sorted(cites(N) - cites(B)))
if cites(B) - cites(N):
    fail.append('citations dropped')
fill = lambda s: Counter(re.findall(r'\\fillin\{((?:[^{}]|\{[^{}]*\})*)\}', s))
print('fill-in fields kept:', not (fill(B) - fill(N)), '; added:', list((fill(N) - fill(B)).keys()))
if fill(B) - fill(N):
    fail.append('author fill-in field removed')
labels = Counter(re.findall(r'\\label\{([^}]*)\}', N))
refs = set(re.findall(r'\\(?:ref|cref|Cref)\{([^}]*)\}', N))
print('duplicate labels:', [k for k, v in labels.items() if v > 1])
print('undefined refs:', sorted(refs - set(labels)))
print('refs prefixed with "Appendix~":', len(re.findall(r'Appendix~\\ref', N)))
if [k for k, v in labels.items() if v > 1] or refs - set(labels):
    fail.append('label/reference problem')

# 7. Required statements (one regex per qualification).
section('Required qualifications in the revised text')
REQ = {
    'rule: grant must be a causal ancestor': r'\$w\$ has seen \$g\$',
    'rule: every overriding REVOKE has seen the write': r'every accepted REVOKE that overrides \$g\$ has seen \$w\$',
    'override: subject, role, intersecting scope, not seen': r'overrides\}? every grant of subject \$s\$ with role \$\\rho\$ whose credential scope intersects \$T\$, unless the grant has seen the REVOKE',
    'override: across issuers, whole scope': r'across issuers and for the whole scope of the grant',
    'has seen: not wall clock / delivery / knowledge; omission': r'not a statement about wall-clock time, delivery order, or what the author knew.*?leave out events',
    'alternative grant can still authorize': r'still applies if another grant for its author covers it',
    'future-dated concurrent re-grant does not restore': r'even if G2 carries a later timestamp',
    'epoch not a replay interval': r'not a stretch of the replay order',
    'timestamp independence: TrustView AND window': r'resulting TrustView stays the same and no write.s timestamp moves across the boundary of a credential window',
    # Reader round 10: 'validity window' became 'credential window' (validity excludes the window).
    'credential windows use author timestamps (abstract, conclusion)': r'Credential windows still rely on author timestamps;.*?Credential windows still rely on author timestamps,',
    'expiry residual risk (credential windows, both ends; round 2)': r'\\textit\{Credential windows\} rely on author timestamps, so a subject can stamp a write made after expiry',
    'where timestamps matter, stated once': r'In sum, timestamps affect decisions in only two ways',
    'provenance: two results from earlier versions': r'except two results from earlier prototype versions',
    'benchmark ratio caveat in table caption': r'Ratio: with checks / DATA-only; replay with checks skips 7 of every 16 writes by design, so the ratio does not isolate the cost of the checks',
    'configured keys trusted': r'Trusted control and issuer keys',
    'no Byzantine guarantees for configured keys': r'no Byzantine guarantees for configured keys',
    'final snapshot TrustView': r'one final snapshot of the event set',
    'highest complete version': r'highest complete version',
    'key selected at nbf': r'active at the credential.s \$\\mathrm\{nbf\}\$ time',
    'missing status = not revoked': r'If an issuer has no complete version of a list, or a credential.s index lies beyond the chunks of the highest complete version, the credential counts as not revoked',
    'incomplete newer version does not count': r'a newer version counts only once all its chunks have arrived',
    'first accepted IssuerKey wins': r'the first accepted IssuerKey event wins',
    'enforced default; legacy explicit trigger': r'Omitting the mode selects enforced mode.*?even a rejected one changes decisions in legacy mode',
    'full replay; checkpoints for reads': r'saves checkpoints only for reading the state',
    'audit: pinned prefix only': r'records after it are not protected',
    'audit: chain does not show correctness': r'The chain alone does not show that a decision was correct',
    'run statuses': r'\\emph\{verified\}.*?\\emph\{stale\}.*?\\emph\{incomplete\}.*?\\emph\{mismatch\}',
    'earlier evidence not reconstructable': r'does not prove correctness for the evidence held at that time',
    'offline decisions provisional': r'offline decisions are provisional',
    'physical effects not undone': r'replay cannot undo physical effects',
    'eventual delivery': r'Partitions are finite, and every well-formed event eventually reaches every correct replica',
    'no confidentiality claim': r'makes no confidentiality claim',
    'skipped writes confound ratios': r'does not isolate the cost of the checks, because replay with checks also skips CRDT application for 43.75',
    'audit cost not attributed': r'which we did not time separately',
    'audit cost in this configuration': r'In this configuration, audited replay therefore took about 0\.84',
    'single host': r'one x86\\_64 laptop',
    'synthetic workloads': r'All workloads are synthetic',
    'simulated transport': r'simulates transport in one process',
    'no cross-system benchmark': r'compares systems from their primary sources, without benchmarks',
    'order-based variant is a control only': r'serves only as an experimental control.*?we do not use it to represent ECAC or any other system',
    '500-history accounting': r'9\{,\}069 DATA decisions \(1\{,\}173 applied\).*?482 of the 500 histories; summed over the two reassignments, 1\{,\}889 decisions changed',
    'prevented = goal not reached after reconciliation': r'not reached once the replicas have reconciled',
}
for name, rx in REQ.items():
    ok = re.search(rx, N, re.S) is not None
    print(('  ok  ' if ok else '  MISSING  ') + name)
    if not ok:
        fail.append('qualification missing: ' + name)

section('Result')
print('PASS' if not fail else 'FAIL')
for f in fail:
    print('  -', f)
sys.exit(1 if fail else 0)
