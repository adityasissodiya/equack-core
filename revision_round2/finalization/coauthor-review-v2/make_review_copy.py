"""Build the CO-AUTHOR REVIEW copy (v2) of the EQuack manuscript (not for submission).

usage: python3 -I make_review_copy.py <canonical_manuscript_dir> <new_output_dir>

v2 (2026-11-23) starts from the canonical manuscript after the diagram
restoration (D-008, patch 06). Changes from v1 (finalization/coauthor-review/):
  - pins equack.tex 0ea7e3be... instead of 539ebf8a...;
  - no D-003 A cut: D-003 A was withdrawn (D-008), all eight figures stay;
    the tuple \\allowbreak fix is already in the canonical text;
  - the banner names D-008; the diagrams copied are exactly the ones the
    text includes (checked), and there is no removed_by_D003/ folder.
The proposal markup (R1, P1-P8, K1) and the D-002/D-007 slots are unchanged.

Reads the canonical equack.tex/equack.bib (never modifies them) and writes a
review tree to <new_output_dir> (must not exist):
  - shows every pending proposal (R1, P1-P8, K1) as marked text;
  - inserts declaration frames with [TO FILL] slots (D-002) and a Methods
    AI-use slot; a [TO FILL] tag/commit slot in the code footnote (D-007).
Every replacement must match exactly once, otherwise the script aborts.
"""
import hashlib, pathlib, re, shutil, sys

src = pathlib.Path(sys.argv[1]); out = pathlib.Path(sys.argv[2])
EXPECT_TEX = '0ea7e3be9f835bbc6051d549e1c94b95bcd8a0d6b463a3359c80ea4be72295f4'
EXPECT_BIB = 'aa10859191283e5afac2c09a950f70fd7b6afa9aba45bcff7796c662af760596'
tex_b = (src / 'equack.tex').read_bytes(); bib_b = (src / 'equack.bib').read_bytes()
for name, data, exp in (('equack.tex', tex_b, EXPECT_TEX), ('equack.bib', bib_b, EXPECT_BIB)):
    if hashlib.sha256(data).hexdigest() != exp:
        sys.exit(f'ABORT: {name} is not the canonical round-2 version')
tex = tex_b.decode('utf-8'); bib = bib_b.decode('utf-8')

def rep(s, old, new, name):
    n = s.count(old)
    if n != 1:
        sys.exit(f'ABORT {name}: expected 1 match, found {n}')
    return s.replace(old, new)

# ---- review markup macros -------------------------------------------------
MACROS = r'''% ================= CO-AUTHOR REVIEW MARKUP (remove before submission) =================
% Set \reviewmarkupfalse to preview the text with every proposal accepted
% ([TO FILL] slots stay visible until the authors supply the facts).
\usepackage[normalem]{ulem}
\newif\ifreviewmarkup
\reviewmarkuptrue
\definecolor{revadd}{HTML}{1D4ED8}  % blue: proposed new text
\definecolor{revdel}{HTML}{B91C1C}  % red, struck: proposed deletion
\definecolor{revfill}{HTML}{C2410C} % orange: facts the authors must supply
\newcommand{\revtag}[1]{\textsuperscript{\sffamily\bfseries[#1]}}
\ifreviewmarkup
  \newcommand{\propadd}[2]{\leavevmode{\color{revadd}\revtag{#1}#2}}
  \newcommand{\proprep}[3]{{\color{revdel}\revtag{#1}\sout{#2}}\ {\color{revadd}#3}}
\else
  \newcommand{\propadd}[2]{#2}
  \newcommand{\proprep}[3]{#3}
\fi
\newcommand{\fillin}[1]{{\color{revfill}\bfseries[TO FILL: #1]}}
% =====================================================================================
'''
tex = rep(tex, '\\begin{document}\n', MACROS + '\\begin{document}\n', 'macros')

BANNER = r'''\ifreviewmarkup
\noindent\fcolorbox{revfill}{yellow!10}{\parbox{\dimexpr\columnwidth-2\fboxsep-2\fboxrule\relax}{\footnotesize
\textbf{CO-AUTHOR REVIEW COPY, v2 (2026-11-23). Not for submission.}
{\color{revadd}Blue text with a [tag]} is proposed new text;
{\color{revdel}\sout{red struck text}} is proposed for deletion;
{\color{revfill}\textbf{[TO FILL]}} marks facts that the authors must supply.
New since v1: two removed diagrams are back (Figures 3 and 5), all other
figures stay, and text that the figures show was removed (decision D-008).
See README\_REVIEW.md and notes/diagram\_restoration.md.}}
\par\medskip
\fi
'''
tex = rep(tex, '\\end{frontmatter}\n', '\\end{frontmatter}\n' + BANNER, 'banner')

# ---- D-003 A: withdrawn on 2026-11-23 (D-008); no figure is removed ---------
# The canonical text already has the \allowbreak fix in the implementation tuple.
if tex.count('\\allowbreak\\mathrm{logical},\\allowbreak\\mathrm{node\\_id},\\allowbreak\\mathsf{op\\_id}') != 1:
    sys.exit('ABORT: tuple \\allowbreak fix not found in the canonical text')

# ---- R1 (proposed): recent preprints --------------------------------------
R1 = ('{\\emergencystretch=1.5em\\relax % layout only: GUARDTs~\\cite cannot break' + '\n' + '\\propadd{R1}{Two recent preprints also assume Byzantine participants and give revocations precedence over '
      'concurrent writes. GUARDTs~\\cite{kuessner2026guardts} embed capabilities in replicated data types and prove '
      'confidentiality, integrity, and availability; Jacob, Stuber, and Hartenstein~\\cite{jacob2026verification} '
      'verify simplified capability-based group semantics with Verus. Neither source describes externally issued '
      'credentials, status lists, or audit records of decisions.}\\par}\n\n')
tex = rep(tex, '\\equack{} differs in its authority evidence.', R1 + '\\equack{} differs in its authority evidence.', 'r1')

# ---- precision edits (proposed) -------------------------------------------
P = [
 ('P1', 'A persistent audit record cost about 0.77\\,ms.',
        '\\proprep{P1}{A persistent audit record cost about 0.77\\,ms.}{Persistent auditing added about 0.77\\,ms of replay time per record.}'),
 ('P7', ', because skipped writes offset the credential and epoch work.',
        '\\proprep{P7}{, because skipped writes offset the credential and epoch work.}{; it skipped 43.75\\% of the writes, so this ratio does not isolate the cost of the gate.}'),
 ('P5', 'The code shows that the large difference on the DAG8 shape comes from CRDT work, not from authorization: for concurrent writes to one register field, the prototype runs an unmemoized ancestor search over the causal past. The DATA-only variant has four concurrent writers on that field and the enforced variant two. This superlinear cost is a limitation of the prototype.',
        '\\proprep{P5}{The code shows that the large difference on the DAG8 shape comes from CRDT work, not from authorization: for concurrent writes to one register field, the prototype runs an unmemoized ancestor search over the causal past. The DATA-only variant has four concurrent writers on that field and the enforced variant two. This superlinear cost is a limitation of the prototype.}'
        '{The large difference on the DAG8 shape is consistent with CRDT work rather than authorization: for concurrent writes to one register field, the prototype runs an unmemoized ancestor search over the causal past, and the DATA-only variant has four concurrent writers on that field and the enforced variant two. We did not profile the runs to isolate this cost. This superlinear growth is a limitation of the prototype.}'),
 ('P2', 'which is about 0.77\\,ms and 422 bytes per record. The per-record disk synchronization, not replay, dominates this cost.',
        '\\proprep{P2}{which is about 0.77\\,ms and 422 bytes per record. The per-record disk synchronization, not replay, dominates this cost.}{so auditing added about 0.77\\,ms and 422 bytes per record. This time includes signing and synchronizing each record and rewriting the index; we did not time these steps separately.}'),
 ('P6', 'Concurrent writes to one field add a superlinear CRDT cost (E12)',
        '\\proprep{P6}{Concurrent writes to one field add a superlinear CRDT cost (E12)}{On the DAG8 shape, replay time grew superlinearly with history size, consistent with the CRDT ancestor search for concurrent writes to one field (E12)}'),
 ('P8', 'Enforced replay of chain histories stayed within 3\\% of replay without authorization,',
        'Enforced replay of chain histories\\propadd{P8}{, which skipped 43.75\\% of the writes,} stayed within 3\\% of replay without authorization,'),
 ('P3', 'cost about 0.77\\,ms per record.',
        '\\proprep{P3}{cost about 0.77\\,ms per record.}{added about 0.77\\,ms of replay time per record.}'),
 ('P4', 'and concurrent operations that sort before a revocation remain.',
        'and \\proprep{P4}{concurrent operations that sort before a revocation remain.}{a concurrent operation that sorts before a revocation is unaffected by its epoch closure.}'),
]
for name, old, new in P:
    tex = rep(tex, old, new, name)

# ---- D-002 / D-007 slots ----------------------------------------------------
tex = rep(tex, 'RemaNet under grant agreement 101138627.}',
               'RemaNet under grant agreement 101138627.\\propadd{D-002}{ \\fillin{funding confirmed? sponsors\' role, or ``none\'\'}}}', 'funding')
tex = rep(tex, '\\footnote{Source code: \\url{https://github.com/adityasissodiya/equack-core}.}',
               '\\footnote{Source code: \\url{https://github.com/adityasissodiya/equack-core}\\propadd{D-007}{, tag \\fillin{tag}, commit \\fillin{hash}}.}', 'code-footnote')
tex = rep(tex, 'which applied the legacy rule automatically to these DATA-only logs.',
               'which applied the legacy rule automatically to these DATA-only logs. \\propadd{AI-M}{\\fillin{which parts} of the prototype code, tests and experiment scripts were written or modified with \\fillin{tool, developer, model/version}; \\fillin{how and by whom the changes were reviewed}.}', 'ai-methods')
DECL = r'''% ================= Declarations (CO-AUTHOR REVIEW: proposed frames; facts to be supplied) =================
\begingroup\emergencystretch=3em % review copy only: lets the long repository URL break without overflow
\section*{CRediT authorship contribution statement}
\propadd{D-002}{\textbf{Aditya Sissodiya:} \fillin{roles}. \textbf{Johan Kristiansson:} \fillin{roles}. \textbf{Eric Chiquito:} \fillin{roles}. \textbf{Ulf Bodin:} \fillin{roles}.}

\section*{Declaration of competing interest}
\propadd{D-002}{The authors declare that they have no known competing financial interests or personal relationships that could have appeared to influence the work reported in this paper.} \fillin{each author: confirm ``none'', or state the interest instead}

\section*{Data availability}
\propadd{D-002}{The source code, test fixtures, measurement scripts and raw results are available at \url{https://github.com/adityasissodiya/equack-core}, tag \fillin{tag} (commit \fillin{full hash}).} \fillin{licence and any restrictions; optional archive DOI}

\section*{Declaration of generative AI and AI-assisted technologies in the manuscript preparation process}
\propadd{D-002}{During the preparation of this work the authors used \fillin{tool, developer, model/version} in order to \fillin{purposes}. After using this tool/service, the authors reviewed and edited the content as needed and take full responsibility for the content of the published article.}
\par\endgroup

'''
tex = rep(tex, '% ========================== References ==========================\n',
               DECL + '% ========================== References ==========================\n', 'declarations')

# ---- bibliography: K1 (proposed) and the two R1 entries ---------------------
bib = rep(bib, 'note         = {Pre-alpha. Accessed: 2026-11-20}',
               'note         = {\\proprep{K1}{Pre-alpha. Accessed: 2026-11-20}{Pre-alpha code: \\url{https://github.com/inkandswitch/keyhive}. Accessed: 2026-11-22}}', 'k1')
bib = bib.rstrip('\n') + '\n\n' + r'''@misc{kuessner2026guardts,
  author       = {Kuessner, Christian and Mogk, Ragnar and Haas, Julian and Bieniusa, Annette and Mezini, Mira},
  title        = {{GUARDTs}: Decentralized Access Control for Replicated Data Types},
  howpublished = {arXiv:2611.08083v1 [cs.PL], \url{https://arxiv.org/abs/2611.08083}},
  year         = {2026},
  note         = {Preprint. Accessed: 2026-11-22. \propadd{R1}{}}
}

@misc{jacob2026verification,
  author       = {Jacob, Florian and Stuber, Johanna and Hartenstein, Hannes},
  title        = {Towards System-Oriented Formal Verification of Local-First Access Control},
  howpublished = {arXiv:2604.23560v1 [cs.DC], \url{https://arxiv.org/abs/2604.23560}},
  year         = {2026},
  note         = {Preprint. Accessed: 2026-11-22. \propadd{R1}{}}
}
'''

# ---- write the review tree ---------------------------------------------------
if out.exists(): sys.exit(f'ABORT: {out} exists')
(out / 'diagrams').mkdir(parents=True); (out / 'photographs').mkdir()
(out / 'equack.tex').write_text(tex, encoding='utf-8'); (out / 'equack.bib').write_text(bib, encoding='utf-8')
used = ['offline-enforecemnt-composite.pdf', 'graphical-abstract.drawio.pdf',
        'userFacingJourney-composite.pdf', 'dag-set-union.drawio.pdf', 'gossip-sync.drawio.pdf',
        'permission-epoch.drawio.pdf', 'vc-validation-trustview-composite.pdf',
        'topo-linearization.drawio.pdf']
# The copied set must be exactly the set that the (uncommented) text includes.
body = '\n'.join(re.sub(r'(?<!\\)%.*', '', l) for l in tex.splitlines())
included = set(re.findall(r'\\includegraphics(?:\[[^\]]*\])?\{diagrams/([^}]+)\}', body))
if included != set(used):
    sys.exit(f'ABORT: diagram list mismatch: text includes {sorted(included)}')
for f in used: shutil.copy2(src / 'diagrams' / f, out / 'diagrams' / f)
for f in ['aditya-bio.jpg', 'johan-bio.png', 'eric-bio.jpg', 'ulf-bio.jpg']:
    shutil.copy2(src / 'photographs' / f, out / 'photographs' / f)
print('review tree written:', out)
