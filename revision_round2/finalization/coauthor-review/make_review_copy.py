"""Build the CO-AUTHOR REVIEW copy of the EQuack manuscript (not for submission).

usage: python3 -I make_review_copy.py <canonical_manuscript_dir> <new_output_dir>

Reads the canonical equack.tex/equack.bib (never modifies them) and writes a
review tree to <new_output_dir> (must not exist):
  - applies the approved D-003 A cut (Figures 3 and 6) and its layout fix;
  - shows every pending proposal (R1, P1-P8, K1) as marked text;
  - inserts declaration frames with [TO FILL] slots (D-002) and a Methods
    AI-use slot; a [TO FILL] tag/commit slot in the code footnote (D-007).
Every replacement must match exactly once, otherwise the script aborts.
"""
import hashlib, pathlib, shutil, sys

src = pathlib.Path(sys.argv[1]); out = pathlib.Path(sys.argv[2])
EXPECT_TEX = '539ebf8a52dbd4051e05a5ffe0761e432a988ec892e1273449c3c2859bd51a37'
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
\textbf{CO-AUTHOR REVIEW COPY (2026-11-22). Not for submission.}
{\color{revadd}Blue text with a [tag]} is proposed new text;
{\color{revdel}\sout{red struck text}} is proposed for deletion;
{\color{revfill}\textbf{[TO FILL]}} marks facts that the authors must supply.
Figures 3 and 6 of the previous version were removed (decision D-003).
See README\_REVIEW.md for the decisions requested.}}
\par\medskip
\fi
'''
tex = rep(tex, '\\end{frontmatter}\n', '\\end{frontmatter}\n' + BANNER, 'banner')

# ---- D-003 A (approved): remove Figures 3 and 6 and their references ------
tex = rep(tex, 'commutative, associative, and idempotent (Figure~\\ref{fig:dag-setunion}).',
               'commutative, associative, and idempotent.', 'd3-ref3')
fig3 = ('\\begin{figure}[!htb]\n\\centering\n\\includegraphics[width=0.72\\columnwidth]{diagrams/dag-set-union.drawio.pdf}\n')
i = tex.find(fig3); j = tex.find('\\label{fig:dag-setunion}\n\\end{figure}\n\n', i)
if tex.count(fig3) != 1 or j < 0: sys.exit('ABORT d3-fig3')
tex = tex[:i] + tex[j + len('\\label{fig:dag-setunion}\n\\end{figure}\n\n'):]
tex = rep(tex, ' Figure~\\ref{fig:dag-linearization} illustrates this tie-break for two concurrent children of a shared parent.', '', 'd3-ref6')
fig6 = ('\n\n\n\\begin{figure*}[!htbp]\n\\centering\n\\includegraphics[width=0.62\\textwidth]{diagrams/topo-linearization.drawio.pdf}\n')
i = tex.find(fig6); end6 = '\\label{fig:dag-linearization}\n\\end{figure*}\n\n\n'; j = tex.find(end6, i)
if tex.count(fig6) != 1 or j < 0: sys.exit('ABORT d3-fig6')
tex = tex[:i] + '\n\n' + tex[j + len(end6):]
# layout fix exposed by the re-flow (no wording change)
tex = rep(tex, '$(\\mathrm{physical\\_ms},\\mathrm{logical},\\mathrm{node\\_id},\\mathsf{op\\_id})$',
               '$(\\mathrm{physical\\_ms},\\allowbreak\\mathrm{logical},\\allowbreak\\mathrm{node\\_id},\\allowbreak\\mathsf{op\\_id})$', 'd3-tuple')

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
(out / 'diagrams').mkdir(parents=True); (out / 'photographs').mkdir(); (out / 'removed_by_D003').mkdir()
(out / 'equack.tex').write_text(tex, encoding='utf-8'); (out / 'equack.bib').write_text(bib, encoding='utf-8')
used = ['offline-enforecemnt-composite.pdf', 'graphical-abstract.drawio.pdf',
        'vc-validation-trustview-composite.pdf', 'permission-epoch.drawio.pdf']
for f in used: shutil.copy2(src / 'diagrams' / f, out / 'diagrams' / f)
for f in ['dag-set-union.drawio.pdf', 'topo-linearization.drawio.pdf']:
    shutil.copy2(src / 'diagrams' / f, out / 'removed_by_D003' / f)
for f in ['aditya-bio.jpg', 'johan-bio.png', 'eric-bio.jpg', 'ulf-bio.jpg']:
    shutil.copy2(src / 'photographs' / f, out / 'photographs' / f)
print('review tree written:', out)
