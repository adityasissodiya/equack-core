#!/usr/bin/env python3
"""Migrate the EQuack manuscript from IEEEtran to elsarticle (FGCS working spec).

Input : revision/fgcs-format/pre-format/manuscript/equack.tex  (pre-format snapshot)
Output: EQuack__Eventually_Consistent_Access_Control_through_Deterministic_Replay/equack.tex

Formatting only. Every edit below is an exact replacement that must match the
expected number of times; the script stops otherwise. Body text, equations,
tables, captions, labels, citations and biography prose are copied unchanged.
The corrected figure composites (diagrams/*-composite.tex) must be built first.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
SRC = ROOT / "revision/fgcs-format/pre-format/manuscript/equack.tex"
DST = ROOT / "EQuack__Eventually_Consistent_Access_Control_through_Deterministic_Replay/equack.tex"

s = SRC.read_text(encoding="utf-8")


def rep(old, new, count=1):
    global s
    n = s.count(old)
    if n != count:
        sys.exit(f"expected {count} match(es), found {n}: {old[:90]!r}")
    s = s.replace(old, new)


# 1. Class: the working specification of the FGCS editorial office.
rep(r"\documentclass[letterpaper,journal]{IEEEtran}",
    r"\documentclass[5p,times]{elsarticle}")

# 2. Citations: elsarticle loads natbib (numerical). The cite package conflicts
#    with natbib; sort&compress keeps its sorted, compressed numeric citations.
rep("\\usepackage{cite}\n",
    "% elsarticle loads natbib with numerical citations; sort&compress keeps the\n"
    "% sorted, compressed citations of the former cite package.\n"
    "\\biboptions{sort&compress}\n")

# 3. The overlay colours move into the standalone composites (step 7).
rep("""% Fill colours of the draw.io diagrams. Used by the text corrections that are
% overlaid on three diagrams (the draw.io sources are not in the repository).
\\definecolor{dioRed}{HTML}{F8CECC}
\\definecolor{dioGreen}{HTML}{D5E8D4}
\\definecolor{dioOrange}{HTML}{FFE6CC}
\\definecolor{dioGray}{HTML}{F5F5F5}
""",
"""% The text corrections overlaid on three draw.io diagrams are compiled into
% standalone composites (diagrams/*-composite.tex and .pdf), which also define
% the fill colours. The draw.io sources are not in the repository.
""")

# 4. Author biographies: IEEEbiography is IEEEtran-only. This macro keeps the
#    same photo options and wraps the unchanged text around the photo.
rep("\\newcolumntype{L}[1]{>{\\raggedright\\arraybackslash}p{#1}}\n",
    "\\newcolumntype{L}[1]{>{\\raggedright\\arraybackslash}p{#1}}\n"
    r"""
% ========================== Author biographies ==========================
% Replaces IEEEtran's IEEEbiography environment: photo at the left (same
% includegraphics options as before), name in bold, text in \footnotesize as
% in IEEEbiography, wrapped around the photo. If the photo and the first lines
% do not fit in the current column, the biography starts in the next column.
\newlength{\biophotowd}\setlength{\biophotowd}{1in}
\newlength{\biophotoht}\setlength{\biophotoht}{1.25in}
\newlength{\biohang}\setlength{\biohang}{\dimexpr\biophotowd+0.12in\relax}
\newcommand{\authorbio}[3]{% #1 photo file, #2 name, #3 biography text
  \par\bigskip
  \begingroup\footnotesize
  \begingroup\dimen0=\pagegoal\advance\dimen0 by -\pagetotal
    \ifdim\dimen0<\dimexpr\biophotoht+3\baselineskip\relax
      \ifdim\dimen0>0pt\vfil\fi\penalty-10000\fi
  \endgroup
  \noindent\hangindent=\biohang
  \hangafter=-\numexpr\biophotoht/\baselineskip+1\relax
  \llap{\makebox[\biohang][l]{\raisebox{\dimexpr\ht\strutbox-\height\relax}[0pt][0pt]{%
    \includegraphics[width=\biophotowd,height=\biophotoht,clip,keepaspectratio]{#1}}}}%
  \textbf{#2} #3\par
  \endgroup}
""")

# 5. Journal metadata (class mechanism) and the elsarticle frontmatter.
m = re.search(r"% =+ Title & Authors =+\n\\begin\{document\}\n(.*?)\\end\{IEEEkeywords\}\n", s, re.S)
if not m:
    sys.exit("title block not found")
block = m.group(1)
title = re.search(r"\\title\{(.*?)\}\n", block).group(1)
abstract = re.search(r"\\begin\{abstract\}\n(.*?)\n\\end\{abstract\}", block, re.S).group(1)
kw_text = re.search(r"\\begin\{IEEEkeywords\}\n(.*?)\n?$", block, re.S).group(1).strip()
keywords = [k.strip() for k in kw_text.split(",")]
if len(keywords) != 10:
    sys.exit(f"expected 10 keywords, found {len(keywords)}")
thanks = re.findall(r"\\thanks\{(.*?)\}\n", block)
if len(thanks) != 3:
    sys.exit("expected 3 \\thanks notes")
affil_note, corr_note, funding = thanks
# Facts that the frontmatter below must carry (checked, not rewritten).
for fact in ("johan.kristiansson@ltu.se", "eric.chiquito@ltu.se", "ulf.bodin@ltu.se",
             "Cyber-Physical Systems research subject, Embedded Intelligent Systems LAB, "
             "Department of Computer Science, Electrical and Space Engineering, "
             "Luleå University of Technology, SE-971 87 Luleå, Sweden"):
    if fact not in affil_note:
        sys.exit(f"affiliation note changed: {fact}")
if "Corresponding author: Aditya Sissodiya (e-mail: aditya.sissodiya@ltu.se)." != corr_note:
    sys.exit("corresponding-author note changed")
if "\\maketitle" not in block or "Aditya Sissodiya, Johan Kristiansson, Eric Chiquito and Ulf Bodin" not in block:
    sys.exit("author line changed")

front = (
    "% ========================== Title & Authors ==========================\n"
    "\\journal{Future Generation Computer Systems}\n\n"
    "\\begin{document}\n"
    "\\begin{frontmatter}\n"
    f"\\title{{{title}\\tnoteref{{funding}}}}\n"
    "% Funding note: same text as the former IEEE author footnote.\n"
    f"\\tnotetext[funding]{{{funding}}}\n\n"
    "% Author order, names, e-mail addresses, affiliation and corresponding author\n"
    "% as in the former IEEE author footnotes. The label links each author to the\n"
    "% affiliation, so the affiliation mark has a matching mark at every author.\n"
    "\\author[ltu]{Aditya Sissodiya\\corref{cor1}}\n"
    "\\ead{aditya.sissodiya@ltu.se}\n"
    "\\author[ltu]{Johan Kristiansson}\n"
    "\\ead{johan.kristiansson@ltu.se}\n"
    "\\author[ltu]{Eric Chiquito}\n"
    "\\ead{eric.chiquito@ltu.se}\n"
    "\\author[ltu]{Ulf Bodin}\n"
    "\\ead{ulf.bodin@ltu.se}\n"
    "\\cortext[cor1]{Corresponding author.}\n"
    "\\affiliation[ltu]{organization={Cyber-Physical Systems research subject, Embedded Intelligent Systems LAB, "
    "Department of Computer Science, Electrical and Space Engineering, Luleå University of Technology},\n"
    "            addressline={SE-971 87 Luleå},\n"
    "            country={Sweden}}\n\n"
    "\\begin{abstract}\n"
    f"{abstract}\n"
    "\\end{abstract}\n\n"
    "\\begin{keyword}\n"
    + " \\sep\n".join(keywords) + "\n"
    "\\end{keyword}\n"
    "\\end{frontmatter}\n"
)
s = s[:m.start()] + front + s[m.end():]

# 5b. elsarticle copies \title and \author into the PDF title and author fields
#     (hyperref). The footnote marks have no text form there; drop them.
rep("\\journal{Future Generation Computer Systems}\n",
    "\\journal{Future Generation Computer Systems}\n"
    "% elsarticle copies \\title and \\author into the PDF title and author fields;\n"
    "% the footnote marks have no text form there.\n"
    "\\pdfstringdefDisableCommands{\\def\\tnoteref#1{}\\def\\corref#1{}}\n")

# 6. Bibliography style: Elsevier numerical style.
rep(r"\bibliographystyle{IEEEtran}", r"\bibliographystyle{elsarticle-num}")

# 7. Corrected figure composites: the image and its overlay are one vector PDF,
#    scaled to the same width as before.
pat = re.compile(r"([ \t]*)\\resizebox\{([^}]*)\}\{!\}\{%\n\s*\\begin\{tikzpicture\}\[x=1bp,y=-1bp\]\n"
                 r"\s*\\node\[anchor=north west,inner sep=0pt\] at \(0,0\) "
                 r"\{\\includegraphics\{diagrams/([A-Za-z-]+)\.drawio\.pdf\}\};\n.*?\\end\{tikzpicture\}\}",
                 re.S)
found = pat.findall(s)
if len(found) != 3:
    sys.exit(f"expected 3 overlay composites, found {len(found)}")
for _indent, width, base in found:
    if not (ROOT / f"EQuack__Eventually_Consistent_Access_Control_through_Deterministic_Replay/diagrams/{base}-composite.pdf").exists():
        sys.exit(f"build diagrams/{base}-composite.tex first")
s = pat.sub(lambda mm: (f"{mm.group(1)}% Corrected composite (draw.io export + TeX text overlay): "
                        f"diagrams/{mm.group(3)}-composite.tex\n"
                        f"{mm.group(1)}\\includegraphics[width={mm.group(2)}]{{diagrams/{mm.group(3)}-composite.pdf}}"), s)

# 7b. IEEEtran sets the body of every table float in \footnotesize; elsarticle
#     does not. Tables that relied on that default get an explicit \footnotesize.
tables = list(re.finditer(r"\\begin\{table\}\[!htbp\]\n\\centering\n(.*?)\\end\{table\}", s, re.S))
plain = [t for t in tables
         if not re.search(r"\\(tiny|scriptsize|footnotesize|small|normalsize)\b", t.group(1))]
if [re.search(r"\\label\{([^}]*)\}", t.group(1)).group(1) for t in plain] != [
        "tab:impl-mapping", "tab:e12-sync", "tab:e6-replay", "tab:e8-storage", "tab:e9-memory"]:
    sys.exit("unexpected set of tables without a font size")
for t in reversed(plain):
    at = t.start(1)
    s = s[:at] + "\\footnotesize % IEEEtran default size for table floats\n" + s[at:]

# 8. Biographies: same photos and text in the elsarticle-compatible macro.
bio = re.compile(r"\\begin\{IEEEbiography\}\[\{\\includegraphics\[width=1in,height=1\.25in,clip,keepaspectratio\]"
                 r"\{([^}]*)\}\}\]\{([^}]*)\}(.*?)\\end\{IEEEbiography\}", re.S)
bios = bio.findall(s)
if len(bios) != 4:
    sys.exit(f"expected 4 biographies, found {len(bios)}")
first = True


def bio_sub(mm):
    global first
    head = "\\section*{Author biographies}\n\n" if first else ""
    first = False
    return f"{head}\\authorbio{{{mm.group(1)}}}{{{mm.group(2)}}}{{{mm.group(3).strip()}}}"


s = bio.sub(bio_sub, s)

# 9. Line breaking. IEEEtran sets \sloppy for the whole document; elsarticle
#    does not, and five passages then run into the margin. Local fixes only:
#    break points after "::" in module paths, a description list whose labels
#    may break (enumitem style=unboxed), a zero-width space after the explicit
#    hyphen of "authorization-reconciliation" (so TeX may hyphenate the second
#    word), and sloppypar around one paragraph.
for ident in (r"\textit{core::policy}, credential parsing and verification in \textit{core::vc}, "
              r"and TrustView assembly in \textit{core::trustview}",
              r"Replay (\textit{core::replay::replay\_full\_with\_config})"):
    rep(ident, ident.replace("::", "::\\allowbreak "))
rep("\\begin{description}\n        \\item[\\textit{R1) Offline enforceability.}]",
    "\\begin{description}[style=unboxed]\n        \\item[\\textit{R1) Offline enforceability.}]")
rep(r"\equack{} is best understood as an authorization-reconciliation layer",
    r"\equack{} is best understood as an authorization-\hspace{0pt}reconciliation layer")
for start in (r"\equack{} manages permissions using verifiable, time-bounded credentials.",):
    i = s.find("\n" + start)
    if i < 0 or s.count("\n" + start) != 1:
        sys.exit(f"paragraph not found: {start}")
    j = s.find("\n", i + 1)
    if s[j:j + 2] != "\n\n":
        sys.exit(f"paragraph is not a single source line: {start}")
    s = s[:i + 1] + "\\begin{sloppypar}\n" + s[i + 1:j] + "\n\\end{sloppypar}" + s[j:]

# 10. Float placement. With [!htbp], Figures 2 and 3 form a float-only page in
#     the elsarticle layout (the IEEE layout had none). Top placement for the
#     larger Figure 2 removes it; the page count stays the same.
rep("\\begin{figure*}[!htbp]\n  \\centering\n  \\includegraphics[width=\\textwidth,height=0.55\\textheight,keepaspectratio]"
    "{diagrams/graphical-abstract.drawio.pdf}",
    "\\begin{figure*}[!t]\n  \\centering\n  \\includegraphics[width=\\textwidth,height=0.55\\textheight,keepaspectratio]"
    "{diagrams/graphical-abstract.drawio.pdf}")

# No IEEEtran command, environment or style may remain outside comments.
code = "\n".join(re.split(r"(?<!\\)%", line, maxsplit=1)[0] for line in s.splitlines())
for leftover in ("IEEE", "\\thanks", "\\maketitle"):
    if leftover in code:
        sys.exit(f"left over: {leftover}")

DST.write_text(s, encoding="utf-8")
print(f"wrote {DST.relative_to(ROOT)}")
