#!/usr/bin/env python3
"""Content check for the 16-page stage: pre-compression manuscript vs. compressed manuscript.

Usage: check_compression.py PRE_DIR NEW_DIR NEW_BUILD_DIR PRE_BUILD_DIR

Allowed differences (everything else must be identical):
  * Figure 3 (fig:equack-user-journey) removed, with its only reference, in the sentence
    that introduces the figures ("... and Figure 3 restates the same logic ..." dropped);
  * float specifiers [!htbp] -> [!htb] of tab:e12-sync, tab:e6-replay, tab:e8-storage,
    tab:e9-memory, fig:gossip-sync, fig:dag-setunion;
  * the \\authorbio macro definition in the preamble.
The script reads the sources and builds directly; it does not reuse compress.py.
"""
import collections
import re
import subprocess
import sys

PRE, NEW, NB, PB = sys.argv[1:5]
results = []


def check(name, ok, detail=""):
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f": {detail}" if detail else ""))


def read(p):
    return open(p, encoding="utf-8").read()


def strip_comments(s):
    return "\n".join(re.sub(r"(?<!\\)%.*", "", l) for l in s.split("\n"))


def balanced(s, start):
    """Text inside the braces that open at s[start] == '{'."""
    depth, i = 0, start
    while True:
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return s[start + 1:i]
        i += 1


def args_of(s, cmd):
    out = []
    for m in re.finditer(r"\\" + cmd + r"\*?(?:\[[^\]]*\])?\{", s):
        out.append(balanced(s, m.end() - 1))
    return out


def envs(s, pat):
    return [m.group(0) for m in re.finditer(r"\\begin\{(" + pat + r")\}.*?\\end\{\1\}", s, re.S)]


pre_t, new_t = read(PRE + "/equack.tex"), read(NEW + "/equack.tex")
pre, new = strip_comments(pre_t), strip_comments(new_t)
pre_body, new_body = pre[pre.index("\\begin{document}"):], new[new.index("\\begin{document}"):]

FIG3 = "fig:equack-user-journey"
SPEC_LABELS = ("tab:e12-sync", "tab:e6-replay", "tab:e8-storage", "tab:e9-memory",
               "fig:gossip-sync", "fig:dag-setunion")
SENT_OLD = ("Figure~\\ref{fig:graphical-abstract} summarizes the entire model and "
            "Figure~\\ref{fig:equack-user-journey} restates the same logic as a user-facing "
            "request-to-replay journey. Table~\\ref{tab:diagram-legend} defines the notation "
            "used in the diagrams.")
SENT_NEW = ("Figure~\\ref{fig:graphical-abstract} summarizes the entire model. "
            "Table~\\ref{tab:diagram-legend} defines the notation used in the diagrams.")

# ---- the removed figure -------------------------------------------------------
fig_pre = [e for e in envs(pre_body, r"figure\*?") if FIG3 in e]
check("pre-compression source has exactly one Figure-3 float", len(fig_pre) == 1)
fig3 = fig_pre[0] if fig_pre else ""
check("removed float is the user-facing journey (userFacingJourney composite)",
      "userFacingJourney-composite.pdf" in fig3 and fig3.count("\\includegraphics") == 1)
check("no reference to the removed figure remains", FIG3 not in new)

# ---- inventories ----------------------------------------------------------------
def cites(s):
    return [k.strip() for a in re.findall(r"\\cite[tp]?\*?(?:\[[^\]]*\])*\{([^}]*)\}", s) for k in a.split(",")]


check("citation keys (in order) identical", cites(pre_body) == cites(new_body), f"{len(cites(new_body))}")
lp, ln = re.findall(r"\\label\{([^}]*)\}", pre_body), re.findall(r"\\label\{([^}]*)\}", new_body)
check("labels identical except the removed figure", [l for l in lp if l != FIG3] == ln, f"{len(lp)} -> {len(ln)}")
rp = re.findall(r"\\(?:ref|eqref|autoref|cref|Cref|pageref)\{([^}]*)\}", pre_body)
rn = re.findall(r"\\(?:ref|eqref|autoref|cref|Cref|pageref)\{([^}]*)\}", new_body)
check("cross-references identical except the one to the removed figure",
      rp.count(FIG3) == 1 and [r for r in rp if r != FIG3] == rn, f"{len(rp)} -> {len(rn)}")


def norm_spec(e):
    return re.sub(r"^(\\begin\{[a-z*]+\})\[[^\]]*\]", r"\1[SPEC]", e)


for kind, pat in (("figure", r"figure\*?"), ("table", r"table\*?"), ("algorithm", "algorithm")):
    ep = [norm_spec(e) for e in envs(pre_body, pat) if FIG3 not in e]
    en = [norm_spec(e) for e in envs(new_body, pat)]
    check(f"{kind} environments identical apart from placement specifiers"
          + (" (Figure 3 removed)" if kind == "figure" else ""), ep == en, f"{len(en)}")
specs_changed = []
for lab in SPEC_LABELS:
    for body, tag in ((pre_body, "pre"), (new_body, "new")):
        e = [x for x in envs(body, r"figure\*?|table\*?") if "\\label{" + lab + "}" in x]
        specs_changed.append((lab, tag, re.match(r"\\begin\{[a-z*]+\}(\[[^\]]*\])", e[0]).group(1)))
spec_ok = all(s == ("[!htbp]" if t == "pre" else "[!htb]") for _, t, s in specs_changed)
check("placement changes are exactly [!htbp] -> [!htb] on the six listed floats", spec_ok)
allspec_pre = {re.search(r"\\label\{([^}]*)\}", e).group(1): re.match(r"\\begin\{[a-z*]+\}(\[[^\]]*\])?", e).group(1)
               for e in envs(pre_body, r"figure\*?|table\*?|algorithm") if "\\label{" in e}
allspec_new = {re.search(r"\\label\{([^}]*)\}", e).group(1): re.match(r"\\begin\{[a-z*]+\}(\[[^\]]*\])?", e).group(1)
               for e in envs(new_body, r"figure\*?|table\*?|algorithm") if "\\label{" in e}
changed = sorted(k for k in allspec_new if allspec_new[k] != allspec_pre.get(k))
check("no other float specifier changed", changed == sorted(SPEC_LABELS), ", ".join(changed))
cp, cn = args_of(pre_body, "caption"), args_of(new_body, "caption")
cap3 = args_of(fig3, "caption")
check("captions identical except the removed Figure-3 caption",
      len(cap3) == 1 and [c for c in cp if c != cap3[0]] == cn, f"{len(cp)} -> {len(cn)}")
check("tabular bodies identical", envs(pre_body, "tabular") == envs(new_body, "tabular"),
      f"{len(envs(new_body, 'tabular'))}")
check("algorithmic body identical", envs(pre_body, "algorithmic") == envs(new_body, "algorithmic"))
dm = r"\\\[.*?\\\]|\\begin\{(?:equation|align|gather|multline|eqnarray)\*?\}.*?\\end\{(?:equation|align|gather|multline|eqnarray)\*?\}"
dp, dn = re.findall(dm, pre_body, re.S), re.findall(dm, new_body, re.S)
check("display mathematics identical", dp == dn, f"{len(dn)}")
ip = re.findall(r"(?<!\\)\$[^$]+\$", re.sub(dm, "", pre_body, flags=re.S))
inn = re.findall(r"(?<!\\)\$[^$]+\$", re.sub(dm, "", new_body, flags=re.S))
check("inline mathematics identical", ip == inn, f"{len(inn)}")
th = r"\\textbf\{\\textit\{Theorem~\d[^}]*\}\}"
check("theorem headings identical", re.findall(th, pre_body) == re.findall(th, new_body),
      f"{len(re.findall(th, new_body))}")
for cmd in ("section", "subsection", "paragraph"):
    check(f"{cmd} headings identical", args_of(pre_body, cmd) == args_of(new_body, cmd),
          f"{len(args_of(new_body, cmd))}")
check("footnotes identical", args_of(pre_body, "footnote") == args_of(new_body, "footnote"))
check("URLs identical", args_of(pre_body, "url") == args_of(new_body, "url"))
num = r"\d+(?:\{,\}\d+|[.,]\d+)*"
np_ = collections.Counter(re.findall(num, pre_body)) - collections.Counter(re.findall(num, fig3))
nn = collections.Counter(re.findall(num, new_body))
check("numeric tokens in the document body identical (minus those inside the removed figure)",
      np_ == nn, f"{sum(nn.values())} tokens; removed with Figure 3: "
      + ", ".join(sorted(re.findall(num, fig3))))
for k, p in (("4 'In plain terms' paraphrases kept (step B not applied)", "In plain terms:"),
             ("final Conclusion paragraph kept (step C not applied)", "The practical takeaway is that"),
             ("Discussion scalability paragraph kept (step D not applied)", "Full replay processes about 24{,}000")):
    check(k, pre_body.count(p) == new_body.count(p) and new_body.count(p) >= 1, f"{new_body.count(p)}")

# ---- whole-text comparison --------------------------------------------------------
pb = pre_t[pre_t.index("\\begin{document}"):]
nb = new_t[new_t.index("\\begin{document}"):]
raw_fig3 = pb[pb.index("\\begin{figure*}[!htbp]\n  \\centering\n  % Corrected composite (draw.io export + TeX text overlay): diagrams/userFacingJourney"):]
raw_fig3 = raw_fig3[:raw_fig3.index("\\end{figure*}") + len("\\end{figure*}\n\n")]
exp = pb.replace(raw_fig3, "", 1).replace(SENT_OLD, SENT_NEW, 1)
for lab in SPEC_LABELS:
    i = exp.index("\\label{" + lab + "}")
    j = exp.rindex("\\begin{", 0, i)
    exp = exp[:j] + exp[j:i].replace("[!htbp]", "[!htb]", 1) + exp[i:]
check("document body byte-identical after the allowed changes", exp == nb)
pp, npre = pre_t[:pre_t.index("\\begin{document}")], new_t[:new_t.index("\\begin{document}")]
a0 = "% ========================== Author biographies =========================="
a1 = "% ========================== Title & Authors =========================="
check("preamble identical outside the \\authorbio definition block",
      pp[:pp.index(a0)] == npre[:npre.index(a0)] and pp[pp.index(a1):] == npre[npre.index(a1):])
fm = lambda s: s[s.index("\\begin{frontmatter}"):s.index("\\end{frontmatter}")]
check("front matter (title, authors, e-mails, affiliation, funding, abstract, keywords) byte-identical",
      fm(pre_t) == fm(new_t))
bio = lambda s: re.findall(r"\\authorbio\{.*", s)
check("four biographies (photo, name, text) byte-identical", bio(pre_t) == bio(new_t) and len(bio(new_t)) == 4)
check("equack.bib byte-identical", read(PRE + "/equack.bib") == read(NEW + "/equack.bib"))

# ---- build checks ---------------------------------------------------------------
pdf = NB + "/equack.pdf"
pages = int(re.search(r"Pages:\s+(\d+)", subprocess.run(["pdfinfo", pdf], capture_output=True, text=True).stdout).group(1))
check("PDF has exactly 16 pages (pdfinfo)", pages == 16, str(pages))
qpages = subprocess.run(["qpdf", "--show-npages", pdf], capture_output=True, text=True).stdout.strip()
check("independent page count (qpdf --show-npages) is 16", qpages == "16", qpages)
txt = subprocess.run(["pdftotext", "-layout", pdf, "-"], capture_output=True, text=True).stdout
figs = sorted({int(x) for x in re.findall(r"Figure (\d+):", txt)})
tabs = sorted({int(x) for x in re.findall(r"Table (\d+):", txt)})
check("figure captions 'Figure 1:'..'Figure 8:' present, no Figure 9", figs == list(range(1, 9)), str(figs))
check("table captions 'Table 1:'..'Table 13:' present", tabs == list(range(1, 14)), str(tabs))
check("no '??' in the PDF", "??" not in txt)
bbl_new, bbl_pre = read(NB + "/equack.bbl"), read(PB + "/equack.bbl")
check("bibliography (.bbl) byte-identical to the pre-compression build", bbl_new == bbl_pre,
      f"{len(re.findall(r'bibitem', bbl_new))} entries")
check("bibliography holds exactly the cited keys",
      sorted(re.findall(r"\\bibitem(?:\[[^\]]*\])?\{([^}]*)\}", bbl_new)) == sorted(set(cites(new_body))))
last = subprocess.run(["pdftotext", "-f", "16", "-l", "16", "-layout", pdf, "-"], capture_output=True, text=True).stdout
check("last page holds the biographies heading and all four names",
      all(n in last for n in ("Author biographies", "Aditya Sissodiya", "Johan Kristiansson",
                              "Eric Chiquito", "Ulf Bodin")))
imgs = subprocess.run(["pdfimages", "-list", "-f", "16", "-l", "16", pdf], capture_output=True, text=True).stdout
check("four photographs on the last page", len(imgs.strip().split("\n")) - 2 == 4,
      f"{len(imgs.strip().split(chr(10))) - 2} images")
bbox = subprocess.run(["pdftotext", "-bbox", pdf, "-"], capture_output=True, text=True).stdout
outside = 0
for pg in re.finditer(r'<page width="([\d.]+)" height="([\d.]+)">(.*?)</page>', bbox, re.S):
    W, H = float(pg.group(1)), float(pg.group(2))
    for w in re.finditer(r'xMin="([-\d.]+)" yMin="([-\d.]+)" xMax="([-\d.]+)" yMax="([-\d.]+)"', pg.group(3)):
        x0, y0, x1, y1 = map(float, w.groups())
        if x0 < 0 or y0 < 0 or x1 > W or y1 > H:
            outside += 1
check("no text outside the page boxes", outside == 0, f"{outside} words outside")
log = open(NB + "/equack.log", encoding="latin-1").read()
ov = re.findall(r"^Overfull \\hbox \(([\d.]+)pt too wide\) (has occurred while \\output is active|in [a-z]+)", log, re.M)
check("only overfull box is the 1.9 pt elsarticle first-page footer (during \\output)",
      len(ov) == 1 and ov[0][1].startswith("has occurred while") and abs(float(ov[0][0]) - 1.9) < 0.1, str(ov))
check("no underfull boxes reported", "Underfull" not in log)
fonts = subprocess.run(["pdffonts", pdf], capture_output=True, text=True).stdout.strip().split("\n")[2:]
check("all fonts embedded", all(l.split()[-5] == "yes" for l in fonts), f"{len(fonts)} fonts")

print(f"\n{sum(results)} passed, {len(results) - sum(results)} failed")
sys.exit(0 if all(results) else 1)
