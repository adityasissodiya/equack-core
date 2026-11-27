#!/usr/bin/env python3
"""Content-preservation check for the IEEEtran -> elsarticle migration.

usage: check_preservation.py PRE_DIR NEW_DIR [NEW_BUILD_DIR]
  PRE_DIR        pre-format manuscript directory (equack.tex, equack.bib, diagrams/)
  NEW_DIR        formatted manuscript directory
  NEW_BUILD_DIR  optional build directory of NEW_DIR (equack.bbl, equack.pdf)

Exit status 0 only if every check passes. The script reads files only.
"""
import hashlib
import pathlib
import re
import subprocess
import sys

pre_dir, new_dir = map(pathlib.Path, sys.argv[1:3])
build_dir = pathlib.Path(sys.argv[3]) if len(sys.argv) > 3 else None
pre = (pre_dir / "equack.tex").read_text(encoding="utf-8")
new = (new_dir / "equack.tex").read_text(encoding="utf-8")
failures = []
lines = []


def check(name, ok, detail=""):
    lines.append(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f": {detail}" if detail else ""))
    if not ok:
        failures.append(name)


def strip_comments(s):
    return "\n".join(re.split(r"(?<!\\)%", l, maxsplit=1)[0] for l in s.splitlines())


def braced(s, i):
    """Return the content of the brace group that starts at s[i] == '{'."""
    assert s[i] == "{"
    depth = 0
    for j in range(i, len(s)):
        if s[j] == "\\":
            continue
        if s[j] == "{" and s[j - 1] != "\\":
            depth += 1
        elif s[j] == "}" and s[j - 1] != "\\":
            depth -= 1
            if depth == 0:
                return s[i + 1:j]
    raise ValueError("unbalanced")


def args_of(s, cmd):
    out = []
    for m in re.finditer(r"\\" + cmd + r"\*?(\[[^\]]*\])?\{", s):
        out.append(braced(s, m.end() - 1))
    return out


def envs(s, name):
    return re.findall(r"\\begin\{" + re.escape(name) + r"\}(.*?)\\end\{" + re.escape(name) + r"\}", s, re.S)


P, N = strip_comments(pre), strip_comments(new)

# ---------------------------------------------------------------- inventory
def keys(s, cmd):
    out = []
    for a in args_of(s, cmd):
        out += [k.strip() for k in a.split(",")]
    return out


inv = {}
for label, f in [
    ("citation keys (in order)", lambda s: keys(s, "cite")),
    ("labels (in order)", lambda s: args_of(s, "label")),
    ("cross-references (in order)", lambda s: [(c, k) for c in ("ref", "eqref", "pageref", "autoref", "cref", "Cref")
                                                for k in keys(s, c)]),
    ("figure environments", lambda s: len(envs(s, "figure")) + len(envs(s, "figure*"))),
    ("table environments", lambda s: len(envs(s, "table")) + len(envs(s, "table*"))),
    ("algorithm environments", lambda s: envs(s, "algorithm")),
    ("algorithmic bodies", lambda s: envs(s, "algorithmic")),
    ("tabular bodies", lambda s: envs(s, "tabular") + envs(s, "tabular*")),
    ("captions (in order)", lambda s: args_of(s, "caption")),
    ("footnotes", lambda s: args_of(s, "footnote")),
    ("URLs", lambda s: args_of(s, "url") + args_of(s, "href")),
    ("display math: equation", lambda s: envs(s, "equation") + envs(s, "equation*")),
    ("display math: align", lambda s: envs(s, "align") + envs(s, "align*")),
    ("display math: other", lambda s: envs(s, "gather") + envs(s, "gather*") + envs(s, "multline")
                                      + envs(s, "multline*") + re.findall(r"\\\[(.*?)\\\]", s, re.S)),
    ("inline math segments", lambda s: re.findall(r"(?<!\\)\$(.+?)(?<!\\)\$", s, re.S)),
    ("theorem headings", lambda s: re.findall(r"\\textbf\{\\textit\{(Theorem~\d+ \([^)]*\)\.)\}\}", s)),
    ("theorem-like environments", lambda s: [e for e in ("theorem", "lemma", "invariant", "definition", "proof")
                                              for _ in envs(s, e)]),
    ("sections", lambda s: args_of(s, "section")),
    ("subsections", lambda s: args_of(s, "subsection")),
    ("description items", lambda s: re.findall(r"\\item\[([^\]]*)\]", s)),
]:
    a, b = f(P), f(N)
    if label == "sections":
        b = [x for x in b if x != "Author biographies"]
        a = [x for x in a]
    n = a if isinstance(a, int) else len(a)
    check(f"{label} identical ({n})", a == b,
          "" if a == b else f"pre-only={[x for x in a if x not in b][:5]} new-only={[x for x in b if x not in a][:5]}")

# ---------------------------------------------------------------- front matter
title_pre = args_of(P, "title")[0]
title_new = args_of(N, "title")[0].replace("\\tnoteref{funding}", "")
check("title text identical", title_pre == title_new, title_new)

ab_pre = envs(P, "abstract")[0].strip()
ab_new = envs(N, "abstract")[0].strip()
check("abstract identical (paragraphs and sentences)", ab_pre == ab_new,
      f"{len(re.findall(r'[.!?](?=\s|$)', ab_new))} sentences, {len(ab_new.split())} words")

kw_pre = [k.strip() for k in envs(P, "IEEEkeywords")[0].strip().split(",")]
kw_new = [k.strip() for k in envs(N, "keyword")[0].strip().split("\\sep")]
check(f"keywords identical and in order ({len(kw_new)})", kw_pre == kw_new)

thanks = args_of(P, "thanks")
funding = args_of(N, "tnotetext")[0]
check("funding text identical (IEEE \\thanks -> \\tnotetext on the title)", thanks[2] == funding)
authors_pre = re.sub(r"%\s*$", "", pre.split("\\author{", 1)[1].split("\n", 1)[0]).strip()
names_new = args_of(N, "author")
names_new = [re.sub(r"\\corref\{[^}]*\}", "", a) for a in names_new]
check("author names and order identical",
      authors_pre == "Aditya Sissodiya, Johan Kristiansson, Eric Chiquito and Ulf Bodin"
      and names_new == ["Aditya Sissodiya", "Johan Kristiansson", "Eric Chiquito", "Ulf Bodin"],
      ", ".join(names_new))
emails_pre = re.findall(r"[a-z.]+@ltu\.se", thanks[0] + thanks[1])
emails_new = args_of(N, "ead")
check("e-mail addresses identical", sorted(emails_pre) == sorted(emails_new), ", ".join(emails_new))
check("corresponding author unchanged (Aditya Sissodiya, aditya.sissodiya@ltu.se)",
      "Corresponding author: Aditya Sissodiya (e-mail: aditya.sissodiya@ltu.se)." == thanks[1]
      and re.search(r"\\author\[ltu\]\{Aditya Sissodiya\\corref\{cor1\}\}\s*\\ead\{aditya\.sissodiya@ltu\.se\}", N)
      is not None)
aff = re.search(r"\\affiliation\[ltu\]\{organization=\{([^}]*)\},\s*addressline=\{([^}]*)\},\s*country=\{([^}]*)\}\}", N)
aff_text = ", ".join(aff.groups()) if aff else ""
check("affiliation text identical", aff_text in thanks[0], aff_text)

# ---------------------------------------------------------------- biographies
bios_pre = re.findall(r"\\begin\{IEEEbiography\}\[\{\\includegraphics\[([^\]]*)\]\{([^}]*)\}\}\]\{([^}]*)\}(.*?)\\end\{IEEEbiography\}",
                      pre, re.S)
bios_new = re.findall(r"\\authorbio\{([^}]*)\}\{([^}]*)\}\{(.*?)\}\n", new)
check(f"biographies: photos, names and text identical ({len(bios_new)})",
      [(p, n, t.strip()) for _, p, n, t in bios_pre] == bios_new
      and all(o == "width=1in,height=1.25in,clip,keepaspectratio" for o, _, _, _ in bios_pre)
      and "\\includegraphics[width=\\biophotowd,height=\\biophotoht,clip,keepaspectratio]{#1}" in new
      and "\\setlength{\\biophotowd}{1in}" in new and "\\setlength{\\biophotoht}{1.25in}" in new)

# ---------------------------------------------------------------- body text
def body(s):
    return s.split("\\section{Introduction}", 1)[1].split("\\bibliographystyle", 1)[0]


composite_old = re.compile(r"[ \t]*\\resizebox\{([^}]*)\}\{!\}\{%\n\s*\\begin\{tikzpicture\}\[x=1bp,y=-1bp\]\n"
                           r"\s*\\node\[anchor=north west,inner sep=0pt\] at \(0,0\) "
                           r"\{\\includegraphics\{diagrams/([A-Za-z-]+)\.drawio\.pdf\}\};\n.*?\\end\{tikzpicture\}\}", re.S)
composite_new = re.compile(r"[ \t]*% Corrected composite \(draw\.io export \+ TeX text overlay\): diagrams/[A-Za-z-]+-composite\.tex\n"
                           r"[ \t]*\\includegraphics\[width=([^\]]*)\]\{diagrams/([A-Za-z-]+)-composite\.pdf\}")
b_pre = composite_old.sub(lambda m: f"<COMPOSITE {m.group(2)} {m.group(1)}>", body(pre))
b_new = composite_new.sub(lambda m: f"<COMPOSITE {m.group(2)} {m.group(1)}>", body(new))
edits = [("\\allowbreak ", ""), ("-\\hspace{0pt}", "-"), ("\\begin{sloppypar}\n", ""), ("\n\\end{sloppypar}", ""),
         ("\\begin{description}[style=unboxed]", "\\begin{description}"),
         ("\\footnotesize % IEEEtran default size for table floats\n", ""),
         ("\\begin{figure*}[!t]\n  \\centering\n  \\includegraphics[width=\\textwidth,height=0.55\\textheight,"
          "keepaspectratio]{diagrams/graphical-abstract.drawio.pdf}",
          "\\begin{figure*}[!htbp]\n  \\centering\n  \\includegraphics[width=\\textwidth,height=0.55\\textheight,"
          "keepaspectratio]{diagrams/graphical-abstract.drawio.pdf}")]
counts = {}
for old, rep in edits:
    counts[(old.strip() or old)[:40]] = b_new.count(old)
    b_new = b_new.replace(old, rep)
check("body (Introduction .. end of Conclusion) byte-identical after removing the listed formatting edits",
      b_pre == b_new, "edits: " + ", ".join(f"{k!r} x{v}" for k, v in counts.items()))
check("three composites replaced, same widths", re.findall(r"<COMPOSITE ([^>]*)>", b_pre) ==
      re.findall(r"<COMPOSITE ([^>]*)>", b_new), "; ".join(re.findall(r"<COMPOSITE ([^>]*)>", b_new)))

# composites: the standalone pictures equal the former inline pictures
for name in ("offline-enforecemnt", "userFacingJourney", "vc-validation-trustview"):
    old_pic = re.search(r"\\begin\{tikzpicture\}\[x=1bp,y=-1bp\]\n\s*\\node\[anchor=north west,inner sep=0pt\] at \(0,0\) "
                        r"\{\\includegraphics\{diagrams/" + name + r"\.drawio\.pdf\}\};.*?\\end\{tikzpicture\}", pre, re.S).group(0)
    comp = (new_dir / "diagrams" / f"{name}-composite.tex").read_text(encoding="utf-8")
    new_pic = re.search(r"\\begin\{tikzpicture\}.*?\\end\{tikzpicture\}", comp, re.S).group(0)
    norm = lambda t: [l.strip() for l in t.replace("diagrams/", "").splitlines()]
    colours = all(c in comp for c in re.findall(r"\\definecolor\{dio\w+\}\{HTML\}\{\w+\}", pre))
    check(f"composite {name}: picture code identical to the former inline overlay, colours identical",
          norm(old_pic) == norm(new_pic) and colours)

# ---------------------------------------------------------------- files
def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


check("equack.bib byte-identical", sha(pre_dir / "equack.bib") == sha(new_dir / "equack.bib"))
for p in sorted((pre_dir / "diagrams").iterdir()):
    q = new_dir / "diagrams" / p.name
    check(f"asset unchanged: diagrams/{p.name}", q.exists() and sha(p) == sha(q))
for p in sorted((pre_dir / "photographs").iterdir()):
    q = new_dir / "photographs" / p.name
    check(f"asset unchanged: photographs/{p.name}", q.exists() and sha(p) == sha(q))
graphics = re.findall(r"\\includegraphics(?:\[[^\]]*\])?\{([^}#]+)\}", N) + \
           [b for b, _ in [(m, 0) for m in re.findall(r"\\authorbio\{([^}]*)\}", N)]] + \
           [f"diagrams/{m}" for m in re.findall(r"\\input\{diagrams/([^}]*)\}", N)]
missing = [g for g in graphics if not any((new_dir / (g + ext)).exists() for ext in ("", ".pdf", ".tex", ".png", ".jpg"))]
check(f"every graphics/input file exists ({len(graphics)})", not missing, f"missing={missing}")

# ---------------------------------------------------------------- build outputs
if build_dir:
    bbl = (build_dir / "equack.bbl").read_text(encoding="utf-8")
    bibitems = re.findall(r"\\bibitem(?:\[[^\]]*\])?\{([^}]*)\}", bbl)
    cited = list(dict.fromkeys(keys(N, "cite")))
    check(f"bibliography holds exactly the cited keys ({len(bibitems)})", sorted(bibitems) == sorted(cited))
    txt = subprocess.run(["pdftotext", str(build_dir / "equack.pdf"), "-"], capture_output=True, text=True).stdout
    figs = sorted(set(int(x) for x in re.findall(r"^\f?Figure (\d+):", txt, re.M)))
    tabs = sorted(set(int(x) for x in re.findall(r"^\f?Table (\d+):", txt, re.M)))
    check("PDF figure captions 1..9 present", figs == list(range(1, 10)), str(figs))
    check("PDF table captions 1..13 present", tabs == list(range(1, 14)), str(tabs))
    check("PDF has no '??' (unresolved reference)", "??" not in txt)
    check("PDF shows every keyword", all(k.replace("--", "–") in " ".join(txt.split()) for k in kw_new))

print("\n".join(lines))
print(f"\n{len(lines) - len(failures)} passed, {len(failures)} failed")
sys.exit(1 if failures else 0)
