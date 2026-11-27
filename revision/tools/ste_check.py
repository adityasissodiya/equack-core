#!/usr/bin/env python3
"""Approximate STE readability check for equack.tex (automated word count).

This is an APPROXIMATION, not an ASD-STE100 conformance check: the official
Issue 9 specification and dictionary were not accessible during the revision.
It reports, for running prose (paragraphs, list items, captions, abstract):
  * sentences longer than LIMIT words (default 25),
  * paragraphs with more than 6 sentences,
  * per-section totals.
Display math, tables, figures' TikZ bodies, algorithms, and the bibliography
are skipped. Inline math counts as one word, a citation or reference as one
word, and a code literal (\\textit{core::x}) as one word.

Usage: ste_check.py TEX [--limit 25] [--list] [--json OUT] [--block LINE]
"""
import json
import re
import sys

args = sys.argv[1:]
TEX = args[0]
LIMIT = int(args[args.index("--limit") + 1]) if "--limit" in args else 25
LIST = "--list" in args
JOUT = args[args.index("--json") + 1] if "--json" in args else None

src = open(TEX, encoding="utf-8").read()
OFFSET = src[:src.index(r"\begin{document}")].count("\n")
src = src[src.index(r"\begin{document}"):]
if r"\bibliographystyle" in src:
    src = src[:src.index(r"\bibliographystyle")]

lines = src.split("\n")
SKIP_ENVS = ("equation", "equation*", "align", "align*", "tabular", "tabular*", "tikzpicture",
             "algorithmic", "algorithm", "lstlisting", "verbatim", "groupplot", "IEEEbiography",
             "IEEEbiographynophoto", "displaymath", "aligned", "cases", "array", "multline")

# ---------------------------------------------------------------- blocks
blocks = []   # (start_line, section, text)
section = "front"
buf, start = [], None
depth_skip = 0
in_display = False


def flush():
    global buf, start
    t = " ".join(buf).strip()
    if t:
        blocks.append((start, section, t))
    buf, start = [], None


for i, raw in enumerate(lines, 1):
    line = re.sub(r"(?<!\\)%.*$", "", raw)
    st = line.strip()
    m = re.match(r"\\(section|subsection|subsubsection)\*?\{(.*)\}\s*$", re.sub(r"\\label\{[^}]*\}", "", st).strip())
    if m and not depth_skip:
        flush()
        section = re.sub(r"\\equack\{\}", "EQuack", m.group(2))
        continue
    for env in SKIP_ENVS:
        if re.search(r"\\begin\{" + re.escape(env) + r"\}", st):
            if depth_skip == 0 and env.startswith(("equation", "align", "multline", "displaymath")) and buf:
                buf.append(" MATH. ")
            elif depth_skip == 0:
                flush()
            depth_skip += 1
        if re.search(r"\\end\{" + re.escape(env) + r"\}", st):
            depth_skip = max(0, depth_skip - 1)
            st = ""
    if depth_skip:
        continue
    if st.startswith(r"\[") and not in_display and buf:
        buf.append(" MATH. ")
    if st.startswith(r"\[") or in_display:
        in_display = not st.endswith(r"\]") or (st == r"\[")
        if st.startswith(r"\[") and st.endswith(r"\]") and len(st) > 2:
            in_display = False
        continue
    if not st:
        flush()
        continue
    if re.match(r"\\(begin|end)\{(itemize|enumerate|description|figure\*?|table\*?|abstract|IEEEkeywords|center)\}", st):
        flush()
        st = re.sub(r"^\\(begin|end)\{[^}]*\}(\[[^\]]*\])?", "", st).strip()
        if not st:
            continue
    if st.startswith(r"\item"):
        flush()
    if start is None:
        start = i + OFFSET
    buf.append(st)
flush()

# ---------------------------------------------------------------- text cleanup
def strip(t):
    t = re.sub(r"\\paragraph\*?\{(?:[^{}]|\{(?:[^{}]|\{[^{}]*\})*\})*\}", " ", t)
    t = re.sub(r"\\(input|includegraphics)(\[[^\]]*\])?\{[^}]*\}", " ", t)
    t = re.sub(r"\\label\{[^}]*\}", " ", t)
    t = re.sub(r"\\(cite|ref|eqref|autoref|cref|Cref|url)\{[^}]*\}", " REF ", t)
    t = re.sub(r"\$[^$]*\$", " MATH ", t)
    t = re.sub(r"\\textit\{([A-Za-z_]+::[^}]*)\}", " CODE ", t)
    t = re.sub(r"\\(includegraphics|input|resizebox|centering|small|footnotesize|scriptsize|caption\*?)(\[[^\]]*\])?", " ", t)
    t = re.sub(r"\\item(\[[^\]]*\])?", " ", t)
    t = re.sub(r"\\equack\{\}", "EQuack", t)
    t = re.sub(r"\\[a-zA-Z]+\*?", " ", t)
    t = re.sub(r"[{}~]", " ", t)
    t = t.replace("---", " , ").replace("--", "-")
    return re.sub(r"\s+", " ", t).strip()


ABBR = r"(?:e\.g|i\.e|et al|Fig|Figs|Sec|Eq|vs|cf|Thm|resp|approx|No|etc)"


def sentences(t):
    t = re.sub(r"\b(" + ABBR + r")\.", lambda m: m.group(1) + "<DOT>", t)
    t = re.sub(r"(\d)\.(\d)", r"\1<DOT>\2", t)
    parts = re.split(r"(?<=[.!?])\s+(?=[A-Z(\"'`]|MATH|REF|CODE|EQuack)", t)
    return [p.replace("<DOT>", ".").strip() for p in parts
            if re.search(r"[A-Za-z]", re.sub(r"\b(REF|MATH|CODE)\b", "", p))]


def words(s):
    return [w for w in re.split(r"\s+", s) if re.search(r"[A-Za-z0-9]", w)]


# ---------------------------------------------------------------- report
report = {"limit": LIMIT, "sections": {}, "long": [], "long_paragraphs": []}
tot_s = tot_long = tot_p = tot_longp = 0
for start, sec, t in blocks:
    sents = sentences(strip(t))
    if not sents:
        continue
    tot_p += 1
    secrep = report["sections"].setdefault(sec, {"sentences": 0, "long": 0, "paragraphs": 0, "long_paragraphs": 0})
    secrep["paragraphs"] += 1
    if len(sents) > 6:
        tot_longp += 1
        secrep["long_paragraphs"] += 1
        report["long_paragraphs"].append({"line": start, "section": sec, "sentences": len(sents)})
    for s in sents:
        n = len(words(s))
        tot_s += 1
        secrep["sentences"] += 1
        if n > LIMIT:
            tot_long += 1
            secrep["long"] += 1
            report["long"].append({"line": start, "section": sec, "words": n, "text": s})

report["totals"] = {"paragraphs": tot_p, "sentences": tot_s, "sentences_over_limit": tot_long,
                    "paragraphs_over_6": tot_longp,
                    "mean_words": round(sum(len(words(s)) for _, _, t in blocks for s in sentences(strip(t))) / max(tot_s, 1), 1)}
print(f"STE-guided check (automated approximation), limit {LIMIT} words")
print(f"{'section':45s} {'para':>5s} {'>6s':>4s} {'sent':>5s} {'>lim':>5s}")
for sec, r in report["sections"].items():
    print(f"{sec[:45]:45s} {r['paragraphs']:5d} {r['long_paragraphs']:4d} {r['sentences']:5d} {r['long']:5d}")
T = report["totals"]
print(f"{'TOTAL':45s} {T['paragraphs']:5d} {T['paragraphs_over_6']:4d} {T['sentences']:5d} {T['sentences_over_limit']:5d}"
      f"   mean words/sentence {T['mean_words']}")
if LIST:
    for x in report["long"]:
        print(f"L{x['line']} [{x['words']}w] {x['text'][:160]}")
    for x in report["long_paragraphs"]:
        print(f"L{x['line']} paragraph with {x['sentences']} sentences ({x['section']})")
if JOUT:
    json.dump(report, open(JOUT, "w"), indent=1)
if "--block" in args:
    want = int(args[args.index("--block") + 1])
    for start, sec, t in blocks:
        if start == want:
            for k, x in enumerate(sentences(strip(t)), 1):
                print(f"  {k}. [{len(words(x))}w] {x}")
