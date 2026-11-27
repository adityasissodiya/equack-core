#!/usr/bin/env python3
"""Make the one-level Editorial Manager source export of the FGCS manuscript.

usage: export_flat.py MANUSCRIPT_DIR BBL_FILE OUT_DIR MAP_FILE
  MANUSCRIPT_DIR  working manuscript (equack.tex, equack.bib, diagrams/, photographs/)
  BBL_FILE        equack.bbl from a clean build of MANUSCRIPT_DIR
  OUT_DIR         created fresh; receives the flat sources
  MAP_FILE        tab-separated mapping: original path -> exported name

Only files that equack.tex actually uses are exported. A path "dir/name" is
exported as "name"; if two used files share a basename, the later one (in
sorted order of original paths) becomes "dir-name". The script fails on an
unresolved reference. The working manuscript is not modified.
"""
import pathlib
import re
import shutil
import sys

src, bbl, out, map_file = map(pathlib.Path, sys.argv[1:5])
tex = (src / "equack.tex").read_text(encoding="utf-8")

# Code only (comments removed) for finding references.
code = "\n".join(re.split(r"(?<!\\)%", l, maxsplit=1)[0] for l in tex.splitlines())
refs = []                       # (command, path as written)
for m in re.finditer(r"\\includegraphics(?:\[[^\]]*\])?\{([^}#]+)\}", code):
    refs.append(("includegraphics", m.group(1)))
for m in re.finditer(r"\\authorbio\{([^}]+)\}", code):
    refs.append(("authorbio", m.group(1)))
for m in re.finditer(r"\\input\{([^}]+)\}", code):
    refs.append(("input", m.group(1)))
bibs = re.findall(r"\\bibliography\{([^}]+)\}", code)
if bibs != ["equack"]:
    sys.exit(f"unexpected bibliography: {bibs}")


def resolve(cmd, path):
    exts = ["", ".pdf", ".png", ".jpg"] if cmd != "input" else ["", ".tex"]
    for e in exts:
        if (src / (path + e)).is_file():
            return path + e
    sys.exit(f"unresolved {cmd}: {path}")


files = sorted({resolve(c, p) for c, p in refs})
names, seen = {}, set()
for f in files:
    base = pathlib.PurePosixPath(f).name
    name = base if base not in seen else f.replace("/", "-")
    if name in seen:
        sys.exit(f"name clash: {f}")
    seen.add(name)
    names[f] = name

# Files referenced from inside an \input file must also be flat (none expected).
for f in files:
    if f.endswith(".tex"):
        inner = (src / f).read_text(encoding="utf-8")
        inner_code = "\n".join(re.split(r"(?<!\\)%", l, maxsplit=1)[0] for l in inner.splitlines())
        if re.search(r"\\(input|include|includegraphics)\b|table\s*\{[^}]*\.\w+\}", inner_code):
            sys.exit(f"{f} references further files; extend the export")

if out.exists():
    shutil.rmtree(out)
out.mkdir(parents=True)


def rewrite(m, cmd):
    path = m.group(2)
    real = resolve(cmd, path)
    new = names[real][: len(names[real]) - (len(real) - len(path))] if real != path else names[real]
    return m.group(1) + new + "}"


flat = tex
flat = re.sub(r"(\\includegraphics(?:\[[^\]]*\])?\{)([^}#]+)\}", lambda m: rewrite(m, "includegraphics"), flat)
flat = re.sub(r"(\\authorbio\{)([^}]+)\}", lambda m: rewrite(m, "authorbio"), flat)
flat = re.sub(r"(\\input\{)([^}]+)\}", lambda m: rewrite(m, "input"), flat)
flat_code = "\n".join(re.split(r"(?<!\\)%", l, maxsplit=1)[0] for l in flat.splitlines())
if re.search(r"\\(includegraphics(\[[^\]]*\])?|authorbio|input)\{[^}]*/", flat_code):
    sys.exit("a path with a directory remains in the exported equack.tex")
if re.search(r"(^|[{\s])/(home|media|tmp|usr)/", flat_code):
    sys.exit("absolute path in exported equack.tex")
(out / "equack.tex").write_text(flat, encoding="utf-8")
shutil.copy2(src / "equack.bib", out / "equack.bib")
shutil.copy2(bbl, out / "equack.bbl")
for f, name in names.items():
    shutil.copy2(src / f, out / name)

rows = [("equack.tex", "equack.tex", "image/input paths rewritten to the flat names below"),
        ("equack.bib", "equack.bib", "unchanged"),
        ("(build output) equack.bbl", "equack.bbl", "from the clean build; BibTeX with elsarticle-num.bst regenerates it")]
rows += [(f, n, "unchanged") for f, n in names.items()]
map_file.write_text("original path\texported name\tnote\n" + "".join(f"{a}\t{b}\t{c}\n" for a, b, c in rows),
                    encoding="utf-8")
print(f"exported {len(rows)} files to {out}")
unused = sorted(str(p.relative_to(src)) for p in src.rglob("*") if p.is_file()
                and str(p.relative_to(src)) not in names and p.name not in ("equack.tex", "equack.bib", "equack.pdf"))
print("not exported (not used by equack.tex):", ", ".join(unused))
