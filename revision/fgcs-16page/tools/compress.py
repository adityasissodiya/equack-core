#!/usr/bin/env python3
"""Apply the 16-page layout and redundancy steps to the pre-compression manuscript.

Input : revision/fgcs-16page/pre-compression/manuscript/equack.tex (17-page snapshot)
Output: the given path (default: the working manuscript equack.tex)

Usage : compress.py [--steps ID,ID,...] [OUT]
        Without --steps, the RETAINED steps are applied. Each step is a list of
        exact-match replacements; a step stops with an error if its text is not
        found exactly once, so the script cannot silently edit the wrong place.
The steps are described in revision/fgcs-16page/CHANGELOG.md.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
SRC = ROOT / "revision/fgcs-16page/pre-compression/manuscript/equack.tex"
DST = ROOT / "EQuack__Eventually_Consistent_Access_Control_through_Deterministic_Replay/equack.tex"


def rep(s, old, new, count=1):
    n = s.count(old)
    if n != count:
        sys.exit(f"compress.py: expected {count} match(es), found {n}: {old[:80]!r}")
    return s.replace(old, new)


def float_spec(s, label, old, new):
    """Change the placement specifier of the float that holds \\label{label}."""
    i = s.index("\\label{" + label + "}")
    j = s.rindex("\\begin{", 0, i)
    head = s[j:s.index("\n", j)]
    if not head.endswith(old):
        sys.exit(f"compress.py: {label}: float header is {head!r}, expected {old!r}")
    return s[:j] + head[: -len(old)] + new + s[j + len(head):]


# --- BIO: robust column breaks for the author biographies ---------------------
BIO_OLD = r"""% in IEEEbiography, wrapped around the photo. If the photo and the first lines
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
"""
BIO_NEW = r"""% in IEEEbiography, wrapped around the photo. A column break cannot split the
% lines beside the photo (\clubpenalties), so a biography that does not fit
% starts in the next column and the section heading stays with the first
% biography; the text after the photo can continue in the next column. A text
% shorter than the photo is padded to the photo height.
\newlength{\biophotowd}\setlength{\biophotowd}{1in}
\newlength{\biophotoht}\setlength{\biophotoht}{1.25in}
\newlength{\biohang}\setlength{\biohang}{\dimexpr\biophotowd+0.12in\relax}
\newcount\biolines
\def\bioclub#1{\ifnum#1>0 10000 \expandafter\bioclub\expandafter{\the\numexpr#1-1\relax}\fi}
\newcommand{\authorbio}[3]{% #1 photo file, #2 name, #3 biography text
  \par\bigskip
  \begingroup\footnotesize
  \biolines=\numexpr\biophotoht/\baselineskip+1\relax % lines beside the photo
  \edef\next{\clubpenalties\the\biolines\space\bioclub{\numexpr\biolines-1\relax}0\relax}\next
  \noindent\hangindent=\biohang
  \hangafter=-\biolines
  \llap{\makebox[\biohang][l]{\raisebox{\dimexpr\ht\strutbox-\height\relax}[0pt][0pt]{%
    \includegraphics[width=\biophotowd,height=\biophotoht,clip,keepaspectratio]{#1}}}}%
  \textbf{#2} #3\par
  \ifnum\prevgraf<\biolines\vskip\dimexpr\baselineskip*(\biolines-\prevgraf)\relax\fi
  \endgroup}
"""


def step_bio(s):
    return rep(s, BIO_OLD, BIO_NEW)


# --- L1: no float-only column for the four small evaluation tables -------------
def step_l1(s):
    for lab in ("tab:e12-sync", "tab:e6-replay", "tab:e8-storage", "tab:e9-memory"):
        s = float_spec(s, lab, "[!htbp]", "[!htb]")
    return s


# --- L2: URL line breaks anywhere (references and the code footnote) -----------
def step_l2(s):
    return rep(s, "\\usepackage[hypertexnames=false,hidelinks]{hyperref}\n",
               "\\usepackage[hypertexnames=false,hidelinks]{hyperref}\n"
               "% Allow line breaks at any character of a URL or DOI (same font and size).\n"
               "\\usepackage{xurl}\n")


# --- L3: Figure 2 (graphical abstract) at 0.85 text width ------------------------
def step_l3(s):
    return rep(s, "\\includegraphics[width=\\textwidth,height=0.55\\textheight,keepaspectratio]"
                  "{diagrams/graphical-abstract.drawio.pdf}",
               "\\includegraphics[width=0.85\\textwidth,height=0.55\\textheight,keepaspectratio]"
               "{diagrams/graphical-abstract.drawio.pdf}")


def cut(s, start, end, lead="", trail=""):
    """Remove the unique text that starts with START and ends with END, together with
    the given leading/trailing whitespace; return the new text and the removed text."""
    i = s.find(lead + start)
    if i < 0 or s.find(lead + start, i + 1) >= 0:
        sys.exit(f"compress.py: start marker not unique: {start[:60]!r}")
    j = s.find(end, i)
    if j < 0:
        sys.exit(f"compress.py: end marker not found: {end[:60]!r}")
    j += len(end)
    if not s.startswith(trail, j):
        sys.exit(f"compress.py: unexpected text after {end[:40]!r}")
    j += len(trail)
    return s[:i] + s[j:], s[i:j]


# --- A: remove Figure 3 (user-facing journey), which restates Figure 2 ------------
def step_a(s):
    s = rep(s, "Figure~\\ref{fig:graphical-abstract} summarizes the entire model and "
               "Figure~\\ref{fig:equack-user-journey} restates the same logic as a user-facing "
               "request-to-replay journey. Table~\\ref{tab:diagram-legend} defines the notation "
               "used in the diagrams.",
            "Figure~\\ref{fig:graphical-abstract} summarizes the entire model. "
            "Table~\\ref{tab:diagram-legend} defines the notation used in the diagrams.")
    s, gone = cut(s, "\\begin{figure*}[!htbp]\n  \\centering\n  % Corrected composite (draw.io export"
                     " + TeX text overlay): diagrams/userFacingJourney-composite.tex",
                  "\\label{fig:equack-user-journey}\n\\end{figure*}", trail="\n\n")
    if gone.count("\\begin{figure") != 1:
        sys.exit("compress.py: step A would remove more than one float")
    if "fig:equack-user-journey" in s:
        sys.exit("compress.py: a reference to the removed figure remains")
    return s


# --- B: remove the four "In plain terms" paraphrases after Theorems 1-4 -----------
def step_b(s):
    for start in ("In plain terms: the same event log always sorts",
                  "In plain terms: two replicas that use the same configuration",
                  "In plain terms: only operations that passed the gate",
                  "In plain terms: if the recorded chain head still matches"):
        s, gone = cut(s, "\\noindent\\emph{" + start, "}", trail="\n\n")
        if "\n" in gone.strip():
            sys.exit("compress.py: step B would remove more than one line")
    if "In plain terms" in s:
        sys.exit("compress.py: a paraphrase remains")
    return s


# --- C: remove the final, repetitive Conclusion paragraph -----------------------
def step_c(s):
    s, gone = cut(s, "The practical takeaway is that offline-first access control",
                  "require controls outside the replay layer.", lead="\n\n")
    if "\n\n" in gone.strip():
        sys.exit("compress.py: step C would remove more than one paragraph")
    return s


# --- D: remove the Discussion paragraph that repeats the Section 4.3 numbers ------
def step_d(s):
    s, gone = cut(s, "%\\paragraph*{\\textit{Scalability}}\nFull replay processes about 24{,}000",
                  "not for high-throughput data-plane enforcement.", trail="\n\n")
    if "\n\n" in gone.strip():
        sys.exit("compress.py: step D would remove more than one paragraph")
    return s


# --- L4: no float-only column for the other single-column floats ---------------
L4A_LABELS = ("fig:gossip-sync", "fig:dag-setunion")
L4B_LABELS = L4A_LABELS + ("fig:permission-epoch", "alg:linearize", "tab:impl-mapping",
                           "tab:experiment-summary", "tab:workloads")


def step_l4a(s):
    for lab in L4A_LABELS:
        s = float_spec(s, lab, "[!htbp]", "[!htb]")
    return s


def step_l4b(s):
    for lab in L4B_LABELS:
        s = float_spec(s, lab, "[!htbp]", "[!htb]")
    return s


STEPS = {
    "L4a": ("Figures 4-5 (fig:gossip-sync, fig:dag-setunion): [!htbp] -> [!htb]", step_l4a),
    "L4b": ("All other single-column floats: [!htbp] -> [!htb]", step_l4b),
    "BIO": ("Biography macro: column breaks by penalties instead of a \\pagegoal test", step_bio),
    "L2": ("\\usepackage{xurl}: URL and DOI line breaks at any character", step_l2),
    "L3": ("Figure 2 (graphical abstract): width \\textwidth -> 0.85\\textwidth", step_l3),
    "A": ("Remove Figure 3 (user-facing journey) and its mention in Section 3", step_a),
    "B": ("Remove the four 'In plain terms' paraphrases after Theorems 1-4", step_b),
    "C": ("Remove the final Conclusion paragraph ('The practical takeaway ...')", step_c),
    "D": ("Remove the Discussion scalability recap ('Full replay processes about 24,000 ...')", step_d),
    "L1": ("Tables 10-13 (tab:e12-sync, tab:e6-replay, tab:e8-storage, tab:e9-memory): "
           "[!htbp] -> [!htb], no float-only column", step_l1),
}
RETAINED = ["BIO", "L1", "L4a", "A"]  # see CHANGELOG.md for the steps tried and not retained


def main(argv):
    steps, out = RETAINED, DST
    args = list(argv)
    if args and args[0] == "--steps":
        steps = [x for x in args[1].split(",") if x]
        args = args[2:]
    if args:
        out = pathlib.Path(args[0])
    s = SRC.read_text(encoding="utf-8")
    for sid in steps:
        s = STEPS[sid][1](s)
    out.write_text(s, encoding="utf-8")
    print(f"compress.py: applied {','.join(steps) or '(none)'} -> {out}")


if __name__ == "__main__":
    main(sys.argv[1:])
