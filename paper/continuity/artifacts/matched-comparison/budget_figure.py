"""Render the matched Continuity budget comparison from the frozen native results.

Place this file beside analysis.json. Running it prints the complete TeX figure.
Use --check with the manuscript module to verify the embedded figure verbatim.
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

SCHEDULES = {
    "alternating": "Alternating", "lossy": "Lossy", "reordered": "Reordered",
    "duplicates": "Duplicates", "asymmetric": "Asymmetric",
    "offline_then_exchange": "Offline then exchange", "one_way": "One way",
}
SOURCE_HASH = "588fd79e8b3fa0d1681bd56dd93162a8f64d20c86c1303e29faf58f1333a0be4"
FIGURE = r"""\begin{figure}[t]
\centering
\begin{tikzpicture}[x={0.081\linewidth},y=4.2mm,
    every node/.style={font=\scriptsize,inner sep=1pt}]
  \definecolor{budgetTeal}{RGB}{0,109,119}
  \definecolor{budgetOchre}{RGB}{158,75,0}
  \node[anchor=west,font=\scriptsize\bfseries] at (0,8.7) {Send budget};
  \fill[budgetTeal] (2.8,8.7) circle[radius=1.75pt];
  \node[anchor=west] at (3.03,8.7) {32};
  \node[draw=budgetOchre,thick,fill=white,minimum size=3.5pt,inner sep=0pt]
       at (4.22,8.7) {};
  \node[anchor=west] at (4.45,8.7) {64};
  \node[anchor=west,font=\scriptsize\bfseries] at (0,7.5) {Schedule};
  \node[font=\scriptsize\bfseries] at (4.78,7.5) {Messages delivered};
  \node[font=\scriptsize\bfseries] at (10.02,7.5) {Keys reconstructed};
  \foreach \x/\tick in {2.9/0,4.8/400,6.7/800,8.1/0,10.0/64,11.9/128}{
    \draw[black!17] (\x,0.45) -- (\x,6.7);
    \node[anchor=north] at (\x,0.35) {\tick};
  }
  \foreach \labeltext/\row/\dsmall/\dlarge/\ksmall/\klarge in {
@ROWS@
  }{
    \node[anchor=west] at (0,\row) {\labeltext};
    \foreach \offset/\scale/\smallvalue/\largevalue in
        {2.9/800/\dsmall/\dlarge,8.1/128/\ksmall/\klarge}{
      \coordinate (small) at ({\offset+3.8*\smallvalue/\scale},{\row+0.12});
      \coordinate (large) at ({\offset+3.8*\largevalue/\scale},{\row-0.12});
      \draw[black!45,line width=.5pt] (small) -- (large);
      \fill[budgetTeal] (small) circle[radius=1.75pt];
      \node[draw=budgetOchre,thick,fill=white,minimum size=3.5pt,inner sep=0pt]
           at (large) {};
    }
  }
\end{tikzpicture}
\caption{Delivery and exposure in seven matched schedules. Each run offers
2,048 requests. The left panel counts completed deliveries. The right panel
counts distinct post-capture message keys reconstructed from the owner-A
snapshot. Under one-way traffic all 31 or 63 post-capture commitments are
exposed, although only 32 or 64 requests are delivered.}
\label{fig:budget-delivery-exposure}
\end{figure}"""


def render(source):
    data = source.read_bytes()
    if hashlib.sha256(data).hexdigest() != SOURCE_HASH:
        raise ValueError("unexpected matched-result source digest")
    pairs = {}
    for row in json.loads(data):
        if row["profile"] not in ("continuity-32", "continuity-64"):
            continue
        key = row["scenario"], row["profile"]
        if key in pairs or row["offered"] != 2048:
            raise ValueError(f"unexpected matched case: {key}")
        pairs[key] = row
    if len(pairs) != 2 * len(SCHEDULES):
        raise ValueError("incomplete native results")
    rows = []
    for index, (schedule, label) in enumerate(SCHEDULES.items()):
        small, large = (pairs[schedule, f"continuity-{b}"] for b in (32, 64))
        values = [label, 6.5-index, small["delivered"], large["delivered"],
                  small["derived_owner_A"], large["derived_owner_A"]]
        rows.append("    " + "/".join(map(str, values)))
    return FIGURE.replace("@ROWS@", ",\n".join(rows))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    default_source = Path(__file__).resolve().parent / "sources/results-49.json"
    parser.add_argument("--source", type=Path, default=default_source)
    parser.add_argument("--check", type=Path, help="manuscript .tex containing the figure")
    opts = parser.parse_args()
    figure = render(opts.source)
    if opts.check:
        if opts.check.read_text().count(figure) != 1:
            sys.exit("matched budget figure differs from the checked source")
    else:
        print(figure)
