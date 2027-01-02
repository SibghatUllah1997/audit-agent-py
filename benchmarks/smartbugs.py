"""Score sibaudit against the labelled contracts of smartbugs-curated.

    git clone https://github.com/smartbugs/smartbugs-curated
    python benchmarks/smartbugs.py smartbugs-curated

A label counts as found only when a matching rule reports the labelled line itself.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

from sibaudit.scanner import scan_paths

RULES = {
    "reentrancy": {"A008"},
    "unchecked_low_level_calls": {"A002"},
    "arithmetic": {"A007"},
}


def labelled_lines(dataset: Path) -> dict[str, set[tuple[str, int]]]:
    labels: dict[str, set[tuple[str, int]]] = defaultdict(set)
    for entry in json.loads((dataset / "vulnerabilities.json").read_text()):
        for item in entry["vulnerabilities"]:
            for line in item["lines"]:
                labels[item["category"]].add((entry["path"], line))
    return labels


def scan_without_hints(dataset: Path) -> dict[str, set[tuple[str, int]]]:
    """Scan copies with the comments blanked: the dataset marks its bugs in comments."""
    found: dict[str, set[tuple[str, int]]] = defaultdict(set)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        for path in sorted((dataset / "dataset").rglob("*.sol")):
            text = path.read_text(encoding="utf-8", errors="replace")
            text = re.sub(r"/\*.*?\*/", lambda m: "\n" * m[0].count("\n"), text, flags=re.S)
            text = re.sub(r"//[^\n]*", "", text)
            copy = root / path.relative_to(dataset)
            copy.parent.mkdir(parents=True, exist_ok=True)
            copy.write_text(text, encoding="utf-8")
        for finding in scan_paths([str(root)]):
            where = finding.file_path.resolve().relative_to(root).as_posix()
            found[finding.code].add((where, finding.line_number))
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("dataset", type=Path)
    parser.add_argument("--min-recall", type=float, default=0.0, metavar="PERCENT")
    parser.add_argument("--missed", action="store_true", help="list the labels not found")
    args = parser.parse_args()

    labels = labelled_lines(args.dataset)
    found = scan_without_hints(args.dataset)
    ok = True
    for category, codes in RULES.items():
        want = labels[category]
        hits = want & set().union(*(found[code] for code in codes))
        recall = 100 * len(hits) / len(want)
        ok = ok and recall >= args.min_recall
        print(f"{category}: {len(hits)} of {len(want)} labelled lines ({recall:.0f}%)")
        if args.missed:
            for path, line in sorted(want - hits):
                print(f"  missed {path}:{line}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
