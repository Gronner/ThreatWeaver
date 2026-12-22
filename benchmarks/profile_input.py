"""Write the IR of a benchmark workload for `just flamegraph`."""

import argparse
import json
from pathlib import Path

import workload

from threatweaver._lower import lower_with_scales

# Services and whether the workload has the report rules.
CASES = {
    "analyze": (200, False),
    "report-small": (25, True),
    "report-large": (500, True),
}


def text(case: str) -> str:
    size, report = CASES[case]
    ir, _ = lower_with_scales(*workload.build(size, report=report))
    return json.dumps(ir, allow_nan=False)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=CASES)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.write_text(text(args.case), encoding="utf-8")


if __name__ == "__main__":
    main()
