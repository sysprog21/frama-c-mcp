#!/usr/bin/env bash
# Local prototype regression measured on Frama-C 33.0 with Alt-Ergo 2.6.3.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec env -u PYTHONOPTIMIZE python3 - "$root" << 'PY'
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(sys.argv[1])
report = root / "scripts/eva-wp-report.sh"
fixtures = root / "tests/fixtures/eva-wp-report"


def run(harness):
    args = ["modular", "scale"] if harness is None else ["harness", "main", fixtures / harness]
    return json.loads(subprocess.check_output([report, *args, fixtures / "lib.c"], text=True))


def overflow(result):
    return [row for row in result["properties"]
            if row["function"] == "scale" and row["kind"] == "signed_overflow"]


with ThreadPoolExecutor(max_workers=3) as pool:
    valid, invalid, modular = pool.map(run, ["harness-valid.c", "harness-invalid.c", None])
for result in [valid, invalid, modular]:
    expected_sources = set(result["source_files"])
    assert result["properties"], result
    assert all(row["file"] in expected_sources for row in result["properties"]), result
for result in [valid, invalid]:
    assert {"main", "scale"} <= set(result["observed_functions"]), result
    assert any(row["function"] == "unused" and row["after_wp"] == "Dead" for row in result["properties"]), result

safe = overflow(valid)
assert len(safe) == 2 and all(row["valid_after"] == "Eva" for row in safe), safe
termination = [row for row in valid["properties"]
               if row["function"] == "scale" and row["kind"] == "termination clause"]
assert len(termination) == 1 and termination[0]["after_wp"] == "Valid", termination
assert termination[0]["after_eva"] is None and termination[0]["valid_after"] is None, termination
unsafe = overflow(invalid)
assert len(unsafe) == 2, unsafe
assert [row["predicate"] for row in unsafe if row["after_wp"] not in {"Valid", "Dead"}] == ["x * 2 ≤ 2147483647"], unsafe
unknown = overflow(modular)
assert len(unknown) == 2 and all(row["after_wp"] not in {"Valid", "Dead"} for row in unknown), unknown
assert modular["observed_functions"] is None and all(row["function"] == "scale" for row in modular["properties"])

called = json.loads(subprocess.check_output(
    [report, "harness", "entry", fixtures / "harness-called.c"], text=True))
assert called["observed_functions"] == ["entry"], called
postconditions = [row for row in called["properties"]
                  if row["function"] == "entry" and row["kind"] == "postcondition"
                  and row["after_eva"] == "Unknown"]
assert len(postconditions) == 2 and all(row["valid_after"] == "WP" for row in postconditions), postconditions
behaviors = {row["kind"]: row["predicate"] for row in called["properties"]
             if row["function"] == "entry" and row["kind"] in {"complete behaviors", "disjoint behaviors"}}
assert behaviors == {
    "complete behaviors": "complete\n negative, nonnegative",
    "disjoint behaviors": "disjoint\n negative, nonnegative",
}, behaviors

with tempfile.TemporaryDirectory() as work:
    source = Path(work, "called-main.c")
    source.write_text(
        "int identity(int x) { return x; }\n"
        "int main(void) { return identity(3) + 1; }\n"
        "int caller(void) { return main(); }\n",
        encoding="utf-8",
    )
    called_main = json.loads(subprocess.check_output([report, "harness", "main", source], text=True))
    assert set(called_main["observed_functions"]) == {"identity", "main"}, called_main
    assert any(row["function"] == "main" and row["kind"] == "termination clause" and row["after_wp"] == "Valid"
               for row in called_main["properties"]), called_main
    carried = [row for row in called_main["properties"] if row["kind"] == "signed_overflow"]
    assert len(carried) == 1 and carried[0]["after_wp"] == "Unknown", carried
    assert carried[0]["status"] == "Valid" and carried[0]["valid_after"] == "Eva", carried

    source = Path(work, "ambiguous-assertions.c")
    source.write_text(
        "int entry(void) {\n"
        "    int x = 0; /*@ assert x == 0; */ x = 1; /*@ assert x == 0; */ return x;\n"
        "}\n"
        "int main(void) { return entry(); }\n",
        encoding="utf-8",
    )
    ambiguous = json.loads(subprocess.check_output([report, "harness", "entry", source], text=True))
    assertions = [row for row in ambiguous["properties"] if row["kind"] == "user assertion"]
    assert len(assertions) == 4 and all(row["valid_after"] is None for row in assertions), assertions
    assert {
        (row["after_eva"], row["after_wp"], row["status"]) for row in assertions
    } == {
        (None, "Valid", "Valid"),
        (None, "Unknown", "Unknown"),
        ("Valid", None, "Valid"),
        ("Invalid or unreachable", None, "Invalid or unreachable"),
    }, assertions

print("eva-wp-report: harness, modular, attribution and multiline cases ok")
PY
