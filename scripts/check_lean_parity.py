"""Compare the exact Lean executable output with the two existing classifiers."""
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from sam import classify

CASES = {
    "skipped": [12, 11, 0, 1, 0],
    "clean": [12, 12, 0, 0, 0],
    "failed": [12, 10, 2, 0, 1],
    "partial": [12, 11, None, None, 0],
    "inconsistent": [12, 11, 0, 0, 0],
    "missingExit": [12, 12, 0, 0, None],
    "masked": [12, 10, 2, 0, 0],
}
FIELDS = ("expected", "passed", "failed", "skipped", "exit_code")
KEYS = ("H1", "H2", "H3", "H4")

def reports():
    return {name: {k: v for k, v in zip(FIELDS, values) if v is not None}
            for name, values in CASES.items()}

def main():
    import json
    lean = subprocess.check_output(
        [str(ROOT / ".lake/build/bin/sam_demo"), "--fixtures"], text=True, cwd=ROOT
    )
    actual = {}
    for line in lean.splitlines():
        name, states = line.split(":", 1)
        if name in actual:
            raise AssertionError(f"duplicate Lean fixture: {name}")
        actual[name] = states.split(",")
    rs = reports()
    python_result = {
        name: [classify(report)["hypotheses"][k] for k in KEYS]
        for name, report in rs.items()
    }
    node = r"""
const fs = require("node:fs"), vm = require("node:vm");
const html = fs.readFileSync("index.html", "utf8");
const script = html.match(/<script>\s*([\s\S]*?)<\/script>/)[1];
const marker = script.lastIndexOf("(function ui()");
if (marker < 0) throw Error("UI entry point missing");
const context = vm.createContext({reports: JSON.parse(fs.readFileSync(0, "utf8"))});
const output = vm.runInContext(script.slice(0, marker) +
  '\nObject.fromEntries(Object.entries(reports).map(([k,v]) => [k, Object.values(classify(v).hypotheses)]))', context);
process.stdout.write(JSON.stringify(output));
"""
    browser_result = json.loads(subprocess.check_output(
        ["node", "-e", node], input=json.dumps(rs), text=True, cwd=ROOT
    ))
    if actual != python_result or actual != browser_result:
        raise AssertionError(json.dumps({"lean": actual, "python": python_result,
                                         "browser": browser_result}, indent=2))
    print(f"PASS: {len(actual)} fixtures / {len(actual)*len(KEYS)} hypothesis values agree across Lean, Python and browser classifier.")

if __name__ == "__main__":
    main()
