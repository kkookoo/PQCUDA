"""ML-DSA and HashML-DSA ACVP. Download once with --download, then run offline."""
import argparse
import json
import subprocess
import urllib.request
from pathlib import Path

REV = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
BASE = f"https://raw.githubusercontent.com/usnistgov/ACVP-Server/{REV}/gen-val/json-files"
parser = argparse.ArgumentParser()
parser.add_argument("driver")
parser.add_argument("directory", type=Path)
parser.add_argument("--download", action="store_true")
args = parser.parse_args()


def load(op, name):
    file = args.directory / f"{op}{name}.json"
    if args.download:
        file.parent.mkdir(parents=True, exist_ok=True)
        urllib.request.urlretrieve(f"{BASE}/ML-DSA-{op}-FIPS204/{name}.json", file)
    return json.loads(file.read_bytes())["testGroups"]


failed = 0
for op in ("keyGen", "sigGen", "sigVer"):
    expected = {(g["tgId"], t["tcId"]): t for g in load(op, "expectedResults") for t in g["tests"]}
    cases = {s: [] for s in (44, 65, 87)}
    prehashed = dict.fromkeys(cases, 0)
    for g in load(op, "prompt"):
        mode = int(g["parameterSet"].split("-")[-1])
        interface = 2 if g.get("externalMu") else int(g.get("signatureInterface") == "internal")
        for t in g["tests"]:
            key = g["tgId"], t["tcId"]
            result = expected.pop(key)
            alg = "-"
            if g.get("preHash") == "preHash":
                prehashed[mode] += 1
                alg = t["hashAlg"]
            data = {**t, **result}
            fields = [data.get(k) or "-" for k in ("seed" if op == "keyGen" else "rnd",
                      "pk", "sk", "mu" if interface == 2 else "message", "context", "signature")]
            line = [mode, op, interface, int(g.get("deterministic", False)), alg, *fields,
                    int(result["testPassed"]) if op == "sigVer" else 1]
            cases[mode].append((key, " ".join(map(str, line))))
    if expected:
        raise ValueError("Unmatched ACVP results")
    for mode, rows in cases.items():
        required = {"keyGen": 0, "sigGen": 30, "sigVer": 15}
        if prehashed[mode] != required[op]:
            raise ValueError(f"Unexpected HashML-DSA count for {mode} {op}")
        if not rows:
            raise ValueError("Missing parameter set")
        proc = subprocess.run([args.driver], input="".join(line + "\n" for _, line in rows),
                              text=True, stdout=subprocess.PIPE, check=True)
        outputs = proc.stdout.splitlines()
        if len(outputs) != len(rows):
            raise ValueError("Missing driver results")
        errors = [k for (k, _), out in zip(rows, outputs) if out != "PASS"]
        failed += len(errors)
        print(mode, op, f"total={len(rows)} pass={len(rows)-len(errors)}",
              f"fail={len(errors)} preHash={prehashed[mode]}", errors[:5], flush=True)
raise SystemExit(bool(failed))
