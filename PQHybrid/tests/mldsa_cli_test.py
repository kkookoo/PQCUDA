"""Run with private temporary files, including cross-process verification."""
from pathlib import Path
import subprocess
import sys
import tempfile

cli = Path(sys.argv[1]).resolve()
for mode in (44, 65, 87):
    with tempfile.TemporaryDirectory() as tmp:
        def run(op, lines=""):
            return subprocess.run([cli], cwd=tmp, text=True, check=True,
                                  input=f"1\n2\n{mode}\n{op}\n1\n3\n{lines}",
                                  stdout=subprocess.PIPE).stdout
        run(1)
        run(2, f"test\n@mldsa{mode}_private_key.hex\n")
        out = run(3, f"test\n@mldsa{mode}_public_key.hex\n@mldsa{mode}_signature.hex\n")
        if "All signatures: VALID" not in out:
            raise RuntimeError(out)
        print(f"ML-DSA-{mode} CLI passed")
