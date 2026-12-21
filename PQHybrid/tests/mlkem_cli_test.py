#!/usr/bin/env python3
"""Exercise the installed-style shared/static CLIs with OS randomness and ACVP inputs."""
from pathlib import Path
import hashlib
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()
fixtures = Path(sys.argv[2]).resolve()
rows = [line.split() for line in fixtures.read_text().splitlines() if line and not line.startswith('#')]
decap = [r for r in rows if r[0] == 'decapsulation']

with tempfile.TemporaryDirectory(prefix='pqcuda-mlkem-cli-') as directory:
    work = Path(directory)

    def run(op, batch, inputs=''):
        result = subprocess.run([str(binary)], input=f'1\n1\n1\n{op}\n1\n{batch}\n'+inputs,
                                text=True, cwd=work, capture_output=True, timeout=120)
        if result.returncode:
            raise RuntimeError(result.stdout + result.stderr)
        assert 'ML-KEM-1024' in result.stdout

    for batch in [1, 3]:
        run(1, batch)
        keys = bytes.fromhex((work/'mlkem1024_public_key.hex').read_text())
        secret = bytes.fromhex((work/'mlkem1024_private_key.hex').read_text())
        assert len(keys) == 1568*batch and len(secret) == 3168*batch
        for i in range(batch):
            ek = keys[i*1568:(i+1)*1568]
            dk = secret[i*3168:(i+1)*3168]
            assert dk[1536:3104] == ek and dk[3104:3136] == hashlib.sha3_256(ek).digest()
            for p in range(0,1536,3):
                assert (ek[p] | ((ek[p+1]&15)<<8)) < 3329
                assert ((ek[p+1]>>4) | (ek[p+2]<<4)) < 3329
        run(2,batch,'@mlkem1024_public_key.hex\n')
        run(3,batch,'@mlkem1024_ciphertext.hex\n@mlkem1024_private_key.hex\n')
        assert (work/'mlkem1024_shared_key_encap.hex').read_bytes() == (work/'mlkem1024_shared_key_decap.hex').read_bytes()
        # Official mixed acceptance/rejection cases through CLI file loading.
        cases = decap[:batch]
        (work/'official_dk.hex').write_text('\n'.join(r[2] for r in cases))
        (work/'official_c.hex').write_text('\n'.join(r[3] for r in cases))
        run(3,batch,'@official_c.hex\n@official_dk.hex\n')
        assert bytes.fromhex((work/'mlkem1024_shared_key_decap.hex').read_text()) == b''.join(bytes.fromhex(r[4]) for r in cases)
    print(f'PASS: {binary.name}, OS RNG keygen/encaps/decaps and ACVP CLI decaps, batches 1/3')
