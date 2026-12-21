#!/usr/bin/env python3
"""Extract all ML-KEM-1024 cases from NIST ACVP internalProjection JSONs.
Usage: import_mlkem_acvp.py keygen.json encapdecap.json output.txt
Source URLs and input SHA-256 digests are embedded in the output.
"""
import hashlib
import json
from pathlib import Path
import sys


def main():
    keygen, encapdecap, destination = map(Path, sys.argv[1:])
    lines = ['# NIST ACVP FIPS203 ML-KEM-1024; full parameter-set subsets']
    for source, category in [(keygen, 'keyGen'), (encapdecap, 'encapDecap')]:
        lines += [f'# https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/ML-KEM-{category}-FIPS203',
                  f'# internalProjection.json SHA256 {hashlib.sha256(source.read_bytes()).hexdigest()}']
        for group in json.loads(source.read_bytes())['testGroups']:
            if group['parameterSet'] != 'ML-KEM-1024':
                continue
            function = group.get('function', 'keygen')
            for test in group['tests']:
                if function == 'keygen':
                    fields = ['d', 'z', 'ek', 'dk']
                elif function == 'encapsulation':
                    fields = ['m', 'ek', 'dk', 'c', 'k']
                elif function == 'decapsulation':
                    fields = ['dk', 'c', 'k']
                else:
                    fields = ['ek' if function == 'encapsulationKeyCheck' else 'dk']
                values = [test[f] for f in fields]
                if 'testPassed' in test:
                    values.append(str(int(test['testPassed'])))
                if function == 'decapsulation':
                    values.append(str(int(test['reason'] == 'modified ciphertext')))
                lines.append(' '.join([function, str(test['tcId'])] + values))
    destination.write_text('\n'.join(lines) + '\n')


if __name__ == '__main__':
    main()
