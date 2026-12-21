#!/usr/bin/env python3
"""Test downloaded ACVP ML-KEM-1024 encapsulation, decapsulation and key checks."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from mlkem_keygen_json_test import decode, indexed

DEFAULT_VECTORS = Path(__file__).resolve().parent / 'acvp/v1.1.0.41/ML-KEM-encapDecap-FIPS203'
INPUTS = {'encapsulation': [('ek', 1568), ('m', 32)],
          'decapsulation': [('dk', 3168), ('c', 1568)],
          'encapsulationKeyCheck': [('ek', 1568)],
          'decapsulationKeyCheck': [('dk', 3168)]}
OUTPUTS = {'encapsulation': [('c', 1568), ('k', 32)],
           'decapsulation': [('k', 32)],
           'encapsulationKeyCheck': [], 'decapsulationKeyCheck': []}


def load_cases(folder):
    docs = {name: json.loads((folder/name).read_text(encoding='utf-8'))
            for name in ('prompt.json', 'expectedResults.json', 'internalProjection.json')}
    prompt = docs['prompt.json']
    for name, doc in docs.items():
        if (doc['algorithm'], doc['mode'], doc['revision'], doc['vsId']) != (
                'ML-KEM', 'encapDecap', 'FIPS203', prompt['vsId']):
            raise ValueError(f'{name}: inconsistent ACVP metadata')
    expected_groups = indexed(docs['expectedResults.json']['testGroups'], 'tgId', 'expected groups')
    projection_groups = indexed(docs['internalProjection.json']['testGroups'], 'tgId', 'projection groups')
    input_groups = indexed(prompt['testGroups'], 'tgId', 'prompt groups')
    cases, skipped = [], set()
    for tg, group in input_groups.items():
        if group['parameterSet'] != 'ML-KEM-1024':
            skipped.add(group['parameterSet'])
            continue
        op = group['function']
        if op not in INPUTS or group['testType'] != ('AFT' if op == 'encapsulation' else 'VAL'):
            raise ValueError(f'unsupported operation or test type: {op}')
        projection_group = projection_groups[tg]
        if (projection_group['parameterSet'], projection_group['function']) != ('ML-KEM-1024', op):
            raise ValueError('projection group metadata mismatch')
        expected = indexed(expected_groups[tg]['tests'], 'tcId', 'expected tests')
        projection = indexed(projection_group['tests'], 'tcId', 'projection tests')
        inputs = indexed(group['tests'], 'tcId', 'input tests')
        if set(inputs) != set(expected) or set(inputs) != set(projection):
            raise ValueError('prompt/expected/projection test IDs differ')
        for tc, test in inputs.items():
            case = {'tgId': tg, 'tcId': tc, 'op': op}
            for name, size in INPUTS[op] + OUTPUTS[op]:
                source = test if (name, size) in INPUTS[op] else expected[tc]
                # Negative key-check vectors can intentionally have a wrong key length.
                # Preserve those bytes and let the public API reject the actual length.
                if op.endswith('KeyCheck'):
                    if not isinstance(source[name], str) or len(source[name]) % 2:
                        raise ValueError(f'tcId={tc}: invalid key-check hex')
                    size = len(source[name]) // 2
                case[name] = decode(source[name], size, f'tcId={tc} {name}')
                if case[name] != decode(projection[tc][name], size, f'projection tcId={tc} {name}'):
                    raise ValueError(f'tcId={tc}: {name} differs from internalProjection.json')
            if op.endswith('KeyCheck'):
                passed = expected[tc]['testPassed']
                if type(passed) is not bool or type(projection[tc]['testPassed']) is not bool:
                    raise ValueError('testPassed must be a boolean')
                if passed != projection[tc]['testPassed']:
                    raise ValueError('key-check expected result differs from projection')
                case['testPassed'] = passed
            if op != 'encapsulation':
                case['reason'] = projection[tc].get('reason', '')
            cases.append(case)
    if not cases or len({c['tcId'] for c in cases}) != len(cases):
        raise ValueError('missing cases or duplicate ML-KEM-1024 tcId')
    if {c['op'] for c in cases} != set(INPUTS):
        raise ValueError('missing operation groups')
    return cases, sorted(skipped), {
        name: hashlib.sha256((folder/name).read_bytes()).hexdigest() for name in docs}


def planned_results(cases):
    sequence = [('single', 1, 0, c) for c in cases]
    for op in ('encapsulation', 'decapsulation'):
        group = [c for c in cases if c['op'] == op]
        for batch in (2, len(group), len(group)+8):
            sequence.extend(('batch', batch, i, group[i % len(group)]) for i in range(batch))
    return sequence


def check_results(path, cases):
    sequence = planned_results(cases)
    lines = path.read_text(encoding='ascii').splitlines()
    if len(lines) != len(sequence):
        raise ValueError(f'expected {len(sequence)} result rows; got {len(lines)}')
    results = []
    for line, (mode, batch, item, case) in zip(lines, sequence):
        fields = line.split()
        identity = [mode, str(batch), str(item), str(case['tcId']), case['op']]
        if len(fields) != 8 or fields[:5] != identity:
            raise ValueError('missing/reordered/invalid driver result')
        label = f'{case["op"]} {mode} batch={batch} item={item} tcId={case["tcId"]}'
        expected_rc = 0 if case.get('testPassed', True) else -2
        if int(fields[5]) != expected_rc:
            raise ValueError(f'{label}: expected return {expected_rc}, actual {fields[5]}')
        for name, value in [('c', fields[6]), ('k', fields[7])]:
            relevant = (name, 1568 if name == 'c' else 32) in OUTPUTS[case['op']]
            if not relevant:
                if value != '-':
                    raise ValueError(f'{label}: unexpected {name} output')
                continue
            actual = decode(value, 1568 if name == 'c' else 32, f'{label} {name}')
            expected = case[name]
            if actual != expected:
                offset = next(i for i, (a, b) in enumerate(zip(actual, expected)) if a != b)
                raise ValueError(f'{label} {name} mismatch at byte {offset}: '
                                 f'expected {expected[offset]:02x}, actual {actual[offset]:02x}')
        result = {'mode': mode, 'batch': batch, 'item': item, 'tgId': case['tgId'],
                  'tcId': case['tcId'], 'function': case['op'], 'return_code': int(fields[5]),
                  'result': 'passed'}
        if 'reason' in case:
            result['reason'] = case['reason']
        if 'testPassed' in case:
            result['key_valid'] = case['testPassed']
        results.append(result)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--driver', required=True, type=Path)
    parser.add_argument('--vectors', type=Path, default=DEFAULT_VECTORS)
    parser.add_argument('--report', type=Path, help='save verified per-case results and source SHA-256')
    args = parser.parse_args()
    try:
        cases, skipped, hashes = load_cases(args.vectors)
        counts = {op: sum(c['op'] == op for c in cases) for op in INPUTS}
        print(f'Loaded ML-KEM-1024 cases: {counts}', flush=True)
        print(f'Skipped unsupported parameter sets: {", ".join(skipped)}', flush=True)
        with tempfile.TemporaryDirectory(prefix='pqcuda-encapdecap-kat-') as temporary:
            input_path, output_path = Path(temporary)/'inputs.txt', Path(temporary)/'outputs.txt'
            rows = [f'PQCUDA_ENCAPDECAP_V1 {len(cases)}']
            for case in cases:
                values = [case[name].hex() or '-' for name, _ in INPUTS[case['op']]]
                if len(values) == 1:
                    values.append('-')
                rows.append(f'{case["op"]} {case["tcId"]} ' + ' '.join(values))
            input_path.write_text('\n'.join(rows)+'\n', encoding='ascii')
            completed = subprocess.run([str(args.driver.resolve()), str(input_path), str(output_path)],
                                       capture_output=True, text=True, timeout=300)
            if completed.returncode == 77:
                print('SKIP: CUDA GPU unavailable; no KAT results claimed')
                return 77
            if completed.returncode:
                raise RuntimeError(completed.stdout + completed.stderr)
            results = check_results(output_path, cases)
        report = {'algorithm': 'ML-KEM-1024', 'mode': 'encapDecap', 'revision': 'FIPS203',
                  'vectors_directory': str(args.vectors.resolve()), 'source_sha256': hashes,
                  'unique_cases': len(cases), 'case_counts': counts,
                  'result_rows': len(results), 'disposition': 'passed', 'results': results}
        if args.report:
            args.report.write_text(json.dumps(report, indent=2)+'\n', encoding='utf-8')
        print(f'PASS: {len(cases)} unique cases; {len(results)} checked results; '
              'ciphertexts, shared secrets and key-validation outcomes all match')
        return 0
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError) as error:
        print(f'FAIL: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
