#!/usr/bin/env python3
"""Compare CUDA ML-KEM-1024 KeyGen directly with downloaded ACVP JSON files."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

DEFAULT_VECTORS = Path(__file__).resolve().parent / 'acvp/v1.1.0.41/ML-KEM-keyGen-FIPS203'


def decode(value, size, label):
    if not isinstance(value, str) or len(value) != size * 2:
        raise ValueError(f'{label}: expected {size} bytes of hex')
    try:
        result = bytes.fromhex(value)
    except ValueError as error:
        raise ValueError(f'{label}: invalid hex') from error
    if len(result) != size:
        raise ValueError(f'{label}: invalid hex length')
    return result


def indexed(items, key, label):
    result = {}
    for item in items:
        identifier = item[key]
        if not isinstance(identifier, int) or identifier in result:
            raise ValueError(f'{label}: invalid/duplicate {key}={identifier}')
        result[identifier] = item
    return result


def load_cases(folder):
    docs = {name: json.loads((folder / name).read_text(encoding='utf-8'))
            for name in ('prompt.json', 'expectedResults.json', 'internalProjection.json')}
    prompt = docs['prompt.json']
    for name, doc in docs.items():
        if (doc['algorithm'], doc['mode'], doc['revision'], doc['vsId']) != (
                'ML-KEM', 'keyGen', 'FIPS203', prompt['vsId']):
            raise ValueError(f'{name}: inconsistent ACVP metadata')
    expected_groups = indexed(docs['expectedResults.json']['testGroups'], 'tgId', 'expected groups')
    projection_groups = indexed(docs['internalProjection.json']['testGroups'], 'tgId', 'projection groups')
    input_groups = indexed(prompt['testGroups'], 'tgId', 'prompt groups')
    cases = []
    skipped = []
    for tg, group in input_groups.items():
        if group['parameterSet'] != 'ML-KEM-1024':
            skipped.append(group['parameterSet'])
            continue
        if group['testType'] != 'AFT':
            raise ValueError('unsupported KeyGen test type')
        projection_group = projection_groups[tg]
        if projection_group['parameterSet'] != 'ML-KEM-1024':
            raise ValueError('projection parameter set mismatch')
        expected = indexed(expected_groups[tg]['tests'], 'tcId', 'expected tests')
        projection = indexed(projection_group['tests'], 'tcId', 'projection tests')
        inputs = indexed(group['tests'], 'tcId', 'input tests')
        if set(inputs) != set(expected) or set(inputs) != set(projection):
            raise ValueError('prompt/expected/projection test IDs differ')
        for tc, test in inputs.items():
            case = {'tgId': tg, 'tcId': tc}
            for name, size in [('d', 32), ('z', 32), ('ek', 1568), ('dk', 3168)]:
                source = test if name in ('d', 'z') else expected[tc]
                case[name] = decode(source[name], size, f'tcId={tc} {name}')
                if case[name] != decode(projection[tc][name], size, f'projection tcId={tc} {name}'):
                    raise ValueError(f'tcId={tc}: {name} differs from internalProjection.json')
            cases.append(case)
    if not cases or len({c['tcId'] for c in cases}) != len(cases):
        raise ValueError('missing cases or duplicate ML-KEM-1024 tcId')
    return cases, skipped, {name: hashlib.sha256((folder/name).read_bytes()).hexdigest() for name in docs}


def check_results(path, cases):
    sequence = [('single', 1, 0, case) for case in cases]
    for batch in (2, len(cases), len(cases)+8):
        sequence.extend(('batch', batch, i, cases[i % len(cases)]) for i in range(batch))
    lines = path.read_text(encoding='ascii').splitlines()
    if len(lines) != len(sequence):
        raise ValueError(f'expected {len(sequence)} result rows; got {len(lines)}')
    results = []
    for line, (mode, batch, item, case) in zip(lines, sequence):
        fields = line.split()
        if len(fields) != 6 or fields[:4] != [mode, str(batch), str(item), str(case['tcId'])]:
            raise ValueError('missing/reordered/invalid driver result')
        for field, value, size in [('ek', fields[4], 1568), ('dk', fields[5], 3168)]:
            actual = decode(value, size, f'result {field}')
            expected = case[field]
            if actual != expected:
                offset = next(i for i, (a, b) in enumerate(zip(actual, expected)) if a != b)
                raise ValueError(f'{mode} batch={batch} item={item} tcId={case["tcId"]} '
                                 f'{field} mismatch at byte {offset}: '
                                 f'expected {expected[offset]:02x}, actual {actual[offset]:02x}')
        results.append({'mode': mode, 'batch': batch, 'item': item,
                        'tgId': case['tgId'], 'tcId': case['tcId'], 'ek': 'passed', 'dk': 'passed'})
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--driver', required=True, type=Path, help='pqcuda_mlkem_keygen_driver executable')
    parser.add_argument('--vectors', type=Path, default=DEFAULT_VECTORS)
    parser.add_argument('--report', type=Path, help='write verified per-case results and source hashes as JSON')
    args = parser.parse_args()
    try:
        cases, skipped, hashes = load_cases(args.vectors)
        print(f'Loaded {len(cases)} ML-KEM-1024 KeyGen cases from {args.vectors}', flush=True)
        print(f'Skipped unsupported parameter sets: {", ".join(skipped)}', flush=True)
        with tempfile.TemporaryDirectory(prefix='pqcuda-keygen-kat-') as temporary:
            input_path, output_path = Path(temporary)/'inputs.txt', Path(temporary)/'outputs.txt'
            input_path.write_text(f'PQCUDA_KEYGEN_V1 {len(cases)}\n' + ''.join(
                f'{c["tcId"]} {c["d"].hex()} {c["z"].hex()}\n' for c in cases), encoding='ascii')
            completed = subprocess.run([str(args.driver.resolve()), str(input_path), str(output_path)],
                                       capture_output=True, text=True, timeout=300)
            if completed.returncode == 77:
                print('SKIP: CUDA GPU unavailable; no KAT results claimed')
                return 77
            if completed.returncode:
                raise RuntimeError(completed.stdout + completed.stderr)
            results = check_results(output_path, cases)
        report = {'algorithm': 'ML-KEM-1024', 'mode': 'keyGen', 'revision': 'FIPS203',
                  'vectors_directory': str(args.vectors.resolve()), 'source_sha256': hashes,
                  'unique_cases': len(cases), 'result_rows': len(results),
                  'disposition': 'passed', 'results': results}
        if args.report:
            args.report.write_text(json.dumps(report, indent=2)+'\n', encoding='utf-8')
        print(f'PASS: {len(cases)} single KeyGen cases; mixed batches 2/{len(cases)}/{len(cases)+8}; '
              f'{len(results)} results, ek=1568 and dk=3168 bytes all match')
        return 0
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError) as error:
        print(f'FAIL: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
