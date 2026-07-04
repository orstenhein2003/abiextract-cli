'''Extract Ethereum function selectors and event topics from ABI JSON.'''

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Iterable

MASK = (1 << 64) - 1
RATE = 136

ROTATION = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]

ROUND_CONSTANTS = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
]


class AbiError(ValueError):
    '''Raised when an ABI file cannot be interpreted.'''


def _rol(value: int, shift: int) -> int:
    shift %= 64
    if shift == 0:
        return value
    return ((value << shift) | (value >> (64 - shift))) & MASK


def _keccak_f(state: list[int]) -> None:
    for round_constant in ROUND_CONSTANTS:
        columns = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
        deltas = [columns[(x - 1) % 5] ^ _rol(columns[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= deltas[x]
        lanes = [0] * 25
        for x in range(5):
            for y in range(5):
                lanes[y + 5 * ((2 * x + 3 * y) % 5)] = _rol(state[x + 5 * y], ROTATION[x][y])
        for x in range(5):
            for y in range(5):
                left = lanes[((x + 1) % 5) + 5 * y]
                right = lanes[((x + 2) % 5) + 5 * y]
                state[x + 5 * y] = lanes[x + 5 * y] ^ ((~left) & right)
        state[0] ^= round_constant


def keccak_256(data: bytes) -> bytes:
    '''Return the Ethereum Keccak-256 digest for data.'''
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError('data must be bytes')
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % RATE != RATE - 1:
        padded.append(0)
    padded.append(0x80)
    state = [0] * 25
    for offset in range(0, len(padded), RATE):
        block = padded[offset:offset + RATE]
        for lane in range(RATE // 8):
            state[lane] ^= int.from_bytes(block[lane * 8:(lane + 1) * 8], 'little')
        _keccak_f(state)
    return b''.join(lane.to_bytes(8, 'little') for lane in state[:4])


def _canonical_type(param: dict[str, Any]) -> str:
    if not isinstance(param, dict):
        raise AbiError('ABI input entries must be objects')
    type_name = param.get('type')
    if not isinstance(type_name, str) or not type_name:
        raise AbiError('ABI input is missing a type')
    if type_name.startswith('tuple'):
        components = param.get('components')
        if not isinstance(components, list):
            raise AbiError(f'tuple type {type_name!r} is missing components')
        inner = ','.join(_canonical_type(component) for component in components)
        return f'({inner}){type_name[5:]}'
    if type_name == 'uint':
        return 'uint256'
    if type_name == 'int':
        return 'int256'
    return type_name


def signature(item: dict[str, Any]) -> str:
    '''Build the canonical signature for a function or event ABI entry.'''
    name = item.get('name')
    if not isinstance(name, str) or not name:
        raise AbiError('ABI entry is missing a name')
    inputs = item.get('inputs', [])
    if not isinstance(inputs, list):
        raise AbiError(f'ABI entry {name!r} has invalid inputs')
    types = ','.join(_canonical_type(param) for param in inputs)
    return f'{name}({types})'


def load_abi(path: Path) -> list[dict[str, Any]]:
    '''Read an ABI array from a JSON file.'''
    try:
        raw = path.read_text(encoding='utf-8')
    except OSError as exc:
        raise AbiError(f'cannot read {path}: {exc}') from exc
    try:
        document = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise AbiError(f'invalid JSON in {path}: {exc}') from exc
    if isinstance(document, dict):
        document = document.get('abi')
    if not isinstance(document, list):
        raise AbiError('ABI document must be an array or an object with an abi array')
    entries = []
    for entry in document:
        if not isinstance(entry, dict):
            raise AbiError('ABI entries must be objects')
        entries.append(entry)
    return entries


def _unique_by_signature(entries: Iterable[dict[str, Any]]) -> list[tuple[dict[str, Any], str]]:
    seen: set[str] = set()
    unique = []
    for entry in entries:
        sig = signature(entry)
        if sig in seen:
            continue
        seen.add(sig)
        unique.append((entry, sig))
    return unique


def extract_selectors(abi: list[dict[str, Any]]) -> list[dict[str, Any]]:
    '''Return selector records for function entries.'''
    functions = [entry for entry in abi if entry.get('type') == 'function']
    results = []
    for entry, sig in _unique_by_signature(functions):
        digest = keccak_256(sig.encode('utf-8'))
        results.append({'name': entry['name'], 'signature': sig, 'selector': '0x' + digest.hex()[:8]})
    return results


def extract_events(abi: list[dict[str, Any]]) -> list[dict[str, Any]]:
    '''Return topic records for event entries.'''
    events = [entry for entry in abi if entry.get('type') == 'event']
    results = []
    for entry, sig in _unique_by_signature(events):
        digest = keccak_256(sig.encode('utf-8'))
        results.append({
            'name': entry['name'],
            'signature': sig,
            'topic': '0x' + digest.hex(),
            'anonymous': bool(entry.get('anonymous', False)),
        })
    return results


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog='abiextract',
        description='Extract function selectors and event topics from an ABI JSON file.',
    )
    parser.add_argument('abi_file', type=Path, help='path to an ABI JSON file')
    parser.add_argument('--selectors', action='store_true', help='print function selectors')
    parser.add_argument('--events', action='store_true', help='print event topic hashes')
    parser.add_argument('--json', action='store_true', help='emit JSON instead of text')
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        abi = load_abi(args.abi_file)
    except AbiError as exc:
        print(f'abiextract: {exc}', file=sys.stderr)
        return 2
    want_selectors = args.selectors or not args.events
    want_events = args.events or not args.selectors
    output: dict[str, list[dict[str, Any]]] = {}
    if want_selectors:
        output['selectors'] = extract_selectors(abi)
    if want_events:
        output['events'] = extract_events(abi)
    if args.json:
        print(json.dumps(output, indent=2))
        return 0
    if want_selectors:
        for item in output['selectors']:
            print('{}  {}'.format(item['selector'], item['signature']))
    if want_selectors and want_events and output['selectors'] and output['events']:
        print()
    if want_events:
        for item in output['events']:
            suffix = '  anonymous' if item['anonymous'] else ''
            print('{}  {}{}'.format(item['topic'], item['signature'], suffix))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
