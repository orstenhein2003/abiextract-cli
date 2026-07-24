# abiextract-cli

Small stdlib-only tool for reading an Ethereum ABI JSON file and printing the four-byte function selectors and 32-byte event topic hashes. It is meant for shell inspection, diffing ABIs, and quick checks before wiring calls into scripts.

## What it does
- Reads a top-level ABI array or an object with an `abi` array.
- Canonicalizes `uint`/`int` to `uint256`/`int256` and expands tuple components into signature form.
- Prints selectors as `0x` plus eight hex characters.
- Prints event topics as the full Keccak-256 signature hash.
- Marks anonymous events in text output; the topic hash is still calculated from the signature.

## Usage
```sh
python -m abiextract token.abi.json --selectors
python -m abiextract token.abi.json --events
python -m abiextract token.abi.json --selectors --events --json
```
Without `--selectors` or `--events`, both lists are printed. `--json` emits an object with `selectors` and/or `events` arrays.

Sample selector line:
```
0xa9059cbb  transfer(address,uint256)
```

## Edge cases
- Duplicate signatures are collapsed by signature, so overloaded names remain distinct.
- A malformed tuple without components fails with exit code 2.
- Missing or invalid JSON is reported on stderr and also exits 2.
- Event entries with `anonymous: true` still produce a topic hash for reference.

## Tests
```sh
python -m unittest discover -s tests -t .
```

## Caveats
Keccak-256 is implemented locally because the standard library exposes SHA3-256, which uses different padding and does not match Ethereum hashes. The tool does not validate ABI semantic correctness beyond the fields it reads.
