import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path

import abiextract


ABI = [
    {'type': 'function', 'name': 'transfer', 'inputs': [{'type': 'address'}, {'type': 'uint256'}]},
    {'type': 'event', 'name': 'Transfer', 'inputs': [{'type': 'address'}, {'type': 'address'}, {'type': 'uint256'}]},
]


class CliTests(unittest.TestCase):
    def test_selector_text_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'token.abi.json'
            path.write_text(json.dumps(ABI), encoding='utf-8')
            out = StringIO()
            with redirect_stdout(out):
                code = abiextract.main([str(path), '--selectors'])
            self.assertEqual(code, 0)
            self.assertEqual(out.getvalue().strip(), '0xa9059cbb  transfer(address,uint256)')

    def test_json_output_contains_events(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'token.abi.json'
            path.write_text(json.dumps(ABI), encoding='utf-8')
            out = StringIO()
            with redirect_stdout(out):
                code = abiextract.main([str(path), '--events', '--json'])
            self.assertEqual(code, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload['events'][0]['name'], 'Transfer')

    def test_missing_file_exits_two(self):
        err = StringIO()
        with redirect_stderr(err):
            code = abiextract.main(['missing.abi.json'])
        self.assertEqual(code, 2)
        self.assertIn('cannot read', err.getvalue())
