import json
import tempfile
import unittest
from pathlib import Path

import abiextract


TRANSFER_FUNCTION = {
    'type': 'function',
    'name': 'transfer',
    'inputs': [{'name': 'to', 'type': 'address'}, {'name': 'amount', 'type': 'uint256'}],
    'outputs': [{'name': '', 'type': 'bool'}],
}

TRANSFER_EVENT = {
    'type': 'event',
    'name': 'Transfer',
    'inputs': [
        {'name': 'from', 'type': 'address', 'indexed': True},
        {'name': 'to', 'type': 'address', 'indexed': True},
        {'name': 'value', 'type': 'uint256', 'indexed': False},
    ],
}


class KeccakTests(unittest.TestCase):
    def test_transfer_selector(self):
        digest = abiextract.keccak_256(b'transfer(address,uint256)')
        self.assertEqual(digest.hex()[:8], 'a9059cbb')

    def test_transfer_event_topic(self):
        digest = abiextract.keccak_256(b'Transfer(address,address,uint256)')
        self.assertEqual(
            digest.hex(),
            'ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef',
        )


class SignatureTests(unittest.TestCase):
    def test_uint_alias_is_canonicalized(self):
        item = {'name': 'setLimit', 'inputs': [{'type': 'uint'}]}
        self.assertEqual(abiextract.signature(item), 'setLimit(uint256)')

    def test_tuple_components_are_expanded(self):
        item = {
            'name': 'fill',
            'inputs': [
                {
                    'type': 'tuple[]',
                    'components': [{'type': 'address'}, {'type': 'uint256'}],
                }
            ],
        }
        self.assertEqual(abiextract.signature(item), 'fill((address,uint256)[])')

    def test_tuple_without_components_fails(self):
        item = {'name': 'bad', 'inputs': [{'type': 'tuple'}]}
        with self.assertRaises(abiextract.AbiError):
            abiextract.signature(item)


class ExtractTests(unittest.TestCase):
    def test_selectors_and_events(self):
        abi = [TRANSFER_FUNCTION, TRANSFER_EVENT]
        selectors = abiextract.extract_selectors(abi)
        events = abiextract.extract_events(abi)
        self.assertEqual(selectors[0]['selector'], '0xa9059cbb')
        self.assertEqual(selectors[0]['signature'], 'transfer(address,uint256)')
        self.assertEqual(
            events[0]['topic'],
            '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef',
        )
        self.assertFalse(events[0]['anonymous'])

    def test_duplicate_signatures_collapse(self):
        abi = [TRANSFER_FUNCTION, dict(TRANSFER_FUNCTION)]
        self.assertEqual(len(abiextract.extract_selectors(abi)), 1)

    def test_anonymous_event_is_marked(self):
        abi = [{'type': 'event', 'name': 'Ping', 'inputs': [], 'anonymous': True}]
        events = abiextract.extract_events(abi)
        self.assertTrue(events[0]['anonymous'])
        self.assertEqual(len(events[0]['topic']), 66)


class LoadTests(unittest.TestCase):
    def test_object_with_abi_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'token.abi.json'
            path.write_text(json.dumps({'abi': [TRANSFER_FUNCTION]}), encoding='utf-8')
            abi = abiextract.load_abi(path)
            self.assertEqual(len(abi), 1)

    def test_invalid_document_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'bad.json'
            path.write_text('{}', encoding='utf-8')
            with self.assertRaises(abiextract.AbiError):
                abiextract.load_abi(path)
