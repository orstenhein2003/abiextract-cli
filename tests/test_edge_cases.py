import unittest

import abiextract


class EdgeCaseTests(unittest.TestCase):
    def test_fixed_array_type_is_preserved(self):
        item = {'name': 'batch', 'inputs': [{'type': 'address[2]'}]}
        self.assertEqual(abiextract.signature(item), 'batch(address[2])')

    def test_nested_tuple_round_trip(self):
        item = {
            'name': 'nested',
            'inputs': [
                {
                    'type': 'tuple',
                    'components': [
                        {'type': 'uint8'},
                        {'type': 'tuple', 'components': [{'type': 'bytes32'}]},
                    ],
                }
            ],
        }
        self.assertEqual(abiextract.signature(item), 'nested((uint8,(bytes32)))')

    def test_duplicate_events_collapse(self):
        event = {'type': 'event', 'name': 'Ping', 'inputs': []}
        abi = [event, dict(event)]
        self.assertEqual(len(abiextract.extract_events(abi)), 1)
