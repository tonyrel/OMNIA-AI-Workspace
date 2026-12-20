import copy, unittest
from app.core import hashchain as hc


def build(n=5):
    prev, out = hc.GENESIS_HASH, []
    for i in range(n):
        e = hc.seal(prev, {"id": i, "action": f"a{i}", "details": {"x": i, "tag": "é"}})
        out.append(e); prev = e["entry_hash"]
    return out


class ChainTests(unittest.TestCase):
    def test_valid_and_empty(self):
        self.assertTrue(hc.verify_chain(build()).ok)
        self.assertEqual(hc.verify_chain(build()).checked, 5)
        self.assertTrue(hc.verify_chain([]).ok)

    def test_modified_entry(self):
        chain = build(); chain[2]["details"]["x"] = 999
        r = hc.verify_chain(chain)
        self.assertFalse(r.ok); self.assertEqual(r.first_bad_index, 2)

    def test_deleted_entry(self):
        chain = build(); del chain[2]
        r = hc.verify_chain(chain)
        self.assertFalse(r.ok); self.assertEqual(r.first_bad_index, 2)

    def test_reordered_and_first_entry(self):
        chain = build(); chain[1], chain[2] = chain[2], chain[1]
        self.assertFalse(hc.verify_chain(chain).ok)
        chain = build()[1:]
        self.assertFalse(hc.verify_chain(chain).ok)
        self.assertTrue(hc.verify_chain(chain, start_hash=build()[0]["entry_hash"]).ok)

    def test_recomputed_hash_after_edit_still_breaks_next_link(self):
        chain = build(); chain[1]["action"] = "evil"
        chain[1]["entry_hash"] = hc.compute_entry_hash(chain[1]["prev_hash"], chain[1])
        r = hc.verify_chain(chain)
        self.assertFalse(r.ok); self.assertEqual(r.first_bad_index, 2)

    def test_key_order_irrelevant_and_input_not_mutated(self):
        a = {"b": 1, "a": 2}; before = copy.deepcopy(a)
        self.assertEqual(hc.compute_entry_hash(hc.GENESIS_HASH, a), hc.compute_entry_hash(hc.GENESIS_HASH, {"a": 2, "b": 1}))
        hc.seal(hc.GENESIS_HASH, a); self.assertEqual(a, before)

    def test_non_json_values_rejected(self):
        import datetime
        with self.assertRaises(TypeError):
            hc.seal(hc.GENESIS_HASH, {"when": datetime.datetime.now()})
        with self.assertRaises(ValueError):
            hc.seal(hc.GENESIS_HASH, {"x": float("nan")})


if __name__ == "__main__":
    unittest.main()
