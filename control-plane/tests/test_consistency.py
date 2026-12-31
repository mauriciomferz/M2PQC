from __future__ import annotations

import copy
import unittest

from m2pqc.transparency import MerkleTransparencyLog

from .helpers import Harness


class ConsistencyProofTests(unittest.TestCase):
    def setUp(self):
        self.h = Harness()
        self.log = MerkleTransparencyLog(self.h.root / "consistency.db", "consistency-log")
        self.signer = lambda payload: self.h.hsm.sign("dev-transparency", payload, "Ed25519")
        for index in range(40):
            self.log.append({"eventId": f"event-{index}", "value": index}, self.signer)

    def tearDown(self):
        self.h.close()

    def test_every_checkpoint_pair_verifies_independently(self):
        for from_size in range(1, 41):
            for to_size in range(from_size, 41):
                with self.subTest(from_size=from_size, to_size=to_size):
                    old = self.log.checkpoint_at_size(from_size)
                    new = self.log.checkpoint_at_size(to_size)
                    proof = self.log.consistency_proof(from_size, to_size)
                    self.assertTrue(self.log.verify_consistency(proof, old["rootHash"], new["rootHash"]))
                    self.assertLessEqual(len(proof["path"]), 16)

    def test_tampered_consistency_nodes_fail(self):
        old = self.log.checkpoint_at_size(3)
        new = self.log.checkpoint_at_size(8)
        original = self.log.consistency_proof(3, 8)
        self.assertTrue(self.log.verify_consistency(original, old["rootHash"], new["rootHash"]))
        for mutation in ("hash", "level", "index", "part", "remove"):
            proof = copy.deepcopy(original)
            if mutation == "hash":
                proof["path"][0]["hash"] = "0" * 64
            elif mutation == "level":
                proof["path"][0]["level"] += 1
            elif mutation == "index":
                proof["path"][0]["index"] += 1
            elif mutation == "part":
                proof["path"][0]["part"] = "suffix" if proof["path"][0]["part"] == "prefix" else "prefix"
            else:
                proof["path"].pop()
            with self.subTest(mutation=mutation):
                self.assertFalse(self.log.verify_consistency(proof, old["rootHash"], new["rootHash"]))
        self.assertFalse(self.log.verify_consistency(original, "0" * 64, new["rootHash"]))
        self.assertFalse(self.log.verify_consistency(original, old["rootHash"], "0" * 64))

    def test_same_size_conflict_and_invalid_ranges_fail(self):
        checkpoint = self.log.checkpoint_at_size(7)
        proof = self.log.consistency_proof(7, 7)
        self.assertTrue(self.log.verify_consistency(proof, checkpoint["rootHash"], checkpoint["rootHash"]))
        self.assertFalse(self.log.verify_consistency(proof, checkpoint["rootHash"], "0" * 64))
        for start, end in ((0, 1), (2, 1), (1, 41)):
            with self.subTest(start=start, end=end):
                with self.assertRaises(Exception):
                    self.log.consistency_proof(start, end)


if __name__ == "__main__":
    unittest.main()
