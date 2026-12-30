"""
Automated Cryptographic & Security Verification Suite
Course: Distributed Systems - Lab 10: Security Mechanisms

Validates all 4 criteria of the Lab Grading Rubric (Slide 40):
- LKH Binary Tree & Rekeying Logic (35%)
- AES-256-GCM Multicast Encryption & Decryption (30%)
- ABAC Policy Engine Evaluation (25%)
- Code Structure & Security Assertions (10%)
"""

import unittest
from datetime import datetime
from cryptography.exceptions import InvalidTag

import config
import crypto_utils
from lkh_tree import LKHTree
from abac_engine import ABACPolicyEngine

class TestLab10SecurityMechanisms(unittest.TestCase):

    def setUp(self):
        self.tree = LKHTree(height=config.TREE_HEIGHT, arity=config.TREE_ARITY)
        self.abac = ABACPolicyEngine()

    def test_01_tree_invariants(self):
        """Rubric 35%: LKH Binary Tree structure and height invariants."""
        self.assertEqual(self.tree.height, 3)
        self.assertEqual(self.tree.arity, 2)
        self.assertEqual(self.tree.num_leaves, 8)
        self.assertEqual(self.tree.total_nodes, 15)
        self.assertEqual(self.tree.first_leaf_id, 7)

    def test_02_member_join_rekey_overhead(self):
        """Rubric 35%: Member Join protocol generates exactly h = 3 rekey blocks."""
        leaf_id, path_keys, rekey_blocks = self.tree.join_member("CLIENT_A")
        self.assertEqual(leaf_id, 7)
        # Member holds leaf key + h ancestor keys = h + 1 = 4 keys
        self.assertEqual(len(path_keys), self.tree.height + 1)
        # Join rekey blocks count must equal h = log2(N) = 3
        self.assertEqual(len(rekey_blocks), self.tree.height)

    def test_03_member_leave_rekey_overhead(self):
        """Rubric 35%: Member Leave protocol generates exactly d * h = 2 * 3 = 6 rekey blocks."""
        # Join two members
        self.tree.join_member("CLIENT_A")
        self.tree.join_member("CLIENT_B")

        # Leave CLIENT_B
        revoked_leaf, leave_blocks = self.tree.leave_member("CLIENT_B")
        self.assertEqual(revoked_leaf, 8)
        # Leave rekey blocks count must equal d * h = 2 * 3 = 6
        expected_blocks = self.tree.arity * self.tree.height
        self.assertEqual(len(leave_blocks), expected_blocks)

    def test_04_aes_256_gcm_encryption_integrity(self):
        """Rubric 30%: AES-256-GCM authenticated encryption and tamper detection."""
        key = crypto_utils.generate_aes_key()
        self.assertEqual(len(key), 32)  # 256 bits

        msg = b"Top secret multicast broadcast"
        enc = crypto_utils.encrypt_aes_gcm(key, msg, associated_data=b"TOPIC_X")
        
        # Valid decryption
        dec = crypto_utils.decrypt_aes_gcm(key, enc["nonce"], enc["ciphertext"], associated_data=b"TOPIC_X")
        self.assertEqual(dec, msg)

        # Tampered ciphertext must fail authentication
        tampered_ct = bytearray(bytes.fromhex(enc["ciphertext"]))
        tampered_ct[0] ^= 0xFF
        with self.assertRaises(InvalidTag):
            crypto_utils.decrypt_aes_gcm(key, enc["nonce"], tampered_ct.hex(), associated_data=b"TOPIC_X")

        # Associated data mismatch must fail authentication
        with self.assertRaises(InvalidTag):
            crypto_utils.decrypt_aes_gcm(key, enc["nonce"], enc["ciphertext"], associated_data=b"WRONG_TOPIC")

    def test_05_abac_policy_evaluation(self):
        """Rubric 25%: ABAC Policy Engine verifying Subject, Action, and Time attributes."""
        # Case A: Publisher during work hours (08:00 - 18:00) -> ALLOW
        sub_pub = {"id": "CLIENT_PUB", "role": "Publisher", "clearance": "TopSecret"}
        ok, reason = self.abac.evaluate(sub_pub, "multicast", {"classification": "Public"}, {"time": "14:15"})
        self.assertTrue(ok)
        self.assertIn("PASSED", reason)

        # Case B: Subscriber attempting multicast -> DENY (Role restriction)
        sub_sub = {"id": "CLIENT_SUB", "role": "Subscriber", "clearance": "TopSecret"}
        ok, reason = self.abac.evaluate(sub_sub, "multicast", {"classification": "Public"}, {"time": "14:15"})
        self.assertFalse(ok)
        self.assertIn("DENIED", reason)
        self.assertIn("Role", reason)

        # Case C: Publisher outside work hours (e.g., 23:00) -> DENY (Time restriction)
        ok, reason = self.abac.evaluate(sub_pub, "multicast", {"classification": "Public"}, {"time": "23:00"})
        self.assertFalse(ok)
        self.assertIn("DENIED", reason)
        self.assertIn("operational hours", reason)

        # Case D: Clearance lower than Classification -> DENY
        sub_low = {"id": "CLIENT_LOW", "role": "Publisher", "clearance": "Public"}
        ok, reason = self.abac.evaluate(sub_low, "multicast", {"classification": "TopSecret"}, {"time": "14:15"})
        self.assertFalse(ok)
        self.assertIn("clearance", reason)

    def test_06_backward_secrecy_cryptographic_guarantee(self):
        """Slide 39 Checklist: Verify departing members cannot decrypt new multicast messages."""
        # Setup: Join Member 1 and Member 7
        _, _, _ = self.tree.join_member("CLIENT_1")
        _, m7_keys_before, _ = self.tree.join_member("CLIENT_7")
        old_root_key_m7 = m7_keys_before[0]

        # Member 7 leaves
        _, leave_blocks = self.tree.leave_member("CLIENT_7")
        new_root_key = self.tree.get_root_key()

        # Server encrypts new multicast under new root key
        payload = b"Future confidential multicast message"
        enc_pkg = crypto_utils.encrypt_aes_gcm(new_root_key, payload, associated_data=b"CONFIDENTIAL")

        # Evicted member attempts decryption using its old root key -> MUST FAIL
        with self.assertRaises(InvalidTag):
            crypto_utils.decrypt_aes_gcm(
                old_root_key_m7,
                enc_pkg["nonce"],
                enc_pkg["ciphertext"],
                associated_data=b"CONFIDENTIAL"
            )

    def test_07_forward_secrecy_cryptographic_guarantee(self):
        """Slide 39 Checklist: Verify new joining members cannot decrypt past recorded messages."""
        # Initial active group
        _, m1_keys, _ = self.tree.join_member("CLIENT_1")
        past_root_key = self.tree.get_root_key()

        # Record past message at time t1
        past_payload = b"Historic archived announcement"
        recorded_pkg = crypto_utils.encrypt_aes_gcm(past_root_key, past_payload, associated_data=b"ARCHIVE")

        # New member joins at time t2
        _, new_member_keys, _ = self.tree.join_member("CLIENT_NEW")
        new_root_key = new_member_keys[0]

        # New member attempts decryption of past recorded message -> MUST FAIL
        with self.assertRaises(InvalidTag):
            crypto_utils.decrypt_aes_gcm(
                new_root_key,
                recorded_pkg["nonce"],
                recorded_pkg["ciphertext"],
                associated_data=b"ARCHIVE"
            )

if __name__ == '__main__':
    unittest.main(verbosity=2)

