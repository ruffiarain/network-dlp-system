import os
import sqlite3
import tempfile
import unittest

from cryptography.exceptions import InvalidTag

from src.storage import Storage, hash_password, verify_password


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.folder.name, "t.db")
        self.store = Storage(self.path, key=os.urandom(32))
        for number in range(3):
            self.store.add_event(src_ip="192.168.50.10", dst_ip="192.168.60.10", dst_port=80,
                                 protocol="HTTP", data_type="cnic", risk="high", action="block",
                                 masked_value="35202-*******-1",
                                 evidence=f"value=35202-1234567-{number}")

    def tearDown(self):
        self.folder.cleanup()

    def sql(self, statement, *params):
        db = sqlite3.connect(self.path)
        with db:
            db.execute(statement, params)
        db.close()

    def test_password_hashing(self):
        first, second = hash_password("correct horse"), hash_password("correct horse")
        self.assertNotEqual(first, second)  # random salt
        self.assertTrue(verify_password("correct horse", first))
        self.assertFalse(verify_password("wrong", first))

    def test_aes_round_trip_and_tamper(self):
        blob = self.store.encrypt("synthetic secret", b"aad")
        self.assertNotIn(b"synthetic", blob)
        self.assertEqual(self.store.decrypt(blob, b"aad"), "synthetic secret")
        with self.assertRaises(InvalidTag):
            self.store.decrypt(blob[:-1] + bytes([blob[-1] ^ 1]), b"aad")
        self.assertIn("1234567-0", self.store.read_evidence(1, "admin"))

    def test_intact_chain(self):
        self.assertEqual(self.store.verify_chain()["checked"], 3)
        self.assertTrue(self.store.verify_chain()["ok"])

    def test_edited_row_is_detected(self):
        self.sql("UPDATE events SET action='allow' WHERE id=2")
        result = self.store.verify_chain()
        self.assertEqual((result["ok"], result["bad_id"]), (False, 2))

    def test_deleted_rows_are_detected(self):
        self.sql("DELETE FROM events WHERE id=2")
        self.assertFalse(self.store.verify_chain()["ok"])

    def test_tail_truncation_is_detected(self):
        self.sql("DELETE FROM events WHERE id=3")
        self.assertFalse(self.store.verify_chain()["ok"])

    def test_modified_evidence_is_detected(self):
        self.sql("UPDATE events SET evidence=? WHERE id=1", b"junk" * 10)
        self.assertEqual(self.store.verify_chain()["bad_id"], 1)


if __name__ == "__main__":
    unittest.main()
