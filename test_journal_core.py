"""Automated tests for journal_core. No GUI, no real user data.

Run from the Journal-agent folder with either:
    python -m unittest discover -s tests -v
    python -m pytest -v
Every test works inside its own temporary sandbox directory.
"""
import base64
import json
import os
import sys
import tempfile
import unittest
from datetime import date, datetime
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cryptography.fernet import Fernet  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC  # noqa: E402

import journal_core as jc  # noqa: E402

FAST = 1000  # low PBKDF2 iterations so tests run quickly
PW = "correct horse battery staple"


class SandboxCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name) / "data"

    def new_journal(self, create=True):
        j = jc.Journal(self.dir, iterations=FAST)
        if create:
            j.create(PW)
        return j


class KeyDerivationTests(unittest.TestCase):
    def test_deterministic_for_same_inputs(self):
        salt = b"s" * 16
        self.assertEqual(jc.derive_key("pw", salt, FAST), jc.derive_key("pw", salt, FAST))

    def test_differs_by_salt_password_and_iterations(self):
        base = jc.derive_key("pw", b"a" * 16, FAST)
        self.assertNotEqual(base, jc.derive_key("pw", b"b" * 16, FAST))
        self.assertNotEqual(base, jc.derive_key("pw2", b"a" * 16, FAST))
        self.assertNotEqual(base, jc.derive_key("pw", b"a" * 16, FAST + 1))

    def test_key_is_valid_fernet_key(self):
        key = jc.derive_key("pw", b"a" * 16, FAST)
        self.assertEqual(len(base64.urlsafe_b64decode(key)), 32)
        Fernet(key)  # must not raise

    def test_matches_reference_pbkdf2(self):
        salt = b"x" * 16
        ref = base64.urlsafe_b64encode(
            PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=FAST).derive(b"pw")
        )
        self.assertEqual(jc.derive_key("pw", salt, FAST), ref)

    def test_rejects_bad_inputs(self):
        for pw, salt, it in [("", b"a" * 16, FAST), (b"bytes", b"a" * 16, FAST),
                             ("pw", b"short", FAST), ("pw", b"a" * 16, 0)]:
            with self.assertRaises(ValueError):
                jc.derive_key(pw, salt, it)

    def test_salts_are_random_and_right_size(self):
        a, b = jc.generate_salt(), jc.generate_salt()
        self.assertEqual(len(a), jc.SALT_BYTES)
        self.assertNotEqual(a, b)

    def test_default_iterations_are_hardened(self):
        self.assertGreaterEqual(jc.DEFAULT_ITERATIONS, 310_000)


class EncryptionTests(unittest.TestCase):
    def setUp(self):
        self.cipher = Fernet(jc.derive_key("pw", b"a" * 16, FAST))

    def test_round_trip_including_unicode_and_empty_lines(self):
        for text in ["hello", "dear diary 💖 日本語 ñ", "line1\n\nline3", "x" * 200_000]:
            self.assertEqual(jc.decrypt_text(self.cipher, jc.encrypt_text(self.cipher, text)), text)

    def test_ciphertext_hides_plaintext_and_is_randomised(self):
        t1, t2 = jc.encrypt_text(self.cipher, "secret"), jc.encrypt_text(self.cipher, "secret")
        self.assertNotIn(b"secret", t1)
        self.assertNotEqual(t1, t2)

    def test_token_never_contains_the_entry_separator(self):
        for _ in range(50):
            self.assertNotIn(jc.ENTRY_BREAK, jc.encrypt_text(self.cipher, "a\nb\n Entry_Break \n"))

    def test_wrong_key_raises_corrupt(self):
        token = jc.encrypt_text(self.cipher, "secret")
        other = Fernet(jc.derive_key("other", b"a" * 16, FAST))
        with self.assertRaises(jc.CorruptDataError):
            jc.decrypt_text(other, token)

    def test_tampered_and_garbage_tokens_raise(self):
        token = bytearray(jc.encrypt_text(self.cipher, "secret"))
        token[20] ^= 0x01
        for bad in (bytes(token), b"not a token", b"", token[:-5]):
            with self.assertRaises(jc.CorruptDataError):
                jc.decrypt_text(self.cipher, bytes(bad))


class AuthenticationTests(SandboxCase):
    def test_not_initialized_until_created(self):
        j = self.new_journal(create=False)
        self.assertFalse(j.is_initialized)
        with self.assertRaises(jc.NotInitializedError):
            j.unlock(PW)

    def test_create_then_unlock_in_new_instance(self):
        self.new_journal()
        j2 = jc.Journal(self.dir)
        self.assertTrue(j2.is_initialized)
        j2.unlock(PW)
        self.assertTrue(j2.is_unlocked)

    def test_wrong_password_rejected_and_stays_locked(self):
        self.new_journal()
        j2 = jc.Journal(self.dir)
        with self.assertRaises(jc.AuthenticationError):
            j2.unlock("wrong")
        self.assertFalse(j2.is_unlocked)

    def test_empty_or_non_string_password_rejected(self):
        self.new_journal()
        j2 = jc.Journal(self.dir)
        for bad in ("", None, 123):
            with self.assertRaises(jc.AuthenticationError):
                j2.unlock(bad)

    def test_wrong_password_after_good_unlock_relocks(self):
        j = self.new_journal()
        with self.assertRaises(jc.AuthenticationError):
            j.unlock("nope")
        self.assertFalse(j.is_unlocked)

    def test_create_twice_refused(self):
        j = self.new_journal()
        with self.assertRaises(jc.JournalError):
            j.create("another")

    def test_create_rejects_empty_password(self):
        j = self.new_journal(create=False)
        with self.assertRaises(ValueError):
            j.create("")
        self.assertFalse(j.is_initialized)

    def test_meta_has_salt_iterations_and_no_password(self):
        self.new_journal()
        raw = (self.dir / jc.META_NAME).read_text()
        meta = json.loads(raw)
        self.assertEqual(meta["iterations"], FAST)
        self.assertEqual(len(base64.b64decode(meta["salt"])), jc.SALT_BYTES)
        self.assertNotIn(PW, raw)

    def test_each_journal_gets_its_own_salt(self):
        a = Path(self._tmp.name) / "a"
        b = Path(self._tmp.name) / "b"
        for d in (a, b):
            jc.Journal(d, iterations=FAST).create(PW)
        self.assertNotEqual((a / jc.META_NAME).read_text(), (b / jc.META_NAME).read_text())

    def test_corrupt_meta_reports_error_not_crash(self):
        self.new_journal()
        (self.dir / jc.META_NAME).write_text("{ not json")
        with self.assertRaises(jc.CorruptDataError):
            jc.Journal(self.dir).unlock(PW)

    def test_meta_missing_fields_reports_corrupt(self):
        self.new_journal()
        (self.dir / jc.META_NAME).write_text(json.dumps({"version": jc.FORMAT_VERSION}))
        with self.assertRaises(jc.CorruptDataError):
            jc.Journal(self.dir).unlock(PW)

    def test_lock_clears_key_and_blocks_access(self):
        j = self.new_journal()
        j.lock()
        self.assertFalse(j.is_unlocked)
        with self.assertRaises(jc.LockedError):
            j.add_entry("x")
        with self.assertRaises(jc.LockedError):
            j.read_entries()


class EntryTests(SandboxCase):
    def test_add_and_read_round_trip(self):
        j = self.new_journal()
        j.add_entry("first thoughts", when=datetime(2025, 3, 4, 9, 5, 7))
        entries = j.read_entries()
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].day, date(2025, 3, 4))
        self.assertEqual(entries[0].date_label, "Tuesday 4 March 2025")
        self.assertIn("first thoughts", entries[0].text)

    def test_timestamp_is_hh_mm_ss(self):
        j = self.new_journal()
        j.add_entry("x", when=datetime(2025, 3, 4, 9, 5, 7))
        self.assertIn("Logged at 09:05:07", j.read_entries()[0].text)

    def test_same_day_entries_newest_first_by_default(self):
        j = self.new_journal()
        for n in range(3):
            j.add_entry(f"entry {n}", when=datetime(2025, 3, 4, 10, n, 0))
        newest_first = [e.text for e in j.read_entries()]
        for n, t in zip((2, 1, 0), newest_first):
            self.assertIn(f"entry {n}", t)

    def test_oldest_first_option(self):
        j = self.new_journal()
        for n in range(3):
            j.add_entry(f"entry {n}", when=datetime(2025, 3, 4, 10, n, 0))
        for n, t in zip((0, 1, 2), [e.text for e in j.read_entries(newest_first=False)]):
            self.assertIn(f"entry {n}", t)

    def test_days_sorted_by_real_date_newest_first(self):
        j = self.new_journal()
        j.add_entry("new year", when=datetime(2025, 1, 2, 8, 0, 0))    # file 02-01-2025
        j.add_entry("december", when=datetime(2024, 12, 15, 8, 0, 0))  # file 15-12-2024
        self.assertEqual([e.day for e in j.read_entries()], [date(2025, 1, 2), date(2024, 12, 15)])
        self.assertEqual([e.day for e in j.read_entries(newest_first=False)],
                         [date(2024, 12, 15), date(2025, 1, 2)])

    def test_british_date_labels(self):
        for d, label in [(date(2026, 12, 1), "Tuesday 1 December 2026"),
                         (date(2025, 1, 2), "Thursday 2 January 2025"),
                         (date(2024, 2, 29), "Thursday 29 February 2024"),
                         (date(2025, 10, 12), "Sunday 12 October 2025")]:
            self.assertEqual(jc.Entry(d, "x").date_label, label)

    def test_empty_and_whitespace_entries_rejected(self):
        j = self.new_journal()
        for bad in ("", "   \n\t ", None):
            with self.assertRaises(jc.EmptyEntryError):
                j.add_entry(bad)
        self.assertEqual(j.read_entries(), [])

    def test_unicode_and_separator_text_in_entry(self):
        j = self.new_journal()
        text = "caf\u00e9 \U0001F496\n Entry_Break \nstill the same entry"
        j.add_entry(text)
        entries = j.read_entries()
        self.assertEqual(len(entries), 1)
        self.assertIn(text, entries[0].text)

    def test_large_entry(self):
        j = self.new_journal()
        j.add_entry("a" * 500_000)
        self.assertIn("a" * 500_000, j.read_entries()[0].text)

    def test_entries_persist_across_instances(self):
        self.new_journal().add_entry("remember me")
        j2 = jc.Journal(self.dir)
        j2.unlock(PW)
        self.assertIn("remember me", j2.read_entries()[0].text)

    def test_nothing_plaintext_on_disk(self):
        j = self.new_journal()
        path = j.add_entry("top secret crush name")
        self.assertNotIn(b"top secret", path.read_bytes())

    def test_empty_journal_reads_empty(self):
        self.assertEqual(self.new_journal().read_entries(), [])

    def test_unrelated_files_in_folder_ignored(self):
        j = self.new_journal()
        (self.dir / "notes.txt").write_text("hi")
        (self.dir / "99-99-2025.txt").write_text("bad date")
        j.add_entry("real")
        self.assertEqual(len(j.read_entries()), 1)


class SearchTests(SandboxCase):
    def setUp(self):
        super().setUp()
        self.j = self.new_journal()
        self.j.add_entry("Went to the Beach today", when=datetime(2025, 5, 1, 10, 0, 0))
        self.j.add_entry("Homework was boring", when=datetime(2025, 5, 2, 10, 0, 0))
        self.j.add_entry("price is $5 (cheap) [yes] a.b*c", when=datetime(2025, 5, 3, 10, 0, 0))
        self.j.add_entry("Caf\u00c9 with friends \U0001F496", when=datetime(2025, 5, 4, 10, 0, 0))

    def test_case_insensitive(self):
        for kw in ("beach", "BEACH", "BeAcH"):
            res = self.j.search(kw)
            self.assertEqual([e.date_label for e in res], ["Thursday 1 May 2025"])

    def test_no_match_returns_empty(self):
        self.assertEqual(self.j.search("zebra"), [])

    def test_blank_keyword_returns_empty(self):
        for kw in ("", "   ", None):
            self.assertEqual(self.j.search(kw), [])

    def test_regex_special_characters_are_literal(self):
        self.assertEqual(len(self.j.search("a.b*c")), 1)
        self.assertEqual(len(self.j.search("[yes]")), 1)
        self.assertEqual(len(self.j.search("$5 (cheap)")), 1)
        self.assertEqual(self.j.search(".*"), [])

    def test_unicode_search(self):
        self.assertEqual(len(self.j.search("caf\u00e9")), 1)
        self.assertEqual(len(self.j.search("\U0001F496")), 1)

    def test_multiple_matches_newest_first(self):
        res = self.j.search("a")  # every entry contains an "a"
        self.assertEqual([e.date_label for e in res],
                         ["Sunday 4 May 2025", "Saturday 3 May 2025", "Friday 2 May 2025", "Thursday 1 May 2025"])

    def test_search_requires_unlock(self):
        self.j.lock()
        with self.assertRaises(jc.LockedError):
            self.j.search("beach")


class CorruptionTests(SandboxCase):
    def test_tampered_block_is_reported_and_others_survive(self):
        j = self.new_journal()
        j.add_entry("good one", when=datetime(2025, 6, 1, 8, 0, 0))
        path = j.add_entry("will be damaged", when=datetime(2025, 6, 1, 9, 0, 0))
        j.add_entry("good two", when=datetime(2025, 6, 1, 10, 0, 0))
        blocks = jc.split_blocks(path.read_bytes())
        bad = bytearray(blocks[1])
        bad[30] = (bad[30] + 1) % 256
        blocks[1] = bytes(bad)
        path.write_bytes(b"".join(b + jc.ENTRY_BREAK for b in blocks))
        entries = j.read_entries()
        self.assertEqual(len(entries), 2)
        self.assertEqual(len(j.problems), 1)
        self.assertEqual((j.problems[0].filename, j.problems[0].index), ("01-06-2025.txt", 2))

    def test_garbage_file_does_not_crash_reading_or_search(self):
        j = self.new_journal()
        (self.dir / "01-01-2025.txt").write_bytes(b"\x00\xff garbage")
        self.assertEqual(j.read_entries(), [])
        self.assertEqual(len(j.problems), 1)
        self.assertEqual(j.search("anything"), [])

    def test_problems_reset_on_each_read(self):
        j = self.new_journal()
        (self.dir / "01-01-2025.txt").write_bytes(b"junk")
        j.read_entries()
        (self.dir / "01-01-2025.txt").unlink()
        j.read_entries()
        self.assertEqual(j.problems, [])


class LegacyUpgradeTests(SandboxCase):
    """Builds a journal exactly like the ORIGINAL app did, then opens it with the new code."""

    PW = "oldpass"

    def make_legacy(self, entries):
        self.dir.mkdir(parents=True)
        salt = os.urandom(16)
        (self.dir / "journal.salt").write_bytes(salt)
        key = base64.urlsafe_b64encode(
            PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=2000).derive(self.PW.encode())
        )
        cipher = Fernet(key)
        for filename, text in entries:
            with open(self.dir / filename, "ab") as f:
                f.write(cipher.encrypt(f"\n  Logged at 01:02:03 \n{text}\n".encode()) + b"\n Entry_Break \n")

    def test_legacy_journal_opens_and_is_upgraded(self):
        self.make_legacy([("01-02-2024.txt", "old entry one"), ("01-02-2024.txt", "old entry two"),
                          ("05-02-2024.txt", "later entry")])
        j = jc.Journal(self.dir, iterations=FAST)
        self.assertTrue(j.is_legacy)
        j.unlock(self.PW)
        texts = [e.text for e in j.read_entries(newest_first=False)]
        self.assertEqual(len(texts), 3)
        self.assertIn("old entry one", texts[0])
        self.assertIn("later entry", texts[2])
        self.assertTrue((self.dir / jc.META_NAME).exists())
        self.assertTrue((self.dir / "backup_legacy" / "01-02-2024.txt").exists())
        self.assertFalse((self.dir / "journal.salt").exists())
        # Reopen with the new format.
        j2 = jc.Journal(self.dir)
        self.assertFalse(j2.is_legacy)
        j2.unlock(self.PW)
        self.assertEqual(len(j2.read_entries()), 3)

    def test_legacy_wrong_password_changes_nothing(self):
        self.make_legacy([("01-02-2024.txt", "old entry")])
        before = (self.dir / "01-02-2024.txt").read_bytes()
        j = jc.Journal(self.dir, iterations=FAST)
        with self.assertRaises(jc.AuthenticationError):
            j.unlock("wrong")
        self.assertEqual((self.dir / "01-02-2024.txt").read_bytes(), before)
        self.assertFalse((self.dir / jc.META_NAME).exists())
        self.assertTrue((self.dir / "journal.salt").exists())

    def test_legacy_damaged_entry_aborts_upgrade_without_changes(self):
        self.make_legacy([("01-02-2024.txt", "fine")])
        with open(self.dir / "01-02-2024.txt", "ab") as f:
            f.write(b"corrupted-block\n Entry_Break \n")
        before = (self.dir / "01-02-2024.txt").read_bytes()
        j = jc.Journal(self.dir, iterations=FAST)
        with self.assertRaises(jc.CorruptDataError):
            j.unlock(self.PW)
        self.assertEqual((self.dir / "01-02-2024.txt").read_bytes(), before)
        self.assertFalse((self.dir / jc.META_NAME).exists())
        self.assertFalse(j.is_unlocked)


class SandboxPathTests(unittest.TestCase):
    def test_default_dir_is_next_to_the_code_not_home(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(jc.ENV_DATA_DIR, None)
            d = jc.default_data_dir()
        self.assertEqual(d.parent, Path(jc.__file__).resolve().parent)
        self.assertNotEqual(d, Path.home() / "Journal.interfaced")

    def test_env_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {jc.ENV_DATA_DIR: tmp}):
                self.assertEqual(jc.default_data_dir(), Path(tmp).resolve())

    def test_journal_creates_directory_and_writes_only_inside_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "nested" / "sandbox"
            j = jc.Journal(d, iterations=FAST)
            j.create(PW)
            j.add_entry("hi")
            self.assertTrue(d.is_dir())
            # nothing was written beside the sandbox
            self.assertEqual([p.name for p in d.parent.iterdir()], ["sandbox"])


class AtomicWriteTests(SandboxCase):
    def test_writes_and_replaces(self):
        self.dir.mkdir(parents=True)
        p = self.dir / "f.bin"
        jc.atomic_write(p, b"one")
        jc.atomic_write(p, b"two")
        self.assertEqual(p.read_bytes(), b"two")
        self.assertEqual([x.name for x in self.dir.iterdir()], ["f.bin"])

    def test_failure_leaves_original_and_no_temp_files(self):
        self.dir.mkdir(parents=True)
        p = self.dir / "f.bin"
        p.write_bytes(b"original")
        with mock.patch("journal_core.os.replace", side_effect=OSError("boom")):
            with self.assertRaises(OSError):
                jc.atomic_write(p, b"new")
        self.assertEqual(p.read_bytes(), b"original")
        self.assertEqual([x.name for x in self.dir.iterdir()], ["f.bin"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
