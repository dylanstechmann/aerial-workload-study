import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

import strict_inputs as si


class ReadRegularFileTests(unittest.TestCase):
    def test_missing_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(si.StrictInputError) as caught:
                si.read_regular_file(Path(directory) / "missing.json", max_bytes=64, label="input")
            self.assertEqual(caught.exception.path.name, "missing.json")
            self.assertIn("does not exist", caught.exception.reason)

    def test_symlinked_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target.json"
            target.write_bytes(b"{}")
            link = root / "link.json"
            os.symlink(target, link)
            with self.assertRaises(si.StrictInputError) as caught:
                si.read_regular_file(link, max_bytes=64, label="input")
            self.assertIn("symlink", caught.exception.reason)

    def test_symlinked_parent_directory_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            real = root / "real"
            real.mkdir()
            (real / "data.json").write_bytes(b"{}")
            link = root / "linked"
            os.symlink(real, link)
            with self.assertRaises(si.StrictInputError) as caught:
                si.read_regular_file(link / "data.json", max_bytes=64, label="input")
            self.assertIn("symlinked parent", caught.exception.reason)

    def test_directory_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(si.StrictInputError) as caught:
                si.read_regular_file(Path(directory), max_bytes=64, label="input")
            self.assertIn("not a regular file", caught.exception.reason)

    def test_fifo_is_rejected_without_blocking(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("os.mkfifo unavailable")
        with tempfile.TemporaryDirectory() as directory:
            fifo = Path(directory) / "fifo.json"
            os.mkfifo(fifo)
            with self.assertRaises(si.StrictInputError) as caught:
                si.read_regular_file(fifo, max_bytes=64, label="input")
            self.assertIn("not a regular file", caught.exception.reason)

    def test_oversized_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "data.json"
            path.write_bytes(b"1234")
            with self.assertRaises(si.StrictInputError) as caught:
                si.read_regular_file(path, max_bytes=3, label="input")
            self.assertIn("above the 3-byte limit", caught.exception.reason)

    def test_exactly_at_cap_is_allowed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "data.json"
            payload = b'{"a": 1}'
            path.write_bytes(payload)
            self.assertEqual(si.read_regular_file(path, max_bytes=len(payload), label="input"), payload)

    def test_load_returns_exact_bytes_and_sha256(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "data.json"
            payload = b'{"a": 1}\n'
            path.write_bytes(payload)
            obj, raw, digest = si.load_strict_json(path, max_bytes=64, label="input")
            self.assertEqual(obj, {"a": 1})
            self.assertEqual(raw, payload)
            self.assertEqual(digest, hashlib.sha256(payload).hexdigest())
            self.assertEqual(digest, digest.lower())

    def test_byte_cap_uses_monkeypatched_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "data.json"
            path.write_bytes(b"12345")
            with mock.patch.object(si, "MAX_INPUT_BYTES", 4):
                with self.assertRaises(si.StrictInputError):
                    si.load_strict_json(path, max_bytes=si.MAX_INPUT_BYTES)


class ParseStrictJsonTests(unittest.TestCase):
    def _parse(self, payload):
        return si.parse_strict_json(payload, "doc.json")

    def test_duplicate_keys_are_rejected(self):
        with self.assertRaises(si.StrictInputError) as caught:
            self._parse(b'{"a": 1, "a": 2}')
        self.assertIn("duplicate JSON object key", caught.exception.reason)

    def test_nested_duplicate_keys_are_rejected(self):
        with self.assertRaises(si.StrictInputError):
            self._parse(b'{"a": {"b": 1, "b": 2}}')

    def test_nan_constant_is_rejected(self):
        with self.assertRaises(si.StrictInputError) as caught:
            self._parse(b'{"n": NaN}')
        self.assertIn("nonstandard JSON number: NaN", caught.exception.reason)

    def test_infinity_constants_are_rejected(self):
        for token in (b"Infinity", b"-Infinity"):
            with self.subTest(token=token):
                with self.assertRaises(si.StrictInputError):
                    self._parse(b'{"n": ' + token + b"}")

    def test_overflowing_float_is_rejected(self):
        with self.assertRaises(si.StrictInputError) as caught:
            self._parse(b'{"n": 1e999}')
        self.assertIn("nonfinite JSON number: 1e999", caught.exception.reason)

    def test_too_many_integer_digits_are_rejected(self):
        with self.assertRaises(si.StrictInputError) as caught:
            self._parse(b'{"n": ' + b"9" * 4301 + b"}")
        self.assertIn("integer literal has 4301 digits", caught.exception.reason)

    def test_integer_at_digit_limit_is_allowed(self):
        obj = self._parse(b'{"n": ' + b"9" * 4300 + b"}")
        self.assertEqual(len(str(obj["n"])), 4300)

    def test_runtime_digit_limit_below_cap_is_strict_error(self):
        if not hasattr(sys, "set_int_max_str_digits"):
            self.skipTest("sys.set_int_max_str_digits unavailable")
        original = sys.get_int_max_str_digits()
        sys.set_int_max_str_digits(640)
        try:
            with self.assertRaises(si.StrictInputError) as caught:
                self._parse(b'{"n": ' + b"9" * 1000 + b"}")
            self.assertIn("1000 digits", caught.exception.reason)
            self.assertIn("640", caught.exception.reason)
        finally:
            sys.set_int_max_str_digits(original)

    def test_invalid_utf8_is_rejected(self):
        with self.assertRaises(si.StrictInputError) as caught:
            self._parse(b"\xff\xfe{}")
        self.assertIn("invalid UTF-8", caught.exception.reason)

    def test_deep_nesting_is_rejected_as_strict_error(self):
        with self.assertRaises(si.StrictInputError) as caught:
            self._parse(b"[" * 50000 + b"]" * 50000)
        self.assertIn("malformed JSON", caught.exception.reason)

    def test_malformed_json_is_rejected(self):
        with self.assertRaises(si.StrictInputError):
            self._parse(b"{not-json")

    def test_valid_empty_objects_parse(self):
        self.assertEqual(self._parse(b"{}"), {})
        self.assertEqual(self._parse(b'{"items": []}'), {"items": []})

    def test_parse_byte_cap_is_enforced(self):
        with self.assertRaises(si.StrictInputError):
            si.parse_strict_json(b"{}", "doc.json", max_bytes=1)


if __name__ == "__main__":
    unittest.main()
