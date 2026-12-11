import hashlib
import json
import os
from pathlib import Path
import stat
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
            self.assertEqual(caught.exception.kind, si.KIND_MISSING)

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
            self.assertEqual(caught.exception.kind, si.KIND_SYMLINK)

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
            self.assertEqual(caught.exception.kind, si.KIND_SYMLINK_PARENT)

    def test_directory_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(si.StrictInputError) as caught:
                si.read_regular_file(Path(directory), max_bytes=64, label="input")
            self.assertIn("not a regular file", caught.exception.reason)
            self.assertEqual(caught.exception.kind, si.KIND_NOT_REGULAR)

    def test_regular_file_as_parent_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory) / "data.json"
            parent.write_bytes(b"{}")
            with self.assertRaises(si.StrictInputError) as caught:
                si.read_regular_file(parent / "child.json", max_bytes=64, label="input")
            self.assertIn("non-directory parent", caught.exception.reason)
            self.assertEqual(caught.exception.kind, si.KIND_PARENT_NOT_DIR)

    def test_character_device_is_rejected(self):
        device = Path("/dev/null")
        try:
            is_char = stat.S_ISCHR(os.stat(device).st_mode)
        except OSError:
            self.skipTest("/dev/null unavailable")
        if not is_char:
            self.skipTest("/dev/null is not a character device")
        with self.assertRaises(si.StrictInputError) as caught:
            si.read_regular_file(device, max_bytes=64, label="input")
        self.assertIn("not a regular file", caught.exception.reason)
        self.assertEqual(caught.exception.kind, si.KIND_NOT_REGULAR)

    def test_fifo_is_rejected_without_blocking(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("os.mkfifo unavailable")
        with tempfile.TemporaryDirectory() as directory:
            fifo = Path(directory) / "fifo.json"
            os.mkfifo(fifo)
            with self.assertRaises(si.StrictInputError) as caught:
                si.read_regular_file(fifo, max_bytes=64, label="input")
            self.assertIn("not a regular file", caught.exception.reason)
            self.assertEqual(caught.exception.kind, si.KIND_NOT_REGULAR)

    def test_oversized_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "data.json"
            path.write_bytes(b"1234")
            with self.assertRaises(si.StrictInputError) as caught:
                si.read_regular_file(path, max_bytes=3, label="input")
            self.assertIn("above the 3-byte limit", caught.exception.reason)
            self.assertEqual(caught.exception.kind, si.KIND_TOO_LARGE)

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
        self.assertEqual(caught.exception.kind, si.KIND_DUPLICATE_KEY)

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
        self.assertEqual(caught.exception.kind, si.KIND_NONFINITE)

    def test_too_many_integer_digits_are_rejected(self):
        with self.assertRaises(si.StrictInputError) as caught:
            self._parse(b'{"n": ' + b"9" * 4301 + b"}")
        self.assertIn("integer literal has 4301 digits", caught.exception.reason)
        self.assertEqual(caught.exception.kind, si.KIND_INT_DIGITS)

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
        self.assertEqual(caught.exception.kind, si.KIND_UTF8)

    def test_deep_nesting_is_rejected_as_strict_error(self):
        with self.assertRaises(si.StrictInputError) as caught:
            self._parse(b"[" * 50000 + b"]" * 50000)
        self.assertIn("malformed JSON", caught.exception.reason)
        self.assertEqual(caught.exception.kind, si.KIND_TOO_DEEP)

    def test_nesting_at_depth_limit_is_allowed(self):
        self.assertEqual(self._parse(b"[" * 64 + b"]" * 64), json.loads("[" * 64 + "]" * 64))

    def test_malformed_json_is_rejected(self):
        with self.assertRaises(si.StrictInputError):
            self._parse(b"{not-json")

    def test_valid_empty_objects_parse(self):
        self.assertEqual(self._parse(b"{}"), {})
        self.assertEqual(self._parse(b'{"items": []}'), {"items": []})

    def test_parse_byte_cap_is_enforced(self):
        with self.assertRaises(si.StrictInputError):
            si.parse_strict_json(b"{}", "doc.json", max_bytes=1)

class WorkBoundTests(unittest.TestCase):
    def test_too_many_nodes_is_rejected_before_parsing(self):
        payload = ("[" + ",".join(["0"] * 500) + "]").encode()
        with self.assertRaises(si.StrictInputError) as caught:
            si.parse_strict_json(payload, "doc.json", max_nodes=100)
        self.assertEqual(caught.exception.kind, si.KIND_WORK_CAP)
        self.assertIn("nodes", caught.exception.reason)

    def test_container_entry_cap_is_rejected(self):
        payload = ("[" + ",".join(["0"] * 50) + "]").encode()
        with self.assertRaises(si.StrictInputError) as caught:
            si.parse_strict_json(payload, "doc.json", max_container_entries=10)
        self.assertEqual(caught.exception.kind, si.KIND_WORK_CAP)
        self.assertIn("entries", caught.exception.reason)

    def test_default_entry_cap_trips_before_node_cap(self):
        payload = ("[" + ",".join(["0"] * (si.MAX_CONTAINER_ENTRIES + 5)) + "]").encode()
        self.assertLessEqual(2 * si.MAX_CONTAINER_ENTRIES, si.MAX_JSON_NODES)
        with self.assertRaises(si.StrictInputError) as caught:
            si.parse_strict_json(payload, "doc.json")
        self.assertEqual(caught.exception.kind, si.KIND_WORK_CAP)
        self.assertIn("entries", caught.exception.reason)

    def test_many_small_containers_under_node_cap_pass(self):
        count = 15_000
        payload = ("[" + ",".join(["{}"] * count) + "]").encode()
        self.assertEqual(len(si.parse_strict_json(payload, "doc.json")), count)

    def test_depth_cap_is_checked_before_recursion(self):
        with self.assertRaises(si.StrictInputError) as caught:
            si.parse_strict_json(b"[" * 1000 + b"]" * 1000, "doc.json", max_depth=8)
        self.assertEqual(caught.exception.kind, si.KIND_TOO_DEEP)
        self.assertIn("depth limit", caught.exception.reason)

    def test_two_hundred_thousand_element_array_exceeds_node_cap(self):
        payload = ("[" + ",".join(["0"] * 200_000) + "]").encode()
        with self.assertRaises(si.StrictInputError) as caught:
            si.parse_strict_json(payload, "doc.json")
        self.assertEqual(caught.exception.kind, si.KIND_WORK_CAP)

    def test_brackets_and_escapes_inside_strings_do_not_count(self):
        obj = si.parse_strict_json(b'{"a": "[{,:}]", "b": "\\\\"}', "doc.json", max_nodes=8)
        self.assertEqual(obj, {"a": "[{,:}]", "b": "\\"})

    def test_parse_without_max_bytes_accepts_multi_megabyte_payload(self):
        payload = b'{"pad": "' + b"x" * (2 * 1024 * 1024) + b'"}'
        self.assertEqual(si.parse_strict_json(payload, "doc.json")["pad"][:1], "x")


class DescriptorFailureTests(unittest.TestCase):
    def _path(self, directory):
        path = Path(directory) / "data.json"
        path.write_bytes(b"{}")
        return path

    def test_open_oserror_is_wrapped(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self._path(directory)
            with mock.patch.object(si.os, "open", side_effect=OSError(13, "Permission denied")):
                with self.assertRaises(si.StrictInputError) as caught:
                    si.read_regular_file(path, max_bytes=64, label="input")
            self.assertEqual(caught.exception.kind, si.KIND_READ_ERROR)
            self.assertIn("Permission denied", caught.exception.reason)

    def test_fstat_oserror_is_wrapped_and_descriptor_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self._path(directory)
            with mock.patch.object(si.os, "fstat", side_effect=OSError(5, "I/O error")):
                with mock.patch.object(si.os, "close", wraps=os.close) as closer:
                    with self.assertRaises(si.StrictInputError) as caught:
                        si.read_regular_file(path, max_bytes=64, label="input")
            self.assertEqual(caught.exception.kind, si.KIND_READ_ERROR)
            self.assertIn("cannot be inspected", caught.exception.reason)
            self.assertEqual(closer.call_count, 1)

    def test_read_oserror_is_wrapped(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self._path(directory)
            with mock.patch.object(si.os, "read", side_effect=OSError(5, "I/O error")):
                with self.assertRaises(si.StrictInputError) as caught:
                    si.read_regular_file(path, max_bytes=64, label="input")
            self.assertEqual(caught.exception.kind, si.KIND_READ_ERROR)
            self.assertIn("cannot be read", caught.exception.reason)

    def test_close_oserror_is_wrapped(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self._path(directory)
            with mock.patch.object(si.os, "close", side_effect=OSError(5, "I/O error")):
                with self.assertRaises(si.StrictInputError) as caught:
                    si.read_regular_file(path, max_bytes=64, label="input")
            self.assertEqual(caught.exception.kind, si.KIND_READ_ERROR)
            self.assertIn("cannot be closed", caught.exception.reason)

    def test_negative_limit_is_a_strict_error(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self._path(directory)
            with self.assertRaises(si.StrictInputError) as caught:
                si.read_regular_file(path, max_bytes=-5, label="input")
            self.assertEqual(caught.exception.kind, si.KIND_LIMIT)
            self.assertIn("non-negative", caught.exception.reason)

    def test_bool_limit_is_a_strict_error(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self._path(directory)
            with self.assertRaises(si.StrictInputError) as caught:
                si.read_regular_file(path, max_bytes=True, label="input")
            self.assertEqual(caught.exception.kind, si.KIND_LIMIT)
            self.assertIn("must be an integer", caught.exception.reason)

    def test_string_limit_is_a_strict_error(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self._path(directory)
            with self.assertRaises(si.StrictInputError) as caught:
                si.read_regular_file(path, max_bytes="64", label="input")
            self.assertEqual(caught.exception.kind, si.KIND_LIMIT)

    def test_nul_in_path_is_a_strict_error(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ("da\x00ta.json")
            with self.assertRaises(si.StrictInputError) as caught:
                si.read_regular_file(path, max_bytes=64, label="input")
            self.assertEqual(caught.exception.kind, si.KIND_PATH)
            self.assertIn("not usable", caught.exception.reason)

    def test_read_memoryerror_is_wrapped(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self._path(directory)
            with mock.patch.object(si.os, "read", side_effect=MemoryError):
                with self.assertRaises(si.StrictInputError) as caught:
                    si.read_regular_file(path, max_bytes=64, label="input")
            self.assertEqual(caught.exception.kind, si.KIND_MEMORY)


if __name__ == "__main__":
    unittest.main()
