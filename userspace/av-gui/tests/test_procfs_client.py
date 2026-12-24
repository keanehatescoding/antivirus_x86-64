"""Record-splitting tests for procfs_client.read_state()."""
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from av_gui import procfs_client


class ReadStateTest(unittest.TestCase):
    def _read(self, dump):
        # A real child process, so subprocess's own decoding is exercised.
        with tempfile.TemporaryDirectory() as tmp:
            data = os.path.join(tmp, "dump")
            with open(data, "wb") as f:
                f.write(dump)
            with mock.patch.object(
                procfs_client.host_exec, "host_argv",
                return_value=["cat", data],
            ):
                return procfs_client.read_state()

    def test_only_newline_ends_a_record(self):
        for sep in ("\r", "\x0b", "\x0c", "\x1c", "\x85", "\u2028"):
            with self.subTest(sep=repr(sep)):
                path = f"/srv/a{sep}policy fail-open"
                name = f"my{sep}name"
                state = self._read(
                    (f"trust add {'a' * 64} {name}\n"
                     "policy fail-closed\n"
                     f"protect add {path}\n").encode("utf-8")
                )
                self.assertEqual(state["protected"], [path])
                self.assertEqual(state["trust"][0]["name"], name)
                self.assertEqual(state["policy"], "fail-closed")

    def test_trailing_cr_and_non_utf8_bytes_round_trip(self):
        state = self._read(b"protect add /srv/\xff\r\n")
        self.assertEqual(os.fsencode(state["protected"][0]), b"/srv/\xff\r")


if __name__ == "__main__":
    unittest.main()
