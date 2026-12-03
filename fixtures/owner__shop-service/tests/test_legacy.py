import unittest

from legacy_shims import _legacy_header_shim


class TestShims(unittest.TestCase):
    def test_encode(self):
        self.assertEqual(_legacy_header_shim("a b"), "a%20b")


if __name__ == "__main__":
    unittest.main()
