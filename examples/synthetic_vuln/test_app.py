import tempfile, unittest
from pathlib import Path
from app import read_user_file

class TestPathConfinement(unittest.TestCase):
    def test_traversal_is_blocked(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "base"; base.mkdir()
            (base / "ok.txt").write_text("ok", encoding="utf-8")
            (Path(td) / "secret.txt").write_text("synthetic-secret", encoding="utf-8")
            self.assertEqual(read_user_file(base, "ok.txt"), "ok")
            with self.assertRaises(ValueError):
                read_user_file(base, "../secret.txt")

if __name__ == "__main__":
    unittest.main()
