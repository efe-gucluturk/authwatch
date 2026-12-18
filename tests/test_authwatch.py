import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import authwatch as a  # noqa: E402

S = Path(__file__).resolve().parent.parent / "samples" / "auth.log"


class Tests(unittest.TestCase):
    def alerts(self, **kw):
        return a.detect(a.parse(S.read_text().splitlines(), 2026), **kw)

    def test_parse_counts(self):
        ev = a.parse(S.read_text().splitlines(), 2026)
        self.assertEqual(sum(e.ok for e in ev), 2)
        self.assertGreater(len(ev), 20)

    def test_brute_force(self):
        self.assertTrue(any(x["type"] == "brute-force" and x["ip"] == "198.51.100.7" for x in self.alerts()))

    def test_spray(self):
        self.assertTrue(any(x["type"] == "spray" and x["ip"] == "203.0.113.50" for x in self.alerts()))

    def test_compromise_listed_first(self):
        al = self.alerts()
        self.assertEqual(al[0]["type"], "compromise")
        self.assertEqual(al[0]["ip"], "192.0.2.99")

    def test_clean_login_not_flagged(self):
        self.assertFalse(any(x["ip"] == "192.0.2.5" for x in self.alerts()))

    def test_few_typos_then_success_is_not_compromise(self):
        lines = [f"Dec 18 03:0{m}:00 h sshd[1]: Failed password for ali from 192.0.2.7 port 1 ssh2" for m in range(3)]
        lines.append("Dec 18 03:04:00 h sshd[1]: Accepted password for ali from 192.0.2.7 port 1 ssh2")
        self.assertEqual(a.detect(a.parse(lines, 2026)), [])

    def test_window_matters(self):
        lines = [f"Dec 18 03:{m:02d}:00 h sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2" for m in range(0, 50, 10)]
        self.assertEqual(a.detect(a.parse(lines, 2026), threshold=5, window_min=10), [])

    def test_garbage_lines_ignored(self):
        self.assertEqual(a.parse(["", "çöp", "Foo 99 99:99:99 x"], 2026), [])

    def test_cli_codes(self):
        self.assertEqual(a.main([str(S), "--year", "2026"]), 1)
        self.assertEqual(a.main([str(S.parent / "yok.log")]), 2)


if __name__ == "__main__":
    unittest.main()
