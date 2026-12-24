import tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import slopsentry as s

def args(force=False): return type("A", (), {"install_cmd": ["pip", "install", "x"], "model": "m", "max": 5, "force": force})()

class Steps(unittest.TestCase):
    def test_code_imports(self):
        d = Path(tempfile.mkdtemp()); (d / "helpers.py").write_text("x=1")
        (d / "app.py").write_text("import os, yaml\nfrom helpers import x\nfrom . import y\nimport fake_pkg_zz as f\n")
        eco, roots, _ = s.parse(str(d))
        self.assertEqual((eco, [n for n, _ in roots]), ("pypi", ["fake-pkg-zz", "pyyaml"]))
    def test_js_imports(self):
        f = Path(tempfile.mkdtemp()) / "a.js"; f.write_text("const a=require('left-padx');import b from '@s/pkg/sub';require('fs')")
        self.assertEqual([n for n, _ in s.parse(str(f))[1]], ["@s/pkg", "left-padx"])
    def test_plan(self):
        self.assertEqual(s.plan(["pip", "install", "-q", "flask==2.0", "./local"]), ("pypi", "flask==2.0"))
        self.assertIn('"@a/b": "1.2.3"', s.plan(["npm", "i", "@a/b@1.2.3"])[1])
    def test_guard_blocks_then_allows(self):
        with patch.object(s, "scan", return_value=1), patch("subprocess.run") as run, self.assertRaises(SystemExit):
            s.guard(args())
        run.assert_not_called()
        with patch.object(s, "scan", return_value=0), patch("subprocess.run") as run, self.assertRaises(SystemExit):
            s.guard(args())
        run.assert_called_once()

if __name__ == "__main__": unittest.main()
