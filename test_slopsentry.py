import io, json, tempfile, unittest, urllib.error
from pathlib import Path
from unittest.mock import patch
import slopsentry as s

class Tests(unittest.TestCase):
    def test_pins(self):
        p = Path(tempfile.mkdtemp()) / "r.txt"; p.write_text("Flask[async]==2.0.0\nnumpy==1.*\n")
        self.assertEqual(s.parse(str(p))[1], [("flask", "2.0.0"), ("numpy", None)])
    def test_missing_lookalike(self):
        err = urllib.error.HTTPError("", 404, "", {}, None)
        with patch.object(s, "get", side_effect=err):
            flags = " ".join(s.inspect("reqeusts", None, "pypi", {"requests"})[0])
        self.assertIn("looks like", flags); self.assertIn("not on registry", flags)
    def test_alias_import(self):
        self.assertIn("system", s.risky_calls("from os import system as x\nx('id')"))
    def test_ai_reply(self):  # fake Ollama server reply
        reply = io.BytesIO(json.dumps({"response": '{"verdict":"malicious"}'}).encode())
        with patch("urllib.request.urlopen", return_value=reply):
            self.assertEqual(s.ask_ai("x", "m")["verdict"], "malicious")

if __name__ == "__main__": unittest.main()
