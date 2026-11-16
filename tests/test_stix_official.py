"""Validates an exported bundle with the OFFICIAL stix2-validator + stix2.parse(allow_custom=False).

Skipped unless PHISHYLENS_STIX_VENV_PY points at a Python that has `stix2-validator` and `stix2` installed, e.g.
    py -3.12 -m venv .stixenv && .stixenv\\Scripts\\pip install stix2-validator stix2
    set PHISHYLENS_STIX_VENV_PY=.stixenv\\Scripts\\python.exe
(kept out of requirements.txt on purpose: the validator is a dev-only check.)
"""
import json
import os
import subprocess
import tempfile
import unittest

from intel_helpers import PHISH_RESULT

from intel.service import assertions_from_dicts, build_intel, graph_from_dict
from intel.stix import build_bundle

CHECK = r"""
import json, sys
from stix2validator import validate_file, ValidationOptions
import stix2
res = validate_file(sys.argv[1], ValidationOptions(version="2.1"))
errs = [f"{o.object_id}: {e}" for o in (res.object_results or []) for e in (o.errors or [])]
stix2.parse(json.load(open(sys.argv[1], encoding="utf-8")), allow_custom=False, version="2.1")
print(json.dumps({"valid": res.is_valid, "errors": errs}))
"""


@unittest.skipUnless(os.getenv("PHISHYLENS_STIX_VENV_PY") and os.path.exists(os.getenv("PHISHYLENS_STIX_VENV_PY", "")),
                     "set PHISHYLENS_STIX_VENV_PY to a Python with stix2-validator installed")
class TestOfficialStixValidator(unittest.TestCase):
    def test_exported_bundle_passes_official_validator_and_parses_strictly(self):
        i = build_intel(PHISH_RESULT)
        b = build_bundle(graph_from_dict(i["graph"]), assertions_from_dicts(i["assertions"]), key="official",
                         created="2026-11-17T00:00:00.000Z", findings=PHISH_RESULT["findings"],
                         verdict={"verdict": "MALICIOUS", "score": 72})
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fh:
            json.dump(b, fh)
        try:
            p = subprocess.run([os.environ["PHISHYLENS_STIX_VENV_PY"], "-I", "-c", CHECK, fh.name], capture_output=True, text=True, timeout=120)
        finally:
            os.unlink(fh.name)
        self.assertEqual(p.returncode, 0, p.stderr[-800:])
        out = json.loads(p.stdout.strip().splitlines()[-1])
        self.assertTrue(out["valid"], out["errors"])
        self.assertEqual(out["errors"], [])


if __name__ == "__main__":
    unittest.main()
