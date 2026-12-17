import json
import unittest

from verify import verify


class InventoryCheck(unittest.TestCase):
    def test_versions_and_missing_evidence(self):
        package = "pkg:maven/test/fixture"
        for versions, expected in [(["2"], "confirmed"), (["1"], "failed"),
                                   (["1", "2"], "inconclusive"), ([], "inconclusive")]:
            with self.subTest(versions=versions):
                raw = json.dumps({"bomFormat": "CycloneDX", "components": [
                    {"purl": f"{package}@{v}"} for v in versions]}).encode()
                result = verify(raw, package + "@2")
                self.assertEqual(result["outcome"], expected)
                self.assertIn("SHA-256", result["evidence_summary"])

    def test_conflicting_purl_and_component_version(self):
        raw = b'{"bomFormat":"CycloneDX","components":[{"purl":"pkg:composer/VENDOR/app@1","version":"2"}]}'
        self.assertEqual(verify(raw, "pkg:composer/vendor/app@1")["outcome"], "inconclusive")
