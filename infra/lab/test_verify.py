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


class VersionedRuleCheck(unittest.TestCase):
    def check(self, observed, terms, skipped=0):
        from verify import verify_rule
        bom = {"bomFormat": "CycloneDX", "components": [{"purl": "pkg:maven/test/widget@" + observed}]}
        rule = {"schema_version": "ciw-sbom-rule-1", "cve_id": "CVE-2099-12345", "revision": 2,
                "unassessed_ranges": skipped, "ranges": [{"purl": "pkg:maven/test/widget", "all": terms}]}
        return verify_rule(json.dumps(bom).encode(), json.dumps(rule).encode())

    def test_numeric_order_exact_endpoint_and_evidence(self):
        terms = [{"operator": ">=", "version": "1.2"}, {"operator": "<", "version": "1.12"}]
        self.assertEqual(self.check("1.10.1", terms)["outcome"], "confirmed")
        self.assertEqual(self.check("1.12.0", terms)["outcome"], "failed")
        self.assertEqual(self.check("1.12.0", terms, skipped=1)["outcome"], "inconclusive")
        self.assertEqual(self.check("1.10-SNAPSHOT", terms)["outcome"], "inconclusive")
        self.assertIn("规则 SHA-256", self.check("1.10", terms)["evidence_summary"])
