import json
import unittest

from app.services.bis import BisChecker, EvidenceBuilder
from app.services.bis.bis_checker import (
    STATUS_COMPLIANT,
    STATUS_FA,
    STATUS_MANUAL,
    STATUS_NONCOMPLIANT,
    STATUS_NOT_ASSESSABLE,
    STATUS_PARTIAL,
    parse_ai_bis_response,
)
from app.services.bis.bis_plans import BIS_PLANS
from app.services.bis.bis_report_builder import build_bis_report
from app.services.bis.registry import load_catalog


class FakeAIService:

    def __init__(self, response=None):
        self.response = response or json.dumps({
            "status": "noncompliant",
            "reason": "شواهد نشان می‌دهد داده حساس به دامنه ثالث ارسال می‌شود.",
            "refs": ["example.com"],
            "recommendation": "حذف اسکریپت ثالث.",
        })
        self.calls = []

    def analyze(self, prompt):
        self.calls.append(prompt)
        return self.response


class BisEngineTests(unittest.TestCase):

    def setUp(self):
        self.catalog = load_catalog()
        self.builder = EvidenceBuilder()

    # --------------------------------------------------------
    # Catalog & plans
    # --------------------------------------------------------

    def test_catalog_has_154_indicators_and_8_classes(self):
        self.assertEqual(self.catalog["count"], 154)
        self.assertEqual(len(self.catalog["indicators"]), 154)
        self.assertEqual(len(self.catalog["classes"]), 8)

    def test_plans_cover_every_indicator_exactly(self):
        ids = {item["id"] for item in self.catalog["indicators"]}
        self.assertEqual(set(BIS_PLANS), ids)

    def test_strategies_are_partitioned(self):
        strategies = {p["strategy"] for p in BIS_PLANS.values()}
        self.assertTrue(strategies <= {"rule", "ai", "hybrid", "manual"})
        for plan in BIS_PLANS.values():
            if plan["strategy"] == "rule":
                self.assertIsNotNone(plan["rule"])
            if plan["strategy"] == "ai":
                self.assertIsNotNone(plan["ai_topic"])

    # --------------------------------------------------------
    # Evidence builder
    # --------------------------------------------------------

    def test_evidence_from_findings_and_crawl(self):
        findings = [{
            "pluginId": "10024",
            "name": "Information Disclosure - Sensitive Information in URL",
            "url": "http://host/page?token=abc",
            "method": "GET",
            "evidence": "token=abc",
            "risk": "Medium",
        }]
        crawl = {
            "application": "app",
            "page_details": [{
                "page_name": "login",
                "title": "ورود",
                "page_status": "visited",
                "elements": [{"tag": "input", "type": "password", "id": "pw"}],
                "forms": [{"action": "/login", "method": "POST"}],
            }],
        }
        evidence = self.builder.build(crawl_result=crawl, findings=findings)
        self.assertEqual(len(evidence["alerts"]), 1)
        self.assertEqual(evidence["alerts"][0]["plugin_id"], "10024")
        self.assertEqual(len(evidence["pages"]), 1)
        self.assertEqual(len(evidence["elements"]), 1)
        self.assertEqual(evidence["scheme"], "http")

    def test_evidence_tolerates_empty_inputs(self):
        evidence = self.builder.build()
        self.assertEqual(evidence["alerts"], [])
        self.assertEqual(evidence["summary"]["urls"], 0)

    # --------------------------------------------------------
    # Rules
    # --------------------------------------------------------

    def test_cookie_flags_noncompliant_and_compliant(self):
        bad = self.builder.build(cookies=[
            {"name": "SID", "secure": False, "http_only": False,
             "same_site": ""}
        ])
        result = __import__(
            "app.services.bis.rules", fromlist=["cookie_flags"]
        ).cookie_flags(bad)
        self.assertEqual(result["status"], "noncompliant")

        good = self.builder.build(cookies=[
            {"name": "SID", "secure": True, "http_only": True,
             "same_site": "Lax"}
        ])
        result = __import__(
            "app.services.bis.rules", fromlist=["cookie_flags"]
        ).cookie_flags(good)
        self.assertEqual(result["status"], "compliant")

    def test_sensitive_in_url_noncompliant(self):
        findings = [{
            "pluginId": "10024",
            "name": "Information Disclosure - Sensitive Information in URL",
            "url": "http://h/p?t=1",
        }]
        evidence = self.builder.build(findings=findings)
        from app.services.bis import rules
        result = rules.sensitive_in_url(evidence)
        self.assertEqual(result["status"], "noncompliant")
        self.assertEqual(result["signal"], "negative")

    def test_tls_https_urls_http_only(self):
        evidence = self.builder.build(findings=[{
            "pluginId": "10038", "name": "CSP Header Not Set",
            "url": "http://h/p", "method": "GET",
        }])
        from app.services.bis import rules
        result = rules.tls_https_urls(evidence)
        self.assertEqual(result["status"], "noncompliant")

    def test_password_fields_partial_with_password_input(self):
        crawl = {
            "page_details": [{
                "page_name": "login",
                "page_status": "visited",
                "elements": [{
                    "tag": "input", "type": "password", "id": "pw",
                    "page": "login",
                }],
            }],
        }
        evidence = self.builder.build(crawl_result=crawl)
        from app.services.bis import rules
        result = rules.password_fields(evidence)
        self.assertEqual(result["status"], "partial")

    def test_logout_presence_detects_keyword(self):
        crawl = {
            "page_details": [{
                "page_name": "main",
                "title": "صفحه اصلی - خروج",
                "page_status": "visited",
            }],
        }
        evidence = self.builder.build(crawl_result=crawl)
        from app.services.bis import rules
        result = rules.logout_presence(evidence)
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["signal"], "positive")

    # --------------------------------------------------------
    # Full evaluation
    # --------------------------------------------------------

    def test_full_evaluation_covers_all_154(self):
        findings = [
            {"pluginId": "10038", "name": "CSP Header Not Set",
             "url": "http://h/p", "method": "GET", "evidence": ""},
            {"pluginId": "10202", "name": "Absence of Anti-CSRF Tokens",
             "url": "http://h/p", "method": "POST", "evidence": ""},
            {"pluginId": "10024",
             "name": "Information Disclosure - Sensitive Information in URL",
             "url": "http://h/p?token=x", "method": "GET", "evidence": "token=x"},
        ]
        evidence = self.builder.build(findings=findings)
        checker = BisChecker(self.catalog)
        result = checker.evaluate(evidence)

        self.assertEqual(result["total"], 154)
        self.assertEqual(sum(result["counts"].values()), 154)
        self.assertEqual(len(result["results"]), 154)
        self.assertEqual(len(result["by_class"]), 8)
        # every result has a Persian reason and a known status key
        for row in result["results"]:
            self.assertIn(row["status"], STATUS_FA)
            self.assertTrue(row["reason"].strip())

    def test_manual_indicators_have_hints(self):
        evidence = self.builder.build()
        checker = BisChecker(self.catalog)
        result = checker.evaluate(evidence)
        for row in result["results"]:
            if row["status"] == STATUS_MANUAL:
                self.assertTrue(
                    row["recommendation"].strip(),
                    "manual hint missing for %s" % row["id"],
                )

    def test_ai_path_used_when_service_available(self):
        findings = [{
            "pluginId": "10096",
            "name": "Information Disclosure - Suspicious Comments",
            "url": "http://h/p", "method": "GET", "evidence": "API_KEY",
        }]
        evidence = self.builder.build(findings=findings)
        ai = FakeAIService()
        checker = BisChecker(self.catalog, ai_service=ai)
        result = checker.evaluate(evidence)
        self.assertTrue(ai.calls)
        by_id = {row["id"]: row for row in result["results"]}
        row = by_id["FDP_ACC_EXT.1.3"]  # pure ai plan
        self.assertEqual(row["status"], STATUS_NONCOMPLIANT)
        all_prompts = "\n".join(ai.calls)
        self.assertIn("FDP_ACC_EXT.1.3", all_prompts)

    def test_ai_failure_falls_back(self):
        class BrokenAI:
            def analyze(self, prompt):
                raise RuntimeError("down")

        evidence = self.builder.build()
        checker = BisChecker(self.catalog, ai_service=BrokenAI())
        result = checker.evaluate(evidence)
        by_id = {row["id"]: row for row in result["results"]}
        # pure ai plan without ai -> not assessable
        self.assertEqual(
            by_id["FDP_ACC_EXT.1.3"]["status"], STATUS_NOT_ASSESSABLE
        )

    def test_ai_response_parsing(self):
        raw = '```json\n{"status": "partial", "reason": "نشانه مثبت", ' \
              '"refs": [], "recommendation": "بررسی"}\n```'
        parsed = parse_ai_bis_response(raw)
        self.assertEqual(parsed["status"], "partial")

    # --------------------------------------------------------
    # Report builder
    # --------------------------------------------------------

    def test_report_builder_structure(self):
        evidence = self.builder.build(findings=[{
            "pluginId": "10024",
            "name": "Information Disclosure - Sensitive Information in URL",
            "url": "http://h/p?t=1", "method": "GET", "evidence": "",
        }])
        checker = BisChecker(self.catalog)
        result = checker.evaluate(evidence)
        report = build_bis_report(result, self.catalog, "sakha")

        self.assertEqual(report["meta"]["total"], 154)
        self.assertEqual(len(report["matrix"]), 154)
        self.assertEqual(len(report["class_summary"]), 8)
        self.assertEqual(
            sum(report["status_counts_fa"].values()), 154
        )
        manual_ids = {
            row["id"] for row in report["matrix"]
            if row["status"] in (STATUS_MANUAL, STATUS_NOT_ASSESSABLE)
        }
        self.assertEqual(
            {row["id"] for row in report["manual_checklist"]}, manual_ids
        )
        # noncompliant rows cite evidence
        noncompliant = [
            row for row in report["matrix"]
            if row["status"] == STATUS_NONCOMPLIANT
        ]
        self.assertTrue(noncompliant)
        self.assertTrue(noncompliant[0]["reason"].strip())


if __name__ == "__main__":
    unittest.main()
