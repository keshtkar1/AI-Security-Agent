import unittest

from app.services.security_analysis_service import SecurityAnalysisService


class _UnusedAIService:
    def analyze(self, prompt):
        raise AssertionError("AI service should not be called by validator tests")


class SecurityAnalysisServiceValidationTests(unittest.TestCase):

    def setUp(self):
        self.service = SecurityAnalysisService(_UnusedAIService())

    def test_empty_structured_response_is_rejected(self):
        result = self.service._validate_structured_analysis(
            structured={
                "executive_summary": "",
                "overall_security": {},
                "finding_analysis": [],
                "false_positive_candidates": [],
                "prioritized_remediation": [],
                "further_investigation": [],
                "verification_plan": [],
            },
            allowed_finding_ids={"finding-1"},
            risk_summary={"high": 0, "medium": 1},
        )
        self.assertIsNone(result)

    def test_structured_response_requires_real_finding_or_actionable_detail(self):
        result = self.service._validate_structured_analysis(
            structured={
                "executive_summary": "خلاصه ارزیابی امنیتی",
                "overall_security": {
                    "assessment": "ریسک متوسط مشاهده شد",
                    "risk_level": "medium",
                    "reason": "یک مورد نیازمند بررسی است",
                },
                "finding_analysis": [],
                "prioritized_remediation": [],
                "further_investigation": [],
                "verification_plan": [],
            },
            allowed_finding_ids={"finding-1"},
            risk_summary={"high": 0, "medium": 1},
        )
        self.assertIsNone(result)

    def test_valid_finding_analysis_is_accepted(self):
        result = self.service._validate_structured_analysis(
            structured={
                "executive_summary": "خلاصه ارزیابی امنیتی",
                "overall_security": {
                    "assessment": "ریسک متوسط مشاهده شد",
                    "risk_level": "medium",
                    "reason": "یک مورد نیازمند اصلاح است",
                },
                "finding_analysis": [{
                    "finding_id": "finding-1",
                    "title": "عنوان یافته",
                    "technical_description": "شرح فنی مبتنی بر شواهد",
                    "security_impact": "اثر امنیتی احتمالی",
                    "confidence_assessment": "اطمینان متوسط",
                    "application_context": "صفحه مشاهده‌شده",
                    "evidence_basis": "شواهد ZAP و Crawl",
                    "unknowns": "تنظیمات داخلی APEX در دسترس نیست",
                    "verification_needed": True,
                    "recommended_action": "بررسی تنظیمات محافظتی",
                    "verification_method": "تکرار آزمون پس از اصلاح",
                }],
                "prioritized_remediation": [],
                "further_investigation": [],
                "verification_plan": [],
            },
            allowed_finding_ids={"finding-1"},
            risk_summary={"high": 0, "medium": 1},
        )
        self.assertIsNotNone(result)
        self.assertEqual(len(result["finding_analysis"]), 1)

    def test_crawl_context_is_compacted_for_apex_analysis(self):
        context = self.service._build_apex_context({
            "application": "sakha_register",
            "crawl_strategy": "configured_pages_only",
            "total_visited_pages": 1,
            "page_details": [{
                "page_id": "subscriber-main-page",
                "page_name": "صفحه اصلی",
                "page_status": "visited",
                "page_text": "فرم ثبت اطلاعات",
                "page_text_length": 16,
                "forms": [{"id": "wwvFlowForm", "method": "POST"}],
                "elements": [{
                    "tag": "input",
                    "type": "hidden",
                    "name": "pSalt",
                    "text": "",
                    "attributes": {}
                }]
            }],
            "network_summary": {"total_requests": 2, "xhr_requests": 0, "fetch_requests": 0}
        })
        self.assertEqual(context["context_status"], "available")
        self.assertEqual(context["pages"][0]["forms"][0]["method"], "POST")
        self.assertEqual(context["pages"][0]["elements"][0]["name"], "pSalt")
        self.assertTrue(context["limitations"])


    def test_ai_analysis_is_split_into_small_batches(self):
        import json
        import os
        from unittest.mock import patch

        class _BatchAI:
            def __init__(self):
                self.calls = []

            def analyze(self, prompt):
                ids = json.loads(prompt)
                self.calls.append(ids)
                response = {
                    "executive_summary": "خلاصه فارسی",
                    "overall_security": {
                        "assessment": "نیازمند بررسی",
                        "risk_level": "medium",
                        "reason": "بر اساس شواهد موجود"
                    },
                    "risk_distribution": {"high": 0, "medium": 1},
                    "finding_analysis": [{
                        "finding_id": finding_id,
                        "title": "عنوان فارسی",
                        "technical_description": "شرح فنی فارسی",
                        "security_impact": "اثر امنیتی فارسی",
                        "confidence_assessment": "اطمینان متوسط",
                        "application_context": "صفحه مشاهده‌شده",
                        "evidence_basis": "شواهد ورودی",
                        "unknowns": "اطلاعات تکمیلی در دسترس نیست",
                        "verification_needed": True,
                        "recommended_action": "اقدام اصلاحی",
                        "verification_method": "روش بررسی"
                    } for finding_id in ids],
                    "false_positive_candidates": [],
                    "further_investigation": [],
                    "prioritized_remediation": [],
                    "verification_plan": [],
                    "limitations": []
                }
                return json.dumps(response, ensure_ascii=False)

        ai = _BatchAI()
        service = SecurityAnalysisService(ai)
        service._build_prompt = lambda **kwargs: json.dumps([
            group["finding_id"] for group in kwargs["finding_groups"]
        ])
        service._extract_json = lambda value: json.loads(value)
        service._validate_structured_analysis = lambda structured, **kwargs: structured

        groups = [{"finding_id": f"finding-{index}"} for index in range(5)]
        findings = [{"finding_id": f"finding-{index}"} for index in range(5)]

        with patch.dict(os.environ, {"AI_ANALYSIS_BATCH_SIZE": "2"}):
            result = service._analyze_findings_in_batches(
                application="sakha_register",
                total_findings=5,
                analyzed_findings=5,
                truncated=False,
                risk_summary={"high": 0, "medium": 1},
                selected_findings=findings,
                selected_groups=groups,
                apex_context={"available": False}
            )

        self.assertEqual(len(ai.calls), 3)
        self.assertEqual([len(batch) for batch in ai.calls], [2, 2, 1])
        self.assertEqual(len(result["finding_analysis"]), 5)

    def test_invalid_multi_group_response_is_retried_as_single_groups(self):
        import json
        import os
        from unittest.mock import patch

        def make_response(ids):
            return {
                "executive_summary": "خلاصه فارسی",
                "overall_security": {
                    "assessment": "نیازمند بررسی",
                    "risk_level": "medium",
                    "reason": "بر اساس شواهد موجود"
                },
                "finding_analysis": [{
                    "finding_id": finding_id,
                    "title": "عنوان فارسی",
                    "technical_description": "شرح فنی فارسی",
                    "security_impact": "اثر امنیتی فارسی",
                    "confidence_assessment": "اطمینان متوسط",
                    "application_context": "صفحه مشاهده‌شده",
                    "evidence_basis": "شواهد ورودی",
                    "unknowns": "اطلاعات تکمیلی در دسترس نیست",
                    "verification_needed": True,
                    "recommended_action": "اقدام اصلاحی",
                    "verification_method": "روش بررسی"
                } for finding_id in ids],
                "false_positive_candidates": [],
                "prioritized_remediation": [],
                "further_investigation": [],
                "verification_plan": [],
                "limitations": []
            }

        class _RecoveringAI:
            def __init__(self):
                self.calls = []

            def analyze(self, prompt):
                ids = json.loads(prompt)
                self.calls.append(ids)
                if len(self.calls) == 1:
                    # Deliberately omit one required finding to trigger adaptive splitting.
                    return json.dumps(make_response(ids[:1]), ensure_ascii=False)
                return json.dumps(make_response(ids), ensure_ascii=False)

        ai = _RecoveringAI()
        service = SecurityAnalysisService(ai)
        service._build_prompt = lambda **kwargs: json.dumps([
            group["finding_id"] for group in kwargs["finding_groups"]
        ])
        groups = [{"finding_id": "finding-1"}, {"finding_id": "finding-2"}]
        findings = [{"finding_id": "finding-1"}, {"finding_id": "finding-2"}]

        with patch.dict(os.environ, {"AI_ANALYSIS_BATCH_SIZE": "2"}):
            result = service._analyze_findings_in_batches(
                application="sakha_register",
                total_findings=2,
                analyzed_findings=2,
                truncated=False,
                risk_summary={"high": 0, "medium": 1},
                selected_findings=findings,
                selected_groups=groups,
                apex_context={"available": False}
            )

        self.assertEqual([len(call) for call in ai.calls], [2, 1, 1])
        self.assertEqual(
            {item["finding_id"] for item in result["finding_analysis"]},
            {"finding-1", "finding-2"}
        )

    def test_validator_requires_every_unique_group_and_complete_fields(self):
        base = {
            "executive_summary": "خلاصه ارزیابی امنیتی",
            "overall_security": {
                "assessment": "ریسک نیازمند بررسی است",
                "risk_level": "medium",
                "reason": "شواهد محدود هستند"
            },
            "finding_analysis": [{
                "finding_id": "finding-1",
                "title": "عنوان",
                "technical_description": "شرح فنی",
                "security_impact": "اثر",
                "confidence_assessment": "اطمینان محدود",
                "application_context": "صفحه اصلی و فرم ثبت",
                "evidence_basis": "شواهد صفحه و هشدار ZAP",
                "unknowns": "تنظیمات SSP مشاهده نشده است",
                "verification_needed": True,
                "recommended_action": "اقدام اصلاحی",
                "verification_method": "روش بررسی"
            }],
            "prioritized_remediation": [],
            "further_investigation": [],
            "verification_plan": []
        }
        result = self.service._validate_structured_analysis(
            structured=base,
            allowed_finding_ids={"finding-1", "finding-2"},
            risk_summary={"high": 0, "medium": 1},
            required_finding_ids={"finding-1", "finding-2"}
        )
        self.assertIsNone(result)

        base["finding_analysis"][0]["verification_method"] = ""
        result = self.service._validate_structured_analysis(
            structured=base,
            allowed_finding_ids={"finding-1"},
            risk_summary={"high": 0, "medium": 1},
            required_finding_ids={"finding-1"}
        )
        self.assertIsNone(result)

    def test_apex_context_and_path_session_are_masked(self):
        result = self.service._sanitize_url(
            "https://example.test/ords/r/sakha/sakha_register/page/123456789"
            "?p_context=app:page:987654321&cs=CHECKSUMSECRET&item=visible"
        )
        for secret in ("123456789", "987654321", "CHECKSUMSECRET"):
            self.assertNotIn(secret, result)
        self.assertIn("[MASKED]", result)
        self.assertIn("item=visible", result)


if __name__ == "__main__":
    unittest.main(verbosity=2)