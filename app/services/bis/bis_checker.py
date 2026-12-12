"""BisChecker: evaluate every BIS indicator against the evidence bundle.

Dispatch per bis_plans.py:
- "rule":   run the bound rule; map the result directly.
- "ai":     AI structured judgment over the evidence (requires an
            ai_service exposing analyze(prompt) -> str).
- "hybrid": rule first; if inconclusive, AI; if AI unavailable,
            manual attestation.
- "manual": manual_required with an attestation hint (rule evidence is
            attached when a support rule is bound).

Indicator statuses:
- compliant        مطابق
- noncompliant     عدم انطباق
- partial          انطباق نسبی / نشانه مثبت نیازمند تایید
- manual_required  نیازمند اظهار دستی محصول
- not_assessable   غیرقابل ارزیابی با شواهد موجود
"""

import logging
import re

from .bis_plans import BIS_PLANS, validate_plans
from .rules import run_rule

logger = logging.getLogger(__name__)

STATUS_COMPLIANT = "compliant"
STATUS_NONCOMPLIANT = "noncompliant"
STATUS_PARTIAL = "partial"
STATUS_MANUAL = "manual_required"
STATUS_NOT_ASSESSABLE = "not_assessable"

STATUS_FA = {
    STATUS_COMPLIANT: "منطبق",
    STATUS_NONCOMPLIANT: "عدم انطباق",
    STATUS_PARTIAL: "انطباق نسبی",
    STATUS_MANUAL: "نیازمند اظهار دستی",
    STATUS_NOT_ASSESSABLE: "غیرقابل ارزیابی خودکار",
}

STRATEGY_FA = {
    "rule": "بررسی فنی خودکار",
    "ai": "تحلیل هوش مصنوعی",
    "hybrid": "ترکیبی (قاعده + هوش مصنوعی)",
    "manual": "اظهار دستی محصول",
}

_RULE_TO_STATUS = {
    "compliant": STATUS_COMPLIANT,
    "noncompliant": STATUS_NONCOMPLIANT,
    "partial": STATUS_PARTIAL,
    "insufficient": None,  # escalation decision
}

_INCONCLUSIVE = {"insufficient", None}


class BisChecker:
    """Evaluate all indicators; ai_service is optional and duck-typed
    (must expose analyze(prompt) -> str)."""

    def __init__(self, catalog, ai_service=None):
        self.catalog = catalog
        self.ai_service = ai_service
        validate_plans(catalog)

    def evaluate(self, evidence) -> dict:
        indicators = self.catalog["indicators"]
        results = []
        counts = {s: 0 for s in STATUS_FA}
        for item in indicators:
            result = self._evaluate_one(item, evidence)
            counts[result["status"]] += 1
            results.append(result)

        return self._aggregate(results, counts, evidence)

    # ------------------------------------------------------------
    # Single indicator
    # ------------------------------------------------------------

    def _evaluate_one(self, item, evidence):
        plan = BIS_PLANS[item["id"]]
        strategy = plan["strategy"]

        rule_result = None
        if plan["rule"]:
            rule_result = run_rule(plan["rule"], evidence)
        if plan.get("manual_hint") and plan["rule"] is None:
            rule_result = None

        if strategy == "manual":
            return self._manual_result(item, plan, rule_result)

        if strategy == "rule":
            return self._rule_result(item, plan, rule_result)

        if strategy == "ai":
            ai_result = self._ai_result(item, plan, evidence)
            if ai_result:
                return ai_result
            return {
                "id": item["id"],
                "status": STATUS_NOT_ASSESSABLE,
                "reason": "تحلیل هوش مصنوعی در این اجرا در دسترس نبود و "
                          "قاعده قطعی برای این شاخص تعریف نشده است.",
                "strategy": strategy,
                "refs": [],
                "recommendation": self._default_ai_hint(item),
            }

        # hybrid
        if rule_result and rule_result["status"] not in ("insufficient",):
            return self._rule_result(item, plan, rule_result)
        ai_result = self._ai_result(item, plan, evidence, rule_result)
        if ai_result:
            return ai_result
        return self._manual_result(item, plan, rule_result)

    def _rule_result(self, item, plan, rule_result):
        if rule_result is None:
            return {
                "id": item["id"],
                "status": STATUS_NOT_ASSESSABLE,
                "reason": "قاعده‌ای برای اجرا تنظیم نشده است.",
                "strategy": plan["strategy"],
                "refs": [],
                "recommendation": plan.get("manual_hint") or "",
            }
        status = _RULE_TO_STATUS.get(rule_result["status"])
        if status is None:
            if plan.get("manual_hint"):
                return self._manual_result(item, plan, rule_result)
            return {
                "id": item["id"],
                "status": STATUS_NOT_ASSESSABLE,
                "reason": rule_result["reason"],
                "strategy": plan["strategy"],
                "refs": rule_result["refs"],
                "recommendation": "",
            }
        return {
            "id": item["id"],
            "status": status,
            "reason": rule_result["reason"],
            "strategy": plan["strategy"],
            "refs": rule_result["refs"],
            "recommendation": self._recommendation(status, item["description"]),
        }

    def _manual_result(self, item, plan, rule_result):
        reason = "این شاخص رفتار سمت سرور/معماری محصول است و از شواهد "
        reason += "خارجی ارزیابی خودکار قطعی ندارد؛ اظهار محصول لازم است."
        refs = []
        if rule_result and rule_result["status"] != "insufficient":
            reason += " نشانه فنی مشاهده‌شده: " + rule_result["reason"]
            refs = rule_result["refs"]
        return {
            "id": item["id"],
            "status": STATUS_MANUAL,
            "reason": reason,
            "strategy": plan["strategy"],
            "refs": refs,
            "recommendation": plan.get("manual_hint") or "",
        }

    # ------------------------------------------------------------
    # AI path
    # ------------------------------------------------------------

    def _ai_result(self, item, plan, evidence, rule_result=None):
        if not self.ai_service or not plan.get("ai_topic"):
            return None
        prompt = build_bis_prompt(item, plan["ai_topic"], evidence, rule_result)
        try:
            raw = self.ai_service.analyze(prompt)
        except Exception:
            logger.exception("BIS AI analysis failed for %s", item["id"])
            return None
        parsed = parse_ai_bis_response(raw)
        if not parsed:
            return None
        status = parsed.get("status")
        if status not in (STATUS_COMPLIANT, STATUS_NONCOMPLIANT,
                          STATUS_PARTIAL, STATUS_MANUAL,
                          STATUS_NOT_ASSESSABLE):
            return None
        return {
            "id": item["id"],
            "status": status,
            "reason": parsed.get("reason", "").strip() or "تحلیل هوش مصنوعی.",
            "strategy": plan["strategy"],
            "refs": parsed.get("refs", [])[:5],
            "recommendation": parsed.get("recommendation", "").strip()
            or plan.get("manual_hint") or "",
        }

    def _default_ai_hint(self, item):
        plan = BIS_PLANS.get(item["id"], {})
        return plan.get("manual_hint") or (
            "این شاخص نیازمند اظهار یا بازبینی دستی محصول است."
        )

    def _recommendation(self, status, description):
        if status == STATUS_NONCOMPLIANT:
            return "اصلاح مورد غیرمنطبق بر اساس شرح شاخص: " + description
        if status == STATUS_PARTIAL:
            return ("نشانه مثبت مشاهده شد؛ برای تایید نهایی اظهار یا "
                    "بررسی مکمل لازم است.")
        return ""

    # ------------------------------------------------------------
    # Aggregation
    # ------------------------------------------------------------

    def _aggregate(self, results, counts, evidence):
        by_class = {}
        for result, item in zip(
            results,
            self.catalog["indicators"],
        ):
            cls = item["class"]
            bucket = by_class.setdefault(
                cls,
                {
                    "class": cls,
                    "class_fa": item["class_fa"],
                    "class_en": item["class_en"],
                    "total": 0,
                    "counts": {s: 0 for s in STATUS_FA},
                },
            )
            bucket["total"] += 1
            bucket["counts"][result["status"]] += 1

        compliant = counts[STATUS_COMPLIANT]
        total = len(results)
        return {
            "total": total,
            "counts": counts,
            "compliance_rate": round(100.0 * compliant / total, 1) if total else 0.0,
            "by_class": list(by_class.values()),
            "results": results,
            "evidence_summary": evidence.get("summary", {}),
        }


# ============================================================
# AI prompt building / response parsing (Persian, structured JSON)
# ============================================================

AI_TOPIC_LABELS = {
    "weak_crypto": "الگوریتم‌ها و پیکربندی رمزنگاری",
    "change_password": "امکان تغییر رمز عبور توسط کاربر",
    "mfa_presence": "وجود احراز هویت چندعاملی",
    "enumeration": "شمارش/استنتاج وجود حساب کاربری",
    "third_party_sharing": "اشتراک داده با طرف‌های ثالث",
    "data_masking": "پوشاندن داده حساس در پاسخ‌ها",
    "server_side_authz": "اعمال کنترل دسترسی سمت سرور",
    "response_minimization": "بازگرداندن فقط فیلدهای ضروری در پاسخ",
    "error_messages": "پیام‌های خطای عمومی بدون افشا",
    "input_validation": "اعتبارسنجی ورودی با فهرست مجاز",
    "output_encoding": "کدگذاری متناسب خروجی",
    "html_sanitization": "پاک‌سازی HTML با کتابخانه شناخته‌شده",
    "text_processing": "پردازش امن محتوای متنی",
    "debug_mode": "غیرفعال بودن حالت اشکال‌زدایی در عملیات",
    "last_login_display": "نمایش آخرین نشست موفق",
    "tls_config": "پیکربندی TLS",
}

TOPIC_GUIDANCE = {
    "third_party_sharing": (
        "نظر بده آیا نشانه‌هایی از ارسال داده حساس به دامنه‌های ثالث "
        "(اسکریپت خارجی، لینک با پارامتر داده) در شواهد دیده می‌شود."
    ),
    "data_masking": (
        "نظر بده آیا در شواهد، داده حساس (توکن، شماره کارت، ملی) بدون "
        "ماسک‌سازی دیده می‌شود."
    ),
    "response_minimization": (
        "نظر بده آیا شواهد نشانه بازگرداندن فیلدهای بیش از نیاز دارند."
    ),
    "enumeration": (
        "نظر بده آیا شواهد نشانه تفاوت پاسخ برای حساب موجود/ناموجون دارند."
    ),
    "mfa_presence": (
        "نظر بده آیا در صفحات مشاهده‌شده نشانه‌ای از MFA دیده می‌شود."
    ),
    "change_password": (
        "نظر بده آیا شواهد نشانه وجود مسیر تغییر رمز عبور دارند."
    ),
    "last_login_display": (
        "نظر بده آیا نشانه‌ای از نمایش آخرین ورود موفق به کاربر دیده می‌شود."
    ),
    "text_processing": (
        "نظر بده آیا شواهد (X-Content-Type-Options، CSP، محتوا) نشان می‌دهد "
        "محتوای متنی به‌صورت امن پردازش می‌شود."
    ),
    "output_encoding": (
        "نظر بده آیا شواهد نشانه کدگذاری/پاک‌سازی مناسب خروجی دارند یا "
        "یافته‌های XSS موجود خلاف آن را نشان می‌دهند."
    ),
    "input_validation": (
        "نظر بده آیا شواهد نشانه اعتبارسنجی ورودی سمت سرور دارند یا یافته‌های "
        "تزریق/XSS خلاف آن را نشان می‌دهند."
    ),
    "html_sanitization": (
        "نظر بده آیا شواهد نشانه استفاده از پاک‌سازی HTML دارند."
    ),
    "error_messages": (
        "نظر بده آیا شواهد نشانه افشای جزئیات خطا به کاربر دارند."
    ),
    "server_side_authz": (
        "نظر بده آیا شواهد (CSRF، کنترل‌های فرم) نشانه اعمال کنترل دسترسی "
        "سمت سرور دارند."
    ),
    "weak_crypto": (
        "نظر بده آیا شواهد نشانه الگوریتم/پیکربندی رمزنگاری ضعیف دارند."
    ),
    "tls_config": (
        "نظر بده آیا شواهد نشانه پیکربندی TLS مناسب دارند یا ارتباط بدون "
        "رمزنگاری مشاهده می‌شود."
    ),
    "debug_mode": (
        "نظر بده آیا شواهد نشانه فعال بودن حالت اشکال‌زدایی دارند."
    ),
}


def build_bis_prompt(item, topic, evidence, rule_result=None):
    """Build the structured Persian prompt for one indicator."""

    summary = evidence.get("summary", {})
    topic_label = AI_TOPIC_LABELS.get(topic, topic)
    guidance = TOPIC_GUIDANCE.get(topic, "")

    alert_lines = []
    for alert in evidence.get("alerts", [])[:20]:
        alert_lines.append(
            "- %s (plugin %s) @ %s | evidence: %s" % (
                alert.get("name"),
                alert.get("plugin_id") or "?",
                (alert.get("url") or "")[:100],
                (alert.get("evidence") or "")[:100],
            )
        )
    rule_block = ""
    if rule_result:
        rule_block = (
            "نتیجه قاعده فنی: status=%s | reason=%s | refs=%s\n" % (
                rule_result.get("status"),
                rule_result.get("reason", "")[:200],
                "; ".join(rule_result.get("refs", [])[:3]),
            )
        )

    pages = summary.get("pages") or 0
    forms = summary.get("forms") or 0

    prompt = (
        "شما ارزیاب امنیت محصول بانکی هستید. شاخص امنیتی زیر را فقط بر اساس "
        "شواهد ارائه‌شده ارزیابی کنید. از ساخت دانش خارجی درباره محصول "
        "خودداری کنید.\n\n"
        "شناسه شاخص: %s\nکلاس: %s\nشرح شاخص: %s\n"
        "موضوع ارزیابی: %s\n%s\n"
        "خلاصه شواهد: host=%s scheme=%s alerts=%s urls=%s pages=%s forms=%s\n"
        "فهرست یافته‌های اسکنر:\n%s\n"
        "%s\n"
        "فقط یک شیء JSON بدون هیچ متن اضافه برگردانید با این ساختار:\n"
        '{"status": "compliant|noncompliant|partial|manual_required|'
        'not_assessable", "reason": "توضیح فارسی در حداکثر ۲ جمله", '
        '"refs": ["بیشترین ۳ مرجع شواهد"], "recommendation": "توصیه فارسی"}\n'
        "راهنما: اگر شواهد کافی نیست status=not_assessable بدهید؛ اگر نشانه "
        "مثبت اما قطعی نیست status=partial بدهید. status را فقط با مقادیر "
        "انگلیسی بالا بنویسید و بقیه فیلدها فارسی باشند.\n"
        % (
            item["id"],
            item["class"],
            item["description"],
            topic_label,
            guidance,
            summary.get("host", ""),
            summary.get("scheme", ""),
            summary.get("alerts", 0),
            summary.get("urls", 0),
            pages,
            forms,
            "\n".join(alert_lines) if alert_lines else "- (یافته‌ای نیست)",
            rule_block,
        )
    )
    return prompt


def parse_ai_bis_response(raw):
    """Parse the model's JSON object; tolerate code fences."""

    if not isinstance(raw, str):
        return None
    text = raw.strip()
    match = re.search(r"\{.*\}", text, re.S)
    if not match:
        return None
    import json

    try:
        parsed = json.loads(match.group(0))
    except ValueError:
        return None
    if not isinstance(parsed, dict):
        return None
    return parsed
