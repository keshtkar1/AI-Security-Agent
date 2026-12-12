"""Aggregate BIS evaluation results into a report-ready structure.

The builder produces a dict consumed by the report service (and by
offline document generation):
- header/meta + evidence summary
- class-level summary (8 classes)
- full 154-row matrix (id, class, description, strategy, status,
  reason, refs, recommendation)
- manual attestation checklist (for product team)
- limitations
"""

from .bis_checker import (
    STATUS_COMPLIANT,
    STATUS_FA,
    STATUS_MANUAL,
    STATUS_NONCOMPLIANT,
    STATUS_NOT_ASSESSABLE,
    STATUS_PARTIAL,
)

STATUS_ORDER = [
    STATUS_COMPLIANT,
    STATUS_PARTIAL,
    STATUS_NONCOMPLIANT,
    STATUS_MANUAL,
    STATUS_NOT_ASSESSABLE,
]


def build_bis_report(assessment_result, catalog, application_name=""):
    """Turn a BisChecker.evaluate() result into a report dict."""

    indicators = {item["id"]: item for item in catalog["indicators"]}

    matrix = []
    manual_checklist = []
    for result in assessment_result["results"]:
        item = indicators[result["id"]]
        row = {
            "row": item["row"],
            "id": result["id"],
            "class": item["class"],
            "class_fa": item["class_fa"],
            "description": item["description"],
            "strategy_fa": _strategy_fa(result["strategy"]),
            "status": result["status"],
            "status_fa": STATUS_FA.get(result["status"], result["status"]),
            "reason": result["reason"],
            "refs": result["refs"],
            "recommendation": result["recommendation"],
        }
        matrix.append(row)
        if result["status"] in (STATUS_MANUAL, STATUS_NOT_ASSESSABLE):
            manual_checklist.append(
                {
                    "row": item["row"],
                    "id": result["id"],
                    "class_fa": item["class_fa"],
                    "description": item["description"],
                    "hint": result["recommendation"]
                    or "اظهار محصول درباره این شاخص لازم است.",
                }
            )

    class_summary = []
    for bucket in assessment_result["by_class"]:
        class_summary.append(
            {
                "class": bucket["class"],
                "class_fa": bucket["class_fa"],
                "class_en": bucket["class_en"],
                "total": bucket["total"],
                "counts": bucket["counts"],
                "counts_fa": {
                    STATUS_FA[s]: c for s, c in bucket["counts"].items()
                },
            }
        )

    counts = assessment_result["counts"]
    return {
        "meta": {
            "application": application_name,
            "catalog_source": catalog.get("source", ""),
            "catalog_version": catalog.get("version", ""),
            "total": assessment_result["total"],
        },
        "evidence_summary": assessment_result["evidence_summary"],
        "status_counts_fa": {
            STATUS_FA[s]: counts.get(s, 0) for s in STATUS_ORDER
        },
        "compliance_rate": assessment_result["compliance_rate"],
        "class_summary": class_summary,
        "matrix": matrix,
        "manual_checklist": manual_checklist,
        "limitations": [
            "ارزیابی شاخص‌های قاعده‌محور فقط بر اساس شواهد گردآوری‌شده در "
            "اجرا انجام شده است؛ فقدان یافته به معنای انطباق نیست.",
            "شاخص‌های معماری و رفتار سمت سرور به‌صورت خودکار قابل اثبات "
            "نیستند و نیازمند اظهار دستی محصول هستند (چک‌لیست پیوست).",
            "تحلیل هوش مصنوعی فقط برای شاخص‌های مبتنی بر محتوا استفاده "
            "می‌شود و خروجی آن همراه با دلیل و شواهد ثبت می‌گردد.",
        ],
    }


def _strategy_fa(strategy):
    labels = {
        "rule": "بررسی فنی خودکار",
        "ai": "تحلیل هوش مصنوعی",
        "hybrid": "ترکیبی",
        "manual": "اظهار دستی",
    }
    return labels.get(strategy, strategy)
