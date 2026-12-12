"""BIS (Bank Information Security) indicator assessment package.

Evaluates all 154 security indicators from the BIS Security Target
document (BIS_REQ_MO775_Web) against evidence collected during an
assessment run (crawl results + OWASP ZAP findings).

Layers:
- registry.py: loads bis_catalog.json (154 indicators, 8 classes)
- bis_plans.py: per-indicator evaluation strategy (rule/ai/hybrid/manual)
- evidence.py: builds a unified evidence bundle from crawl + findings
- rules.py: deterministic technical checks over the evidence bundle
- bis_checker.py: BisChecker engine dispatching every indicator
- bis_report_builder.py: aggregates results into a report-ready structure
"""

from .bis_checker import BisChecker
from .evidence import EvidenceBuilder
from .registry import BisIndicator, load_catalog

__all__ = [
    "BisChecker",
    "EvidenceBuilder",
    "BisIndicator",
    "load_catalog",
]
