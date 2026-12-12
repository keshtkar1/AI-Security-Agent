"""Evidence builder: unify crawl results and OWASP ZAP findings into
a single evidence bundle consumed by the BIS rule checks.

The bundle tolerates missing parts: an offline evaluation may only have
ZAP findings, while a full assessment run also provides crawl pages,
forms, elements, response headers and cookies.

Evidence fields:
- alerts:    normalized ZAP alerts (pluginId, name, url, param, evidence, risk)
- urls:      observed request URLs (from findings and crawl)
- pages:     crawl page_details records (optional)
- forms:     crawl form records (optional)
- elements:  crawl interactive element records (optional)
- headers:   {url: {header_name: value}} (optional)
- cookies:   [{name, domain, path, secure, http_only, same_site}] (optional)
- host/scheme: primary target identity derived from observed URLs
"""

import logging
from collections import Counter, OrderedDict
from urllib.parse import urlparse

logger = logging.getLogger(__name__)


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return []


def _normalize_alert(raw):
    """Normalize one ZAP finding record into a stable shape."""

    if not isinstance(raw, dict):
        return None
    alert = {
        "plugin_id": str(
            raw.get("pluginId") or raw.get("plugin_id") or ""
        ),
        "name": str(raw.get("name") or raw.get("alert") or "").strip(),
        "url": str(raw.get("url") or "").strip(),
        "method": str(raw.get("method") or "").strip(),
        "param": str(raw.get("param") or "").strip(),
        "evidence": str(raw.get("evidence") or "").strip(),
        "risk": str(raw.get("risk") or "").strip().lower(),
        "confidence": str(raw.get("confidence") or "").strip(),
        "description": str(raw.get("description") or "").strip(),
        "solution": str(raw.get("solution") or "").strip(),
        "cweid": str(raw.get("cweid") or "").strip(),
    }
    if not alert["name"] and not alert["plugin_id"]:
        return None
    return alert


class EvidenceBuilder:
    """Build the unified evidence bundle."""

    def build(self, crawl_result=None, findings=None,
              headers=None, cookies=None) -> dict:
        evidence = {
            "alerts": [],
            "urls": [],
            "pages": [],
            "forms": [],
            "elements": [],
            "headers": headers or {},
            "cookies": cookies or [],
        }

        alerts = evidence["alerts"]
        url_records = OrderedDict()

        def add_url(url, method="GET", status=None):
            url = str(url or "").strip()
            if not url:
                return
            key = (url, method)
            if key not in url_records:
                url_records[key] = {
                    "url": url,
                    "method": str(method or "GET").upper(),
                    "status": status,
                }

        # --- ZAP findings ---
        for raw in _as_list(findings):
            alert = _normalize_alert(raw)
            if alert:
                alerts.append(alert)
                if alert["url"]:
                    add_url(alert["url"], alert["method"] or "GET")

        # --- crawl result ---
        if isinstance(crawl_result, dict):
            pages = crawl_result.get("page_details") or []
            for page in _as_list(pages):
                if isinstance(page, dict):
                    evidence["pages"].append(page)
                    add_url(
                        page.get("actual_url") or page.get("configured_url"),
                        "GET",
                        page.get("page_status"),
                    )
                    for form in _as_list(page.get("forms")):
                        if isinstance(form, dict):
                            record = dict(form)
                            record.setdefault("page", page.get("page_name"))
                            evidence["forms"].append(record)
                    for element in _as_list(page.get("elements")):
                        if isinstance(element, dict):
                            record = dict(element)
                            record.setdefault("page", page.get("page_name"))
                            evidence["elements"].append(record)

            # top-level forms/elements (coverage-service shape)
            if not evidence["forms"]:
                for form in _as_list(crawl_result.get("forms")):
                    if isinstance(form, dict):
                        evidence["forms"].append(dict(form))
            if not evidence["elements"]:
                for element in _as_list(crawl_result.get("elements")):
                    if isinstance(element, dict):
                        evidence["elements"].append(dict(element))

            for request in _as_list(crawl_result.get("network_requests")):
                if isinstance(request, dict):
                    add_url(request.get("url"), request.get("method"), request.get("status"))

            observed = crawl_result.get("observed_internal_links")
            if isinstance(observed, dict):
                for page_url, links in observed.items():
                    add_url(page_url)
                    for link in _as_list(links):
                        add_url(link)

        evidence["urls"] = list(url_records.values())
        evidence["host"], evidence["scheme"] = self._primary_target(evidence)
        evidence["summary"] = self._summarize(evidence)
        return evidence

    def _primary_target(self, evidence):
        """Derive the primary host/scheme from observed URLs."""

        hosts = Counter()
        schemes = Counter()
        for record in evidence["urls"]:
            parsed = urlparse(record["url"])
            if parsed.hostname:
                hosts[parsed.netloc] += 1
            if parsed.scheme:
                schemes[parsed.scheme.lower()] += 1
        if not hosts:
            return "", ""
        host = hosts.most_common(1)[0][0]
        scheme = schemes.most_common(1)[0][0] if schemes else ""
        return host, scheme

    def _summarize(self, evidence):
        """Short counts for reports and AI prompts."""

        alert_names = Counter(a["name"] for a in evidence["alerts"])
        return {
            "alerts": len(evidence["alerts"]),
            "alert_types": len(alert_names),
            "alert_names": dict(alert_names),
            "urls": len(evidence["urls"]),
            "pages": len(evidence["pages"]),
            "forms": len(evidence["forms"]),
            "elements": len(evidence["elements"]),
            "headers_urls": len(evidence["headers"]),
            "cookies": len(evidence["cookies"]),
            "host": evidence.get("host", ""),
            "scheme": evidence.get("scheme", ""),
        }
