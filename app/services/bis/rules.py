"""Deterministic technical rule checks over the evidence bundle.

Every rule returns a result dict:
    {
        "status": "compliant" | "noncompliant" | "partial" | "insufficient",
        "signal": "negative" | "positive" | "none",
        "reason": "<Persian explanation>",
        "refs":   ["pluginId/name/url evidence references"],
    }

"insufficient" means the evidence bundle does not cover this control
(absence of evidence is never treated as compliance). The engine maps
statuses onto indicator results and escalates "insufficient" hybrid
plans to AI / manual attestation.
"""

import re
from urllib.parse import urlparse

# ZAP plugin ids used for matching (name matching is also applied as a
# fallback because alert naming differs between ZAP versions).
ZAP_IDS = {
    "csp_missing": "10038",
    "hsts_missing": "10035",
    "xfo_missing": "10020",
    "xcto_missing": "10021",
    "cache_header": "10015",
    "x_powered_by": "10037",
    "server_version": "10036",
    "asp_net_version": "10061",
    "debug_errors": "10023",
    "db_errors": "10026",
    "x_debug_token": "10062",
    "dir_browsing": "10098",
    "insecure_http_method": "10028",
    "git_disclosure": "10046",
    "webinf_disclosure": "10045",
    "env_file": "10058",
    "sensitive_in_url": "10024",
    "sensitive_in_referrer": "10025",
    "base64_disclosure": "10057",
    "suspicious_comments": "10096",
    "cookie_samesite": "10049",
    "cookie_without_secure": "10011",
    "cookie_without_httponly": "10012",
    "session_token_in_url": "10003",
    "csrf_missing": "10202",
    "xss_reflected": "40012",
    "xss_persistent": "40014",
    "user_controllable_attr": "10043",
    "sql_injection": "40016",
    "command_injection": "10048",
    "mixed_content": "10040",
    "insecure_transition": "10041",
    "https_via_http": "10047",
    "weak_js_library": "10095",
    "ssl_policy": "10035",
}

NAME_PATTERNS = {
    "csp": re.compile(r"content security policy", re.I),
    "hsts": re.compile(r"strict-transport|https strict transport", re.I),
    "xcto": re.compile(r"x-content-type-options", re.I),
    "xfo": re.compile(r"x-frame-options", re.I),
    "dir_browsing": re.compile(r"directory brows|directory listing", re.I),
    "trace": re.compile(r"insecure http method|trace", re.I),
    "server_version": re.compile(
        r"server leaks version|x-powered-by|asp\.net version", re.I
    ),
    "debug": re.compile(r"debug error|debug token|stack trace", re.I),
    "db_errors": re.compile(r"database error|sql error|oracle error", re.I),
    "vcs": re.compile(r"git|web-inf|\.env|svn|source code disclosure", re.I),
    "sensitive_url": re.compile(r"sensitive information in url|token.*url", re.I),
    "comments": re.compile(r"suspicious comments", re.I),
    "base64": re.compile(r"base64 disclosure", re.I),
    "cookie": re.compile(r"cookie|samesite", re.I),
    "session_url": re.compile(r"session token.*url|url rewrite", re.I),
    "csrf": re.compile(r"anti-csrf|csrf", re.I),
    "xss": re.compile(r"xss|cross site scripting|user controllable", re.I),
    "injection": re.compile(r"sql injection|command injection|xpath|ldap injection", re.I),
    "tls": re.compile(r"ssl|tls|cipher|weak algorithm|md5|sha-?1|rc4|des", re.I),
    "certificate": re.compile(r"certificate|cert expir|self-signed|hostname mismatch", re.I),
    "mixed_content": re.compile(r"mixed content|insecure transition|https.*via http", re.I),
    "enumeration": re.compile(r"enumeration|user enumeration|username", re.I),
    "brute": re.compile(r"brute|rate limit|lockout", re.I),
    "cache": re.compile(r"cache-control|cache control", re.I),
    "file_exposure": re.compile(
        r"backup file|source code disclosure|\.env|git|web-inf|svn", re.I
    ),
}

MANDATORY_SECURITY_HEADERS = [
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
    "strict-transport-security",
    "cache-control",
]


def _result(status, reason, refs, signal="none"):
    return {
        "status": status,
        "signal": signal,
        "reason": reason,
        "refs": refs[:8],
    }


def _alerts(evidence):
    return evidence.get("alerts", [])


def _matching_alerts(evidence, ids=None, pattern=None):
    """Return alerts matching plugin ids and/or a name regex."""

    matched = []
    for alert in _alerts(evidence):
        hit = False
        if ids and alert.get("plugin_id") in ids:
            hit = True
        if not hit and pattern and pattern.search(alert.get("name", "")):
            hit = True
        if hit:
            matched.append(alert)
    return matched


def _alert_refs(alerts):
    refs = []
    for alert in alerts:
        refs.append(
            "%s / %s @ %s" % (
                alert.get("plugin_id") or "?",
                alert.get("name") or "?",
                (alert.get("url") or "?")[:120],
            )
        )
    return refs


# ============================================================
# Individual rules
# ============================================================

def security_headers(evidence):
    """Mandatory security-header set on responses (FMT_CFG_EXT.5.1,
    FMT_CFG_EXT.3.1)."""

    headers = evidence.get("headers") or {}
    refs, negative = [], []

    header_alerts = _matching_alerts(
        evidence,
        ids={ZAP_IDS["csp_missing"], ZAP_IDS["hsts_missing"],
             ZAP_IDS["xfo_missing"], ZAP_IDS["xcto_missing"]},
        pattern=NAME_PATTERNS["csp"],
    )
    if header_alerts:
        negative.extend(header_alerts)
        refs.extend(_alert_refs(header_alerts))

    if headers:
        missing = []
        present = []
        for url, record in list(headers.items())[:20]:
            record = {str(k).lower(): v for k, v in (record or {}).items()}
            for name in MANDATORY_SECURITY_HEADERS:
                if name in record:
                    if name not in present:
                        present.append(name)
                else:
                    missing.append(name)
        if missing:
            return _result(
                "noncompliant",
                "برخی سرآیندهای امنیتی اجباری در پاسخ‌های مشاهده‌شده یافت نشد: "
                + "، ".join(sorted(set(missing))),
                refs or list(headers.keys())[:5],
                "negative",
            )
        return _result(
            "compliant",
            "سرآیندهای امنیتی مشاهده‌شده شامل مجموعه اجباری است: "
            + "، ".join(present[:8]),
            list(headers.keys())[:5],
            "positive",
        )

    if negative:
        specific = sorted({a["name"] for a in negative})
        return _result(
            "noncompliant",
            "یافته‌های اسکنر نشان می‌دهد سرآیندهای امنیتی تنظیم نشده‌اند: "
            + "؛ ".join(specific),
            refs,
            "negative",
        )

    return _result(
        "insufficient",
        "سرآیندهای پاسخ در شواهد موجود ثبت نشده و هشدار مرتبطی نیز یافت نشد؛ "
        "بررسی مستلزم مشاهده مستقیم پاسخ‌های HTTP است.",
        [],
    )


def cookie_flags(evidence):
    """Secure/HttpOnly/SameSite configuration of all cookies
    (FMT_CFG_EXT.4.1)."""

    cookies = evidence.get("cookies") or []
    cookie_alerts = _matching_alerts(
        evidence,
        ids={ZAP_IDS["cookie_samesite"], ZAP_IDS["cookie_without_secure"],
             ZAP_IDS["cookie_without_httponly"]},
        pattern=NAME_PATTERNS["cookie"],
    )

    if cookies:
        bad = []
        for cookie in cookies:
            missing = []
            if not cookie.get("secure"):
                missing.append("Secure")
            if not cookie.get("http_only"):
                missing.append("HttpOnly")
            if not cookie.get("same_site"):
                missing.append("SameSite")
            if missing:
                bad.append((cookie.get("name", "?"), missing))
        if bad:
            details = "؛ ".join(
                "%s بدون %s" % (name, "، ".join(missing))
                for name, missing in bad[:5]
            )
            return _result(
                "noncompliant",
                "کوکی‌های ناایمن مشاهده شد: " + details,
                [c.get("name", "?") for c in cookies][:8],
                "negative",
            )
        return _result(
            "compliant",
            "همه کوکی‌های مشاهده‌شده دارای پرچم‌های Secure و HttpOnly و "
            "SameSite هستند.",
            [c.get("name", "?") for c in cookies][:8],
            "positive",
        )

    if cookie_alerts:
        return _result(
            "noncompliant",
            "یافته‌های اسکنر نشان می‌دهد کوکی‌ها بدون پیکربندی امن تنظیم شده‌اند: "
            + "؛ ".join(sorted({a["name"] for a in cookie_alerts})),
            _alert_refs(cookie_alerts),
            "negative",
        )

    return _result(
        "insufficient",
        "کوکی‌ها و هشدار کوکی‌ای در شواهد موجود ثبت نشده است؛ بررسی نیازمند "
        "دریافت مستقیم پاسخ‌های Set-Cookie است.",
        [],
    )


def dir_listing_alerts(evidence):
    alerts = _matching_alerts(
        evidence, ids={ZAP_IDS["dir_browsing"]},
        pattern=NAME_PATTERNS["dir_browsing"],
    )
    if alerts:
        return _result(
            "noncompliant",
            "قابلیت فهرست‌کردن پوشه‌ها فعال است (هشدار اسکنر).",
            _alert_refs(alerts),
            "negative",
        )
    if _alerts(evidence):
        return _result(
            "partial",
            "هشدار فهرست پوشه‌ها در یافته‌های موجود مشاهده نشد؛ این نشانه مثبت "
            "است اما برای تایید قطعی، پیکربندی وب‌سرور باید مستند شود.",
            [],
            "positive",
        )
    return _result(
        "insufficient",
        "شواهدی برای ارزیابی فهرست پوشه‌ها موجود نیست.",
        [],
    )


def trace_method_alerts(evidence):
    alerts = _matching_alerts(
        evidence, ids={ZAP_IDS["insecure_http_method"]},
        pattern=NAME_PATTERNS["trace"],
    )
    if alerts:
        return _result(
            "noncompliant",
            "متد ناامن HTTP (مانند TRACE) در دسترس است.",
            _alert_refs(alerts),
            "negative",
        )
    if _alerts(evidence):
        return _result(
            "partial",
            "هشدار متد TRACE در یافته‌های موجود دیده نشد؛ تایید قطعی نیازمند "
            "بررسی پیکربندی وب‌سرور است.",
            [],
            "positive",
        )
    return _result(
        "insufficient",
        "شواهدی برای ارزیابی متدهای HTTP موجود نیست.",
        [],
    )


def server_version_alerts(evidence):
    alerts = _matching_alerts(
        evidence,
        ids={ZAP_IDS["server_version"], ZAP_IDS["x_powered_by"],
             ZAP_IDS["asp_net_version"]},
        pattern=NAME_PATTERNS["server_version"],
    )
    if alerts:
        return _result(
            "noncompliant",
            "افشای نسخه مؤلفه‌های سمت سرور در پاسخ‌ها مشاهده شد.",
            _alert_refs(alerts),
            "negative",
        )
    if _alerts(evidence):
        return _result(
            "partial",
            "هشدار افشای نسخه در یافته‌های موجود دیده نشد؛ تایید قطعی نیازمند "
            "بررسی سرآیند Server/X-Powered-By در پاسخ‌های عملیاتی است.",
            [],
            "positive",
        )
    return _result(
        "insufficient",
        "شواهدی برای ارزیابی افشای نسخه سرور موجود نیست.",
        [],
    )


def vcs_metadata(evidence):
    alerts = _matching_alerts(
        evidence,
        ids={ZAP_IDS["git_disclosure"], ZAP_IDS["webinf_disclosure"],
             ZAP_IDS["env_file"]},
        pattern=NAME_PATTERNS["vcs"],
    )
    for record in evidence.get("urls", []):
        if re.search(r"/\.git/|/\.svn/|/\.env|/web-inf/|/\.hg/", record["url"], re.I):
            alerts.append({
                "name": "VCS/مستندات حساس در URL مشاهده شد",
                "url": record["url"],
                "plugin_id": "-",
            })
    if alerts:
        return _result(
            "noncompliant",
            "فراداده سیستم کنترل نسخه یا فایل‌های پیکربندی در محیط اجرایی "
            "در دسترس است.",
            _alert_refs(alerts),
            "negative",
        )
    if _alerts(evidence):
        return _result(
            "partial",
            "در شواهد موجود دسترسی به .git/.svn/.env مشاهده نشد؛ تایید قطعی "
            "نیازمند پویش مسیرهای پنهان است.",
            [],
            "positive",
        )
    return _result(
        "insufficient",
        "شواهدی برای ارزیابی فراداده کنترل نسخه موجود نیست.",
        [],
    )


def debug_mode_signals(evidence):
    alerts = _matching_alerts(
        evidence,
        ids={ZAP_IDS["debug_errors"], ZAP_IDS["x_debug_token"]},
        pattern=NAME_PATTERNS["debug"],
    ) + _matching_alerts(evidence, pattern=NAME_PATTERNS["comments"])
    if alerts:
        return _result(
            "noncompliant",
            "نشانه‌های فعال بودن حالت اشکال‌زدایی یا افشای اطلاعات داخلی "
            "مشاهده شد: " + "؛ ".join(sorted({a["name"] for a in alerts})),
            _alert_refs(alerts),
            "negative",
        )
    if _alerts(evidence):
        return _result(
            "partial",
            "نشانه مستقیم حالت DEBUG در یافته‌ها دیده نشد؛ تایید قطعی نیازمند "
            "بررسی پیکربندی محیط عملیاتی است.",
            [],
            "positive",
        )
    return _result(
        "insufficient",
        "شواهدی برای ارزیابی حالت اشکال‌زدایی موجود نیست.",
        [],
    )


def tls_versions(evidence):
    alerts = _matching_alerts(evidence, pattern=NAME_PATTERNS["tls"])
    urls = evidence.get("urls", [])
    http_urls = [u for u in urls if u["url"].lower().startswith("http://")]
    refs = _alert_refs(alerts)
    if http_urls:
        return _result(
            "noncompliant",
            "%d نشانی از ارتباط با HTTP بدون رمزنگاری در شواهد مشاهده شد؛ "
            "پیکربندی نسخه TLS نیازمند بررسی مستقل سرور است." % len(http_urls),
            refs or [u["url"] for u in http_urls[:5]],
            "negative",
        )
    if alerts:
        return _result(
            "partial",
            "یافته‌های مرتبط با SSL/TLS: " + "؛ ".join(sorted({a["name"] for a in alerts})),
            refs,
            "none",
        )
    return _result(
        "insufficient",
        "اطلاعات نسخه TLS در شواهد موجود نیست؛ نیازمند پویش TLS مستقل است.",
        [],
    )


def tls_https_urls(evidence):
    urls = evidence.get("urls", [])
    if not urls:
        return _result(
            "insufficient",
            "نشانی‌های مشاهده‌شده‌ای برای ارزیابی وجود ندارد.",
            [],
        )
    http_urls = [u["url"] for u in urls if u["url"].lower().startswith("http://")]
    https_urls = [u["url"] for u in urls if u["url"].lower().startswith("https://")]
    refs = ([u for u in http_urls[:5]] or https_urls[:5])
    if http_urls and not https_urls:
        return _result(
            "noncompliant",
            "تمامی %d ارتباط مشاهده‌شده با HTTP بدون رمزنگاری بوده است." % len(http_urls),
            refs,
            "negative",
        )
    if http_urls:
        return _result(
            "partial",
            "%d ارتباط HTTP و %d ارتباط HTTPS مشاهده شد؛ استفاده از HTTP برای "
            "بخشی از ارتباطات تایید‌نشده است." % (len(http_urls), len(https_urls)),
            refs,
            "negative",
        )
    hsts = _matching_alerts(
        evidence, ids={ZAP_IDS["hsts_missing"]}, pattern=NAME_PATTERNS["hsts"]
    )
    if hsts:
        return _result(
            "partial",
            "ارتباطات HTTPS هستند اما سرآیند Strict-Transport-Security تنظیم نشده است.",
            _alert_refs(hsts),
            "negative",
        )
    return _result(
        "compliant",
        "تمام ارتباطات مشاهده‌شده با HTTPS بوده‌اند.",
        refs,
        "positive",
    )


def certificate_alerts(evidence):
    alerts = _matching_alerts(evidence, pattern=NAME_PATTERNS["certificate"])
    if alerts:
        return _result(
            "noncompliant",
            "مشکلی در گواهی‌نامه سرور مشاهده شد: "
            + "؛ ".join(sorted({a["name"] for a in alerts})),
            _alert_refs(alerts),
            "negative",
        )
    return _result(
        "insufficient",
        "اطلاعات گواهی TLS در شواهد موجود نیست.",
        [],
    )


def sensitive_in_url(evidence):
    alerts = _matching_alerts(
        evidence,
        ids={ZAP_IDS["sensitive_in_url"], ZAP_IDS["session_token_in_url"]},
        pattern=NAME_PATTERNS["sensitive_url"],
    )
    if alerts:
        return _result(
            "noncompliant",
            "اطلاعات حساس در نشانی‌های URL مشاهده شد (همان‌طور که اسکنر گزارش کرده است).",
            _alert_refs(alerts),
            "negative",
        )
    return _result(
        "insufficient",
        "بدون یافته مرتبط در شواهد؛ ارزیابی قطعی نیازمند بررسی پارامترهای URL است.",
        [],
    )


def cache_headers(evidence):
    alerts = _matching_alerts(
        evidence, ids={ZAP_IDS["cache_header"]}, pattern=NAME_PATTERNS["cache"]
    )
    headers = evidence.get("headers") or {}
    if headers:
        no_store_pages, missing_pages = [], []
        for url, record in list(headers.items())[:20]:
            record = {str(k).lower(): v for k, v in (record or {}).items()}
            value = str(record.get("cache-control", ""))
            if "no-store" in value.lower():
                no_store_pages.append(url)
            else:
                missing_pages.append(url)
        if missing_pages:
            return _result(
                "noncompliant",
                "سرآیند Cache-Control: no-store برای برخی پاسخ‌ها تنظیم نشده است.",
                missing_pages[:5],
                "negative",
            )
        return _result(
            "compliant",
            "سرآیند Cache-Control با no-store در پاسخ‌های مشاهده‌شده تنظیم شده است.",
            no_store_pages[:5],
            "positive",
        )
    if alerts:
        return _result(
            "noncompliant",
            "پیکربندی سرآیند Cache-Control ناقص است (هشدار اسکنر).",
            _alert_refs(alerts),
            "negative",
        )
    return _result(
        "insufficient",
        "شواهدی برای ارزیابی سرآیندهای حافظه نهان موجود نیست.",
        [],
    )


def password_fields(evidence):
    """Password input handling in forms/elements (FIA_UAU_EXT.1.6/1.7/1.9)."""

    elements = evidence.get("elements") or []
    forms = evidence.get("forms") or []
    if not elements and not forms:
        return _result(
            "insufficient",
            "فرم‌ها و فیلدهای ورودی در شواهد موجود ثبت نشده‌اند.",
            [],
        )

    password_inputs = [
        e for e in elements
        if str(e.get("type", "")).lower() == "password"
        or str(e.get("tag", "")).lower() == "password"
    ]
    refs = [
        "%s@%s" % (e.get("id") or e.get("name") or "?", e.get("page") or "?")
        for e in password_inputs[:5]
    ]
    if not password_inputs:
        return _result(
            "insufficient",
            "فیلد رمز عبوری در صفحات مشاهده‌شده یافت نشد (یا صفحات احراز هویت "
            "در خزش پوشش داده نشده‌اند).",
            refs,
        )

    no_autocomplete = [e for e in password_inputs
                       if str(e.get("autocomplete", "")).lower() == "off"]
    maxlength_limited = [e for e in password_inputs if e.get("maxlength")]

    issues, notes = [], []
    if no_autocomplete:
        issues.append(
            "autocomplete=off روی فیلد رمز عبور استفاده شده که مدیریت رمزهای "
            "عبور مرورگر را مختل می‌کند (مغایر شاخص 1.7)"
        )
    if maxlength_limited:
        notes.append(
            "برخی فیلدهای رمز عبور دارای maxlength هستند که طول‌های بلند را "
            "محدود می‌کند (بررسی شاخص 1.9)"
        )

    if issues:
        return _result(
            "noncompliant",
            "فیلد رمز عبور مشاهده شد اما: " + "؛ ".join(issues),
            refs,
            "negative",
        )

    reason = (
        "فیلد ورودی از نوع password برای پوشاندن رمز در حال تایپ مشاهده شد."
    )
    if notes:
        reason += " توجه: " + "؛ ".join(notes)
    return _result(
        "partial",
        reason,
        refs,
        "positive",
    )


def logout_presence(evidence):
    """Visible logout capability across authenticated pages
    (FTA_TSE_EXT.3.4)."""

    keywords = re.compile(r"logout|log-out|sign-?out|خروج", re.I)
    hits, checked = [], 0
    for page in evidence.get("pages", []):
        checked += 1
        haystack = " ".join(
            str(page.get(key) or "")
            for key in ("title", "page_name", "description")
        )
        if keywords.search(haystack):
            hits.append(page.get("page_name") or page.get("title") or "?")

    for element in evidence.get("elements", []):
        checked += 0
        text = " ".join(
            str(element.get(key) or "")
            for key in ("text", "name", "id", "role")
        )
        if keywords.search(text):
            hits.append(element.get("name") or element.get("text") or "?")

    if checked == 0 and not evidence.get("elements"):
        return _result(
            "insufficient",
            "صفحات خزش‌شده‌ای برای بررسی وجود خروج در شواهد موجود نیست.",
            [],
        )
    if hits:
        return _result(
            "partial",
            "نمونه‌ای از امکان خروج در صفحات مشاهده شد (%d مورد)؛ پوشش همه "
            "صفحات احراز هویت‌محور نیازمند بررسی دستی است." % len(hits),
            hits[:5],
            "positive",
        )
    return _result(
        "noncompliant",
        "در صفحات مشاهده‌شده هیچ نشانه‌ای از قابلیت خروج (logout/خروج) یافت نشد.",
        [],
        "negative",
    )


def change_password_page(evidence):
    keywords = re.compile(
        r"change[-_ ]?password|password[-_ ]?change|تغییر رمز|تغییر گذرواژه|"
        r"reset[-_ ]?password|بازنشانی رمز",
        re.I,
    )
    hits = []
    for page in evidence.get("pages", []):
        haystack = " ".join(
            str(page.get(key) or "")
            for key in ("title", "page_name", "configured_url", "actual_url")
        )
        if keywords.search(haystack):
            hits.append(page.get("page_name") or "?")
    for record in evidence.get("urls", []):
        if keywords.search(record["url"]):
            hits.append(record["url"])
    if hits:
        return _result(
            "partial",
            "مسیر مرتبط با تغییر/بازنشانی رمز عبور مشاهده شد؛ الزامات سمت "
            "سرور (تأیید رمز فعلی و...) نیازمند بررسی دستی است.",
            hits[:5],
            "positive",
        )
    if evidence.get("pages") or evidence.get("urls"):
        return _result(
            "insufficient",
            "در شواهد خزش مسیری برای تغییر رمز مشاهده نشد؛ احتمالاً صفحات "
            "احراز هویت در محدوده خزش نبوده‌اند.",
            [],
        )
    return _result(
        "insufficient",
        "شواهد خزشی برای بررسی تغییر رمز عبور موجود نیست.",
        [],
    )


def xss_injection_alerts(evidence):
    alerts = _matching_alerts(
        evidence,
        ids={ZAP_IDS["xss_reflected"], ZAP_IDS["xss_persistent"],
             ZAP_IDS["user_controllable_attr"], ZAP_IDS["sql_injection"],
             ZAP_IDS["command_injection"]},
        pattern=NAME_PATTERNS["xss"],
    ) + _matching_alerts(evidence, pattern=NAME_PATTERNS["injection"])
    if alerts:
        names = sorted({a["name"] for a in alerts})
        return _result(
            "noncompliant",
            "یافته‌های مرتبط با پاک‌سازی/کدگذاری نادرست ورودی و خروجی: "
            + "؛ ".join(names),
            _alert_refs(alerts),
            "negative",
        )
    if _alerts(evidence):
        return _result(
            "partial",
            "هیچ یافته XSS/تزریقی در شواهد موجود نیست؛ این نشانه مثبت است اما "
            "اثبات قطعی نیازمند پویش فعال و بازبینی کد است.",
            [],
            "positive",
        )
    return _result(
        "insufficient",
        "یافته‌های اسکنر برای ارزیابی پاک‌سازی ورودی موجود نیست.",
        [],
    )


def weak_crypto_alerts(evidence):
    alerts = _matching_alerts(evidence, pattern=NAME_PATTERNS["tls"])
    urls = evidence.get("urls", [])
    http_urls = [u["url"] for u in urls if u["url"].lower().startswith("http://")]
    if alerts or (http_urls and _alerts(evidence)):
        names = sorted({a["name"] for a in alerts})
        reason = []
        if names:
            reason.append("یافته‌های مرتبط با رمزنگاری: " + "؛ ".join(names))
        if http_urls:
            reason.append(
                "%d ارتباط بدون رمزنگاری (HTTP) مشاهده شد" % len(http_urls)
            )
        return _result(
            "noncompliant",
            "؛ ".join(reason),
            _alert_refs(alerts) or http_urls[:5],
            "negative",
        )
    return _result(
        "insufficient",
        "شواهدی از الگوریتم‌ها/پیکربندی رمزنگاری در شواهد موجود نیست؛ ارزیابی "
        "نیازمند بازبینی پیکربندی و کد است.",
        [],
    )


def session_token_properties(evidence):
    """Properties of session tokens observed from outside
    (FTA_TSE_EXT.1.2/1.3 partial evidence)."""

    alerts = _matching_alerts(
        evidence,
        ids={ZAP_IDS["session_token_in_url"], ZAP_IDS["sensitive_in_url"]},
        pattern=NAME_PATTERNS["session_url"],
    )
    cookies = evidence.get("cookies") or []
    session_cookies = [
        c for c in cookies
        if re.search(
            r"session|jsessionid|phpsessid|aspsessionid|sid|token",
            str(c.get("name", "")),
            re.I,
        )
    ]
    if alerts:
        return _result(
            "noncompliant",
            "توکن نشست/اطلاعات احراز هویت در URL مشاهده شد (نشانگر پویا نبودن "
            "توکن و افشای آن).",
            _alert_refs(alerts),
            "negative",
        )
    if session_cookies:
        names = [c.get("name", "?") for c in session_cookies]
        return _result(
            "partial",
            "کوکی نشست مشاهده شد؛ تصادفی‌بودن و پویایی توکن نیازمند بررسی "
            "سمت سرور است.",
            names[:5],
            "none",
        )
    return _result(
        "insufficient",
        "شواهدی از توکن نشست در شواهد موجود نیست.",
        [],
    )


def error_disclosure(evidence):
    alerts = _matching_alerts(
        evidence,
        ids={ZAP_IDS["debug_errors"], ZAP_IDS["db_errors"]},
        pattern=NAME_PATTERNS["debug"],
    ) + _matching_alerts(evidence, pattern=NAME_PATTERNS["db_errors"])
    if alerts:
        return _result(
            "noncompliant",
            "پیام‌های خطای افشاگر (اشکال‌زدایی/پایگاه داده) مشاهده شد.",
            _alert_refs(alerts),
            "negative",
        )
    if _alerts(evidence):
        return _result(
            "partial",
            "یافته‌ای از افشای پیام خطا در شواهد موجود نیست؛ نشانه مثبت است "
            "اما اثبات قطعی نیازمند تحریک خطاها در پویش فعال است.",
            [],
            "positive",
        )
    return _result(
        "insufficient",
        "شواهدی از پیام‌های خطا برای ارزیابی موجود نیست.",
        [],
    )


def file_exposure(evidence):
    alerts = _matching_alerts(
        evidence, ids={ZAP_IDS["git_disclosure"], ZAP_IDS["webinf_disclosure"],
                       ZAP_IDS["env_file"]},
        pattern=NAME_PATTERNS["file_exposure"],
    )
    risky_ext = re.compile(
        r"\.(bak|sql|conf|ini|cfg|log|old|orig|save|swp|tmp|yml|yaml|xml|json|"
        r"config|ashx|php\.|jsp\.)(\?|$)",
        re.I,
    )
    risky_urls = []
    for record in evidence.get("urls", []):
        parsed = urlparse(record["url"])
        if risky_ext.search(parsed.path or ""):
            risky_urls.append(record["url"])
    if alerts or risky_urls:
        refs = _alert_refs(alerts) + risky_urls[:5]
        reason = []
        if alerts:
            reason.append("فایل‌های حساس/کد منبع در دسترس است: "
                          + "؛ ".join(sorted({a["name"] for a in alerts})))
        if risky_urls:
            reason.append("%d نشانی با پسوند حساس مشاهده شد" % len(risky_urls))
        return _result(
            "noncompliant",
            "؛ ".join(reason),
            refs,
            "negative",
        )
    if _alerts(evidence):
        return _result(
            "partial",
            "در شواهد موجود افشای فایل حساس دیده نشد؛ تایید قطعی نیازمند "
            "پویش مسیرهای پنهان و پسوندهای مجاز وب‌سرور است.",
            [],
            "positive",
        )
    return _result(
        "insufficient",
        "شواهدی برای ارزیابی افشای فایل موجود نیست.",
        [],
    )


def info_disclosure_alerts(evidence):
    alerts = _matching_alerts(
        evidence,
        ids={ZAP_IDS["suspicious_comments"], ZAP_IDS["base64_disclosure"],
             ZAP_IDS["sensitive_in_referrer"]},
        pattern=NAME_PATTERNS["comments"],
    )
    if alerts:
        return _result(
            "noncompliant",
            "افشای اطلاعات در محتوای پاسخ‌ها (نظرات مشکوک/داده کدگذاری‌شده) "
            "مشاهده شد.",
            _alert_refs(alerts),
            "negative",
        )
    if _alerts(evidence):
        return _result(
            "partial",
            "یافته‌ای از افشای اطلاعات در محتوا در شواهد موجود نیست؛ نشانه "
            "مثبت است اما ارزیابی کامل نیازمند بازبینی پاسخ‌های حساس است.",
            [],
            "positive",
        )
    return _result(
        "insufficient",
        "شواهدی برای ارزیابی افشای اطلاعات در محتوا موجود نیست.",
        [],
    )


def username_enumeration(evidence):
    alerts = _matching_alerts(evidence, pattern=NAME_PATTERNS["enumeration"])
    if alerts:
        return _result(
            "noncompliant",
            "یافته مرتبط با قابلیت استنتاج وجود حساب کاربری مشاهده شد.",
            _alert_refs(alerts),
            "negative",
        )
    return _result(
        "insufficient",
        "شواهدی برای ارزیابی شمارش حساب کاربری موجود نیست؛ نیازمند پویش "
        "فعال با پاسخ‌های درست/نادرست است.",
        [],
    )


def rate_limit_alerts(evidence):
    alerts = _matching_alerts(evidence, pattern=NAME_PATTERNS["brute"])
    if alerts:
        return _result(
            "noncompliant",
            "یافته مرتبط با ضعف مقابله با تلاش مکرر مشاهده شد.",
            _alert_refs(alerts),
            "negative",
        )
    return _result(
        "insufficient",
        "محدودسازی نرخ سمت سرور از شواهد خارجی قابل اثبات نیست؛ نیازمند "
        "بررسی پیکربندی/کد است.",
        [],
    )


def csrf_support(evidence):
    """Anti-CSRF token evidence supporting server-side authorization
    indicators (FDP_ACC_EXT.3.1, FPT_ITT_EXT.1.2)."""

    alerts = _matching_alerts(
        evidence, ids={ZAP_IDS["csrf_missing"]}, pattern=NAME_PATTERNS["csrf"]
    )
    if alerts:
        return _result(
            "noncompliant",
            "کمبود توکن ضد CSRF در فرم‌های مشاهده‌شده گزارش شده است.",
            _alert_refs(alerts),
            "negative",
        )
    if _alerts(evidence):
        return _result(
            "partial",
            "یافته‌ای از کمبود توکن ضد CSRF در شواهد موجود نیست؛ نشانه مثبت "
            "است اما پوشش همه فرم‌ها نیازمند بررسی دستی است.",
            [],
            "positive",
        )
    return _result(
        "insufficient",
        "شواهدی برای ارزیابی توکن ضد CSRF موجود نیست.",
        [],
    )


RULES = {
    "security_headers": security_headers,
    "cookie_flags": cookie_flags,
    "dir_listing_alerts": dir_listing_alerts,
    "trace_method_alerts": trace_method_alerts,
    "server_version_alerts": server_version_alerts,
    "vcs_metadata": vcs_metadata,
    "debug_mode_signals": debug_mode_signals,
    "tls_versions": tls_versions,
    "tls_https_urls": tls_https_urls,
    "certificate_alerts": certificate_alerts,
    "sensitive_in_url": sensitive_in_url,
    "cache_headers": cache_headers,
    "password_fields": password_fields,
    "logout_presence": logout_presence,
    "change_password_page": change_password_page,
    "xss_injection_alerts": xss_injection_alerts,
    "weak_crypto_alerts": weak_crypto_alerts,
    "session_token_properties": session_token_properties,
    "error_disclosure": error_disclosure,
    "file_exposure": file_exposure,
    "info_disclosure_alerts": info_disclosure_alerts,
    "username_enumeration": username_enumeration,
    "rate_limit_alerts": rate_limit_alerts,
    "csrf_support": csrf_support,
}


def run_rule(rule_name, evidence):
    """Run a named rule; unknown names fail closed as insufficient."""

    rule = RULES.get(rule_name)
    if rule is None:
        return _result(
            "insufficient",
            "قاعده تعریف‌شده یافت نشد: %s" % rule_name,
            [],
        )
    try:
        return rule(evidence)
    except Exception:
        logger.exception("BIS rule failed: %s", rule_name)
        return _result(
            "insufficient",
            "اجرای قاعده با خطا متوقف شد و نتیجه‌ای تولید نشد.",
            [],
        )
