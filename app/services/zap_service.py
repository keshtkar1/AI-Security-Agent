
import os
import re
import requests

from dotenv import load_dotenv
from urllib.parse import (
    urlparse,
    urlsplit,
    urlunsplit,
    parse_qsl,
    urlencode
)


# =================================
# Load Environment Variables
# =================================
load_dotenv()


def get_required_env(name):

    value = os.getenv(name)

    if not value or not value.strip():
        raise ValueError(
            f"Environment variable {name} is not configured"
        )

    return value.strip()


# =================================
# ZAP Service
# =================================
class ZAPService:

    def __init__(self):

        self.base_url = get_required_env(
            "ZAP_BASE_URL"
        ).rstrip("/")

        # ZAP_API_KEY is optional: a ZAP instance running on localhost
        # without an API key accepts requests with an empty apikey
        # parameter, so an unset key is safe.
        self.api_key = os.getenv("ZAP_API_KEY", "").strip()

        self.target_base_url = get_required_env(
            "TARGET_BASE_URL"
        ).rstrip("/")

        self.allowed_origin_urls = [self.target_base_url]
        self.allowed_origins = set()
        for origin_url in [
            item.strip()
            for item in os.getenv("TARGET_ALLOWED_ORIGINS", "").split(",")
            if item.strip()
        ]:
            normalized_origin = origin_url.rstrip("/")
            if normalized_origin not in self.allowed_origin_urls:
                self.allowed_origin_urls.append(normalized_origin)

        # Applications are logical assessment identifiers.
        # The target origin and path are validated independently.

        self.allowed_apps = {
            app.strip()
            for app in get_required_env(
                "TARGET_APPS"
            ).split(",")
            if app.strip()
        }

        self.timeout = int(
            get_required_env("HTTP_TIMEOUT")
        )

        self.alert_page_size = 500

        self._validate_configuration()

    # =================================
    # Configuration Validation
    # =================================
    def _validate_configuration(self):

        zap_url = urlparse(self.base_url)

        target_url = urlparse(
            self.target_base_url
        )

        if (
            zap_url.scheme not in ("http", "https")
            or not zap_url.hostname
            or zap_url.username is not None
            or zap_url.password is not None
            or zap_url.query
            or zap_url.fragment
        ):
            raise ValueError("Invalid ZAP_BASE_URL")

        if (
            target_url.scheme not in ("http", "https")
            or not target_url.hostname
            or target_url.path not in ("", "/")
            or target_url.username is not None
            or target_url.password is not None
            or target_url.query
            or target_url.fragment
        ):
            raise ValueError("Invalid TARGET_BASE_URL")

        for origin_url in self.allowed_origin_urls:
            parsed_origin = urlparse(origin_url)
            try:
                origin_port = parsed_origin.port
            except ValueError:
                raise ValueError("Invalid TARGET_ALLOWED_ORIGINS entry")

            if (
                parsed_origin.scheme not in ("http", "https")
                or not parsed_origin.hostname
                or parsed_origin.path not in ("", "/")
                or parsed_origin.username is not None
                or parsed_origin.password is not None
                or parsed_origin.query
                or parsed_origin.fragment
            ):
                raise ValueError("Invalid TARGET_ALLOWED_ORIGINS entry")

            self.allowed_origins.add((
                parsed_origin.scheme.lower(),
                parsed_origin.hostname.lower(),
                origin_port
            ))

        if not self.allowed_apps:
            raise ValueError("TARGET_APPS is empty")

        for application in self.allowed_apps:

            if not re.fullmatch(
                r"[A-Za-z0-9_-]+",
                application
            ):
                raise ValueError(
                    "Invalid application name in TARGET_APPS"
                )

        if self.timeout <= 0:
            raise ValueError(
                "HTTP_TIMEOUT must be greater than zero"
            )

    # =================================
    # ZAP API Request
    # =================================
    def _request(
        self,
        component,
        section,
        action,
        params=None
    ):

        url = (
            f"{self.base_url}/JSON/"
            f"{component}/{section}/{action}/"
        )

        request_params = {
            "apikey": self.api_key
        }

        if params:
            request_params.update(params)

        response = requests.get(
            url,
            params=request_params,
            timeout=self.timeout
        )

        response.raise_for_status()

        result = response.json()

        if not isinstance(result, dict):
            raise RuntimeError(
                "Invalid response from ZAP API"
            )

        if "code" in result and "message" in result:
            raise RuntimeError(
                "ZAP API returned an error"
            )

        return result

    # =================================
    # Application Validation
    # =================================
    def _validate_application(self, application):

        if (
            not isinstance(application, str)
            or not application.strip()
        ):
            raise ValueError(
                "Application name is required"
            )

        application = application.strip()

        if application not in self.allowed_apps:
            raise ValueError(
                "Application is outside the authorized scope"
            )

        return application

    # =================================
    # Validate Spider Scan ID
    # =================================
    def _validate_scan_id(self, scan_id):

        scan_id = str(scan_id).strip()

        if not re.fullmatch(r"\d+", scan_id):
            raise ValueError(
                "Invalid Spider scan ID"
            )

        return scan_id

    # =================================
    # Build Authorized Application URL
    # =================================
    def get_application_url(self, application):

        self._validate_application(application)

        target_url = f"{self.target_base_url}/"

        return self._validate_target(target_url)

    # =================================
    # Target URL Validation
    # =================================
    def _validate_target(self, target_url):

        if not isinstance(target_url, str):
            raise ValueError("Invalid target URL")

        parsed = urlparse(target_url)

        base = urlparse(
            self.target_base_url
        )

        try:

            parsed_port = parsed.port
            base_port = base.port

        except ValueError:

            raise ValueError(
                "Invalid target URL port"
            )

        target_origin = (
            parsed.scheme.lower(),
            (parsed.hostname or "").lower(),
            parsed_port
        )

        if (
            target_origin not in self.allowed_origins
            or parsed.username is not None
            or parsed.password is not None
        ):
            raise ValueError(
                "Target is outside the authorized scope"
            )

        if parsed.query or parsed.fragment:
            raise ValueError(
                "Target URL cannot contain query or fragment"
            )

        if "\\" in parsed.path or "%" in parsed.path:
            raise ValueError(
                "Invalid target URL path"
            )

        # All paths under the configured target origin are allowed.
 
        return target_url

    # =================================
    # Validate Alert URL Scope
    # =================================
    def _is_alert_in_application_scope(
        self,
        alert,
        target_url
    ):

        if not isinstance(alert, dict):
            return False

        alert_url = alert.get("url")

        if (
            not isinstance(alert_url, str)
            or not alert_url.strip()
        ):
            return False

        try:

            parsed_alert = urlparse(alert_url)
            parsed_target = urlparse(target_url)

            alert_port = parsed_alert.port
            target_port = parsed_target.port

        except ValueError:

            return False

        # Validate against the explicit origin allowlist.
        alert_origin = (
            parsed_alert.scheme.lower(),
            (parsed_alert.hostname or "").lower(),
            alert_port
        )

        if (
            alert_origin not in self.allowed_origins
            or parsed_alert.username is not None
            or parsed_alert.password is not None
        ):
            return False

        # Reject invalid path representations
        if (
            "\\" in parsed_alert.path
            or "%" in parsed_alert.path
        ):
            return False

        # Enforce the application path only on the primary target origin.
        primary_target = urlparse(self.target_base_url)
        primary_origin = (
            primary_target.scheme.lower(),
            (primary_target.hostname or "").lower(),
            primary_target.port
        )

        if alert_origin == primary_origin:
            application_path = parsed_target.path.rstrip("/")
            alert_path = parsed_alert.path.rstrip("/")
            if application_path and (
                alert_path != application_path
                and not alert_path.startswith(application_path + "/")
            ):
                return False

        return True

    # =================================
    # Mask Sensitive URL Parameters
    # =================================
    def _mask_url(self, url):

        if not isinstance(url, str):
            return ""

        parsed = urlsplit(url)

        sensitive_params = {
            "session",
            "sessionid",
            "p_context",
            "cs",
            "dialogcs",
            "csrf",
            "csrf_token",
            "p_checksum",
            "checksum",
            "ck",
            "p_session",
                        "sid",
            "token",
            "access_token",
            "auth",
            "authorization"
        }

        query = []

        for key, value in parse_qsl(
            parsed.query,
            keep_blank_values=True
        ):

            if key.lower() in sensitive_params:
                value = "[MASKED]"

            query.append((key, value))

        sanitized_path = parsed.path

        return urlunsplit((
            parsed.scheme,
            parsed.netloc,
            sanitized_path,
            urlencode(query),
            ""
        ))

    # =================================
    # ZAP Version
    # =================================
    def get_version(self):

        return self._request(
            "core",
            "view",
            "version"
        )

    # =================================
    # ZAP Connection Status
    # =================================
    def is_connected(self):

        try:

            result = self.get_version()

            return {
                "connected": True,
                "version": result.get("version")
            }

        except Exception:

            return {
                "connected": False,
                "error": "Unable to connect to ZAP"
            }

    # =================================
    # Spider Scan
    # =================================
    def start_spider(self, target_url):

        target_url = self._validate_target(
            target_url
        )

        result = self._request(
            "spider",
            "action",
            "scan",
            {
                "url": target_url,
                "recurse": "true",
                "subtreeOnly": "true"
            }
        )

        return {
            "scan_id": result.get("scan"),
            "status": "started",
            "target": target_url
        }

    # =================================
    # Spider Status
    # =================================
    def get_spider_status(self, scan_id):

        scan_id = self._validate_scan_id(
            scan_id
        )

        result = self._request(
            "spider",
            "view",
            "status",
            {
                "scanId": scan_id
            }
        )

        return {
            "scan_id": scan_id,
            "progress": int(
                result.get("status", 0)
            )
        }

    # =================================
    # Get Existing Spider Results
    # =================================
    def get_spider_results(
        self,
        application,
        scan_id
    ):

        application = self._validate_application(
            application
        )

        scan_id = self._validate_scan_id(
            scan_id
        )

        target_url = self.get_application_url(
            application
        )

        result = self._request(
            "spider",
            "view",
            "results",
            {
                "scanId": scan_id
            }
        )

        urls = result.get("results", [])

        if not isinstance(urls, list):
            raise RuntimeError(
                "Invalid Spider results response"
            )

        discovered_urls = []

        for url in urls:

            if not isinstance(url, str):
                continue

            if not self._is_alert_in_application_scope(
                {"url": url},
                target_url
            ):
                continue

            discovered_urls.append(
                self._mask_url(url)
            )

        discovered_urls = sorted(
            set(discovered_urls)
        )

        return {
            "application": application,
            "scan_id": scan_id,
            "total_discovered_urls": len(discovered_urls),
            "urls": discovered_urls
        }

    # =================================
    # Get URLs From ZAP History
    # =================================
    def get_application_urls(self, application):

        application = self._validate_application(
            application
        )

        target_url = self.get_application_url(
            application
        )

        result = self._request(
            "core",
            "view",
            "urls",
            {
                "baseurl": target_url
            }
        )

        urls = result.get("urls", [])

        if not isinstance(urls, list):
            raise RuntimeError(
                "Invalid ZAP URLs response"
            )

        visited_urls = []

        for url in urls:

            if not isinstance(url, str):
                continue

            if not self._is_alert_in_application_scope(
                {"url": url},
                target_url
            ):
                continue

            visited_urls.append(
                self._mask_url(url)
            )

        visited_urls = sorted(
            set(visited_urls)
        )

        return {
            "application": application,
            "total_visited_urls": len(visited_urls),
            "urls": visited_urls
        }

    # =================================
    # Passive Scan Status
    # =================================
    def get_passive_scan_status(self):

        result = self._request(
            "pscan",
            "view",
            "recordsToScan"
        )

        return {
            "records_remaining": int(
                result.get("recordsToScan", 0)
            )
        }

    # =================================
    # Get All Alerts By Target URL
    # =================================
    def get_alerts(self, target_url):

        target_url = self._validate_target(
            target_url
        )

        all_alerts = []
        reported_total = None

        for origin_url in self.allowed_origin_urls:
            start = 0
            origin_total = None

            while True:
                result = self._request(
                    "core",
                    "view",
                    "alerts",
                    {
                        "baseurl": origin_url,
                        "start": start,
                        "count": self.alert_page_size
                    }
                )

                alerts = result.get("alerts", [])
                if not isinstance(alerts, list):
                    raise RuntimeError("Invalid alerts response from ZAP")

                if "totalResults" in result:
                    try:
                        origin_total = int(result["totalResults"])
                    except (ValueError, TypeError):
                        raise RuntimeError("Invalid totalResults from ZAP")
                    if origin_total < 0:
                        raise RuntimeError("Invalid totalResults from ZAP")

                if not alerts:
                    break

                all_alerts.extend(alerts)

                if origin_total is not None and start + len(alerts) >= origin_total:
                    break

                start += len(alerts)

                if origin_total is None and len(alerts) < self.alert_page_size:
                    break

        # Deduplicate alerts returned by overlapping ZAP contexts.
        unique_alerts = []
        seen_alerts = set()
        for alert in all_alerts:
            if not isinstance(alert, dict):
                continue
            identity = (
                alert.get("alertRef"),
                alert.get("pluginId"),
                alert.get("url"),
                alert.get("method"),
                alert.get("param"),
                alert.get("attack")
            )
            if identity in seen_alerts:
                continue
            seen_alerts.add(identity)
            unique_alerts.append(alert)

        # Additional application-level filtering
        filtered_alerts = [
            alert
            for alert in unique_alerts
            if self._is_alert_in_application_scope(
                alert,
                target_url
            )
        ]

        return {
            "total_alerts": len(filtered_alerts),
            "alerts": filtered_alerts
        }

    # =================================
    # Get Alerts By Application
    # =================================
    def get_application_alerts(self, application):

        application = self._validate_application(
            application
        )

        target_url = self.get_application_url(
            application
        )

        result = self.get_alerts(
            target_url
        )

        return {
            "application": application,
            "target": target_url,
            "total_alerts": result["total_alerts"],
            "alerts": result["alerts"]
        }


# =================================
# Service Initialization
# =================================
zap_service = ZAPService()
