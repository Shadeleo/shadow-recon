"""
Module: http_scan
Fetches HTTP/HTTPS headers and analyses security posture.
"""

import urllib.request
import urllib.error
import ssl
import socket
from datetime import datetime


SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "X-XSS-Protection",
]


def http_scan(target: str) -> dict:
    """
    Fetch HTTP headers from target (tries HTTPS first, then HTTP).
    Analyses presence of security headers and extracts key info.
    """
    result = {
        "status_code": None,
        "server": None,
        "content_type": None,
        "final_url": None,
        "https": False,
        "ssl_expiry": None,
        "headers": {},
        "security_headers": {},
        "technologies": [],
        "error": None
    }

    for scheme in ("https", "http"):
        url = f"{scheme}://{target}"
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

            req = urllib.request.Request(
                url,
                headers={"User-Agent": "shadow-recon/1.0 (OSINT scanner)"},
                method="HEAD"
            )

            with urllib.request.urlopen(req, timeout=8, context=ctx if scheme == "https" else None) as resp:
                result["status_code"] = resp.status
                result["final_url"] = resp.url
                result["https"] = scheme == "https"

                headers = dict(resp.headers)
                result["headers"] = {k.lower(): v for k, v in headers.items()}
                result["server"] = headers.get("Server", headers.get("server", "N/A"))
                result["content_type"] = headers.get("Content-Type", headers.get("content-type", "N/A"))

                for h in SECURITY_HEADERS:
                    result["security_headers"][h] = h.lower() in result["headers"]

                result["technologies"] = _detect_tech(result["headers"])

                if scheme == "https":
                    result["ssl_expiry"] = _get_ssl_expiry(target)

                return result

        except urllib.error.HTTPError as e:
            result["status_code"] = e.code
            result["final_url"] = url
            result["error"] = f"HTTP {e.code}: {e.reason}"
            headers = dict(e.headers)
            result["headers"] = {k.lower(): v for k, v in headers.items()}
            for h in SECURITY_HEADERS:
                result["security_headers"][h] = h.lower() in result["headers"]
            return result

        except Exception:
            continue

    result["error"] = f"Could not connect to {target} on HTTP or HTTPS"
    return result


def _detect_tech(headers: dict) -> list:
    """Guess technologies from response headers."""
    tech = []
    server = headers.get("server", "").lower()
    powered = headers.get("x-powered-by", "").lower()
    via = headers.get("via", "").lower()

    if "nginx" in server:
        tech.append("Nginx")
    if "apache" in server:
        tech.append("Apache")
    if "cloudflare" in server or "cloudflare" in via:
        tech.append("Cloudflare")
    if "php" in powered:
        tech.append("PHP")
    if "express" in powered:
        tech.append("Express.js")
    if "asp.net" in powered:
        tech.append("ASP.NET")
    if "x-amz-" in str(headers):
        tech.append("AWS")
    if "x-vercel-" in str(headers):
        tech.append("Vercel")

    return tech


def _get_ssl_expiry(target: str) -> str:
    """Get SSL certificate expiry date."""
    try:
        ctx = ssl.create_default_context()
        conn = ctx.wrap_socket(
            socket.socket(socket.AF_INET),
            server_hostname=target
        )
        conn.settimeout(5)
        conn.connect((target, 443))
        cert = conn.getpeercert()
        conn.close()

        expiry_str = cert.get("notAfter", "")
        expiry = datetime.strptime(expiry_str, "%b %d %H:%M:%S %Y %Z")
        days_left = (expiry - datetime.utcnow()).days
        return f"{expiry.strftime('%Y-%m-%d')} ({days_left} days left)"
    except Exception:
        return None
