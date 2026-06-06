"""
Module: whois_scan
Performs WHOIS lookup on a domain or IP.
"""

import subprocess
import re
from datetime import datetime


def whois_scan(target: str) -> dict:
    """
    Run a WHOIS lookup using the system whois command or python-whois library.
    Returns a structured dict with key registration info.
    """
    result = {
        "registrar": None,
        "creation_date": None,
        "expiration_date": None,
        "updated_date": None,
        "name_servers": [],
        "status": None,
        "registrant_country": None,
        "dnssec": None,
        "error": None
    }

    try:
        import whois as python_whois
        w = python_whois.whois(target)

        result["registrar"] = _str(w.registrar)
        result["creation_date"] = _format_date(w.creation_date)
        result["expiration_date"] = _format_date(w.expiration_date)
        result["updated_date"] = _format_date(w.updated_date)
        result["name_servers"] = _listify(w.name_servers)
        result["status"] = _str(w.status)
        result["registrant_country"] = _str(w.country)
        result["dnssec"] = _str(w.dnssec)

    except ImportError:
        result = _whois_fallback(target, result)
    except Exception as e:
        result["error"] = f"WHOIS lookup failed: {str(e)}"

    return result


def _whois_fallback(target: str, result: dict) -> dict:
    """Fallback using system whois command."""
    try:
        proc = subprocess.run(
            ["whois", target],
            capture_output=True, text=True, timeout=10
        )
        raw = proc.stdout

        patterns = {
            "registrar": r"Registrar:\s*(.+)",
            "creation_date": r"Creation Date:\s*(.+)",
            "expiration_date": r"Registry Expiry Date:\s*(.+)",
            "updated_date": r"Updated Date:\s*(.+)",
            "registrant_country": r"Registrant Country:\s*(.+)",
            "dnssec": r"DNSSEC:\s*(.+)",
        }

        for key, pattern in patterns.items():
            match = re.search(pattern, raw, re.IGNORECASE)
            if match:
                result[key] = match.group(1).strip()

        ns_matches = re.findall(r"Name Server:\s*(.+)", raw, re.IGNORECASE)
        result["name_servers"] = [ns.strip().lower() for ns in ns_matches]

    except FileNotFoundError:
        result["error"] = "whois command not found. Install python-whois: pip install python-whois"
    except subprocess.TimeoutExpired:
        result["error"] = "WHOIS lookup timed out"
    except Exception as e:
        result["error"] = str(e)

    return result


def _str(val) -> str:
    if val is None:
        return None
    if isinstance(val, list):
        return str(val[0]) if val else None
    return str(val)


def _format_date(val) -> str:
    if val is None:
        return None
    if isinstance(val, list):
        val = val[0]
    if isinstance(val, datetime):
        return val.strftime("%Y-%m-%d %H:%M:%S")
    return str(val)


def _listify(val) -> list:
    if val is None:
        return []
    if isinstance(val, list):
        return [str(v).lower() for v in val]
    return [str(val).lower()]
