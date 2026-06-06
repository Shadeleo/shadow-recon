"""
Module: dns_scan
Resolves DNS records for a domain: A, AAAA, MX, NS, TXT, CNAME, SOA.
"""

import socket


def dns_scan(target: str) -> dict:
    """
    Query multiple DNS record types for the target domain.
    Returns a dict keyed by record type, values are lists of strings.
    """
    results = {}

    results["A"] = _resolve_a(target)
    results["AAAA"] = _resolve_aaaa(target)
    results["MX"] = _resolve_mx(target)
    results["NS"] = _resolve_ns(target)
    results["TXT"] = _resolve_txt(target)
    results["CNAME"] = _resolve_cname(target)

    return results


def _resolve_a(target: str) -> list:
    try:
        import dns.resolver
        answers = dns.resolver.resolve(target, "A")
        return [str(r) for r in answers]
    except ImportError:
        return _socket_fallback(target)
    except Exception as e:
        return [f"Error: {e}"]


def _resolve_aaaa(target: str) -> list:
    try:
        import dns.resolver
        answers = dns.resolver.resolve(target, "AAAA")
        return [str(r) for r in answers]
    except ImportError:
        return []
    except Exception:
        return []


def _resolve_mx(target: str) -> list:
    try:
        import dns.resolver
        answers = dns.resolver.resolve(target, "MX")
        return [f"{r.preference} {r.exchange}" for r in answers]
    except ImportError:
        return ["Install dnspython for full DNS support: pip install dnspython"]
    except Exception:
        return []


def _resolve_ns(target: str) -> list:
    try:
        import dns.resolver
        answers = dns.resolver.resolve(target, "NS")
        return [str(r) for r in answers]
    except ImportError:
        return []
    except Exception:
        return []


def _resolve_txt(target: str) -> list:
    try:
        import dns.resolver
        answers = dns.resolver.resolve(target, "TXT")
        return [str(r) for r in answers]
    except ImportError:
        return []
    except Exception:
        return []


def _resolve_cname(target: str) -> list:
    try:
        import dns.resolver
        answers = dns.resolver.resolve(target, "CNAME")
        return [str(r) for r in answers]
    except ImportError:
        return []
    except Exception:
        return []


def _socket_fallback(target: str) -> list:
    """Basic A record resolution using socket (no dnspython)."""
    try:
        results = socket.getaddrinfo(target, None)
        ips = list({r[4][0] for r in results})
        return ips
    except socket.gaierror as e:
        return [f"Error: {e}"]
    except Exception as e:
        return [f"Error: {e}"]
