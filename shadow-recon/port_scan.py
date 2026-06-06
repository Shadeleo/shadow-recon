"""
Module: port_scan
TCP port scanner with service detection and basic banner grabbing.
"""

import socket
import concurrent.futures
from typing import Union


COMMON_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 587: "SMTP-TLS", 993: "IMAPS",
    995: "POP3S", 1433: "MSSQL", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB"
}


def port_scan(target: str, ports_spec: str, verbose: bool = False) -> dict:
    """
    Scan TCP ports on target. ports_spec can be:
      - comma-separated: "80,443,8080"
      - range: "1-1000"
      - mixed: "22,80,443,8000-8100"
    Returns dict: { port_number: { state, service, banner } }
    """
    port_list = _parse_ports(ports_spec)
    results = {}

    ip = _resolve_ip(target)
    if not ip:
        return {"error": f"Could not resolve {target}"}

    with concurrent.futures.ThreadPoolExecutor(max_workers=100) as executor:
        future_to_port = {
            executor.submit(_scan_port, ip, port, verbose): port
            for port in port_list
        }
        for future in concurrent.futures.as_completed(future_to_port):
            port = future_to_port[future]
            try:
                port_result = future.result()
                if port_result["state"] == "open" or verbose:
                    results[port] = port_result
            except Exception:
                pass

    return dict(sorted(results.items()))


def _scan_port(ip: str, port: int, verbose: bool) -> dict:
    """Attempt TCP connection to a single port."""
    result = {
        "state": "closed",
        "service": COMMON_SERVICES.get(port, "unknown"),
        "banner": ""
    }

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1.5)
        conn = sock.connect_ex((ip, port))

        if conn == 0:
            result["state"] = "open"
            banner = _grab_banner(sock, port)
            result["banner"] = banner
        else:
            result["state"] = "closed"

        sock.close()

    except socket.timeout:
        result["state"] = "filtered"
    except OSError:
        result["state"] = "closed"

    return result


def _grab_banner(sock: socket.socket, port: int) -> str:
    """Try to grab a service banner from an open port."""
    try:
        if port in (80, 8080, 8000):
            sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
        elif port == 21:
            pass
        else:
            sock.send(b"\r\n")

        sock.settimeout(1.0)
        banner = sock.recv(256).decode("utf-8", errors="ignore").strip()
        banner = " ".join(banner.split())
        return banner[:100]
    except Exception:
        return ""


def _resolve_ip(target: str) -> Union[str, None]:
    """Resolve hostname to IP."""
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        return None


def _parse_ports(spec: str) -> list:
    """Parse port specification string into a sorted list of integers."""
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            try:
                start, end = part.split("-", 1)
                ports.update(range(int(start), int(end) + 1))
            except ValueError:
                pass
        else:
            try:
                ports.add(int(part))
            except ValueError:
                pass
    return sorted(p for p in ports if 1 <= p <= 65535)
