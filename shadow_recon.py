#!/usr/bin/env python3
"""
shadow-recon — OSINT Reconnaissance Tool
by @shade
"""

import argparse
import sys
import json
from datetime import datetime
from modules.whois_scan import whois_scan
from modules.dns_scan import dns_scan
from modules.port_scan import port_scan
from modules.http_scan import http_scan
from modules.report import generate_report

BANNER = r"""
  _____ _               _                 ____
 / ____| |             | |               |  _ \
| (___ | |__   __ _  __| | _____      __ | |_) | ___  ___ ___  _ __
 \___ \| '_ \ / _` |/ _` |/ _ \ \ /\ / / |  _ < / _ \/ __/ _ \| '_ \
 ____) | | | | (_| | (_| | (_) \ V  V /  | |_) |  __/ (_| (_) | | | |
|_____/|_| |_|\__,_|\__,_|\___/ \_/\_/   |____/ \___|\___\___/|_| |_|

         OSINT Reconnaissance Tool | by @shade
"""

def print_banner():
    print("\033[34m" + BANNER + "\033[0m")
    print("\033[90m" + "─" * 60 + "\033[0m\n")

def print_section(title):
    print(f"\n\033[34m[*]\033[0m \033[1m{title}\033[0m")
    print("\033[90m" + "─" * 40 + "\033[0m")

def print_ok(msg):
    print(f"  \033[32m✓\033[0m {msg}")

def print_warn(msg):
    print(f"  \033[33m⚠\033[0m {msg}")

def print_info(key, value):
    print(f"  \033[90m{key:<20}\033[0m {value}")


def run_scan(target, ports, output, verbose):
    results = {
        "target": target,
        "scan_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "whois": {},
        "dns": {},
        "ports": {},
        "http": {}
    }

    print_banner()
    print(f"\033[34m  Target  :\033[0m {target}")
    print(f"\033[34m  Date    :\033[0m {results['scan_date']}")
    print(f"\033[34m  Output  :\033[0m {output or 'stdout only'}")

    # --- WHOIS ---
    print_section("WHOIS Lookup")
    whois_data = whois_scan(target)
    results["whois"] = whois_data
    if whois_data.get("error"):
        print_warn(whois_data["error"])
    else:
        for k, v in whois_data.items():
            if v:
                print_info(k, str(v)[:80])

    # --- DNS ---
    print_section("DNS Records")
    dns_data = dns_scan(target)
    results["dns"] = dns_data
    for record_type, records in dns_data.items():
        if records and not isinstance(records, str):
            for r in records:
                print_ok(f"{record_type:<8} → {r}")
        elif isinstance(records, str):
            print_warn(f"{record_type}: {records}")

    # --- PORT SCAN ---
    print_section(f"Port Scan ({ports})")
    port_data = port_scan(target, ports, verbose)
    results["ports"] = port_data
    open_ports = [p for p, info in port_data.items() if info.get("state") == "open"]
    if open_ports:
        for p in open_ports:
            info = port_data[p]
            service = info.get("service", "unknown")
            banner = info.get("banner", "")
            line = f"Port {p:<6} OPEN   [{service}]"
            if banner:
                line += f"  — {banner[:50]}"
            print_ok(line)
    else:
        print_warn("No open ports found in range")

    # --- HTTP HEADERS ---
    print_section("HTTP Headers Analysis")
    http_data = http_scan(target)
    results["http"] = http_data
    if http_data.get("error"):
        print_warn(http_data["error"])
    else:
        print_info("Status Code", str(http_data.get("status_code", "N/A")))
        print_info("Server", http_data.get("server", "N/A"))
        print_info("Final URL", http_data.get("final_url", "N/A"))
        sec = http_data.get("security_headers", {})
        print(f"\n  \033[90mSecurity Headers:\033[0m")
        for h, present in sec.items():
            if present:
                print_ok(f"{h}")
            else:
                print_warn(f"{h} — MISSING")

    # --- REPORT ---
    if output:
        print_section("Generating Report")
        report_path = generate_report(results, output)
        print_ok(f"JSON report → {report_path}.json")
        print_ok(f"HTML report → {report_path}.html")

    print("\n\033[90m" + "─" * 60 + "\033[0m")
    print(f"\033[32m  Scan complete.\033[0m Open ports: {len(open_ports)} | DNS records: {sum(len(v) for v in dns_data.values() if isinstance(v, list))}")
    print("\033[90m" + "─" * 60 + "\033[0m\n")

    return results


def main():
    parser = argparse.ArgumentParser(
        description="shadow-recon — OSINT reconnaissance tool by @shade",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("target", help="Domain or IP to scan (e.g. example.com)")
    parser.add_argument("-p", "--ports", default="21,22,23,25,53,80,110,143,443,445,3306,3389,8080,8443",
                        help="Comma-separated ports or range (e.g. 80,443 or 1-1000)")
    parser.add_argument("-o", "--output", default=None,
                        help="Output file base name (e.g. reports/example). Saves .json and .html")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Show closed/filtered ports too")
    args = parser.parse_args()

    try:
        run_scan(args.target, args.ports, args.output, args.verbose)
    except KeyboardInterrupt:
        print("\n\033[33m  Scan interrupted by user.\033[0m\n")
        sys.exit(0)


if __name__ == "__main__":
    main()
