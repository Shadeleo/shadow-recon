  """
Module: report
Generates JSON and HTML reports from scan results.
"""

import json
import os
from datetime import datetime


def generate_report(results: dict, base_path: str) -> str:
    """
    Generate both JSON and HTML reports.
    Returns the base path used (without extension).
    """
    os.makedirs(os.path.dirname(base_path) if os.path.dirname(base_path) else ".", exist_ok=True)

    _write_json(results, base_path + ".json")
    _write_html(results, base_path + ".html")

    return base_path


def _write_json(results: dict, path: str):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, default=str)


def _write_html(results: dict, path: str):
    target = results.get("target", "N/A")
    scan_date = results.get("scan_date", "N/A")
    whois = results.get("whois", {})
    dns = results.get("dns", {})
    ports = results.get("ports", {})
    http = results.get("http", {})

    open_ports = {p: i for p, i in ports.items() if i.get("state") == "open"}
    sec_headers = http.get("security_headers", {})
    score = _security_score(open_ports, sec_headers, http)

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>shadow-recon | {target}</title>
<style>
  :root {{
    --bg: #0d1117;
    --surface: #161b22;
    --border: #30363d;
    --text: #c9d1d9;
    --muted: #8b949e;
    --blue: #388bfd;
    --green: #3fb950;
    --red: #f85149;
    --yellow: #d29922;
    --purple: #a5a1fc;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    background: var(--bg);
    color: var(--text);
    font-family: 'JetBrains Mono', 'Courier New', monospace;
    padding: 2rem;
    max-width: 960px;
    margin: 0 auto;
  }}
  h1 {{ font-size: 1.6rem; color: var(--blue); margin-bottom: 0.25rem; }}
  h2 {{ font-size: 1rem; color: var(--blue); border-bottom: 1px solid var(--border);
        padding-bottom: 6px; margin: 2rem 0 1rem; }}
  .meta {{ color: var(--muted); font-size: 0.8rem; margin-bottom: 2rem; }}
  .grid-2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; margin-bottom: 1rem; }}
  .card {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 1rem 1.25rem;
  }}
  .score-card {{
    text-align: center;
    padding: 1.5rem;
  }}
  .score-num {{
    font-size: 3rem;
    font-weight: bold;
    line-height: 1;
  }}
  .score-label {{ color: var(--muted); font-size: 0.8rem; margin-top: 4px; }}
  .kv {{ display: flex; justify-content: space-between; font-size: 0.82rem;
          padding: 4px 0; border-bottom: 1px solid var(--border); }}
  .kv:last-child {{ border-bottom: none; }}
  .kv .key {{ color: var(--muted); flex-shrink: 0; margin-right: 1rem; }}
  .kv .val {{ color: var(--text); text-align: right; word-break: break-all; }}
  .badge {{
    display: inline-block;
    font-size: 0.72rem;
    padding: 2px 8px;
    border-radius: 20px;
    margin: 2px;
  }}
  .badge-green {{ background: #1a3a1a; color: var(--green); border: 1px solid #2ea04326; }}
  .badge-red   {{ background: #3a1a1a; color: var(--red);   border: 1px solid #f8514926; }}
  .badge-blue  {{ background: #1a2a3a; color: var(--blue);  border: 1px solid #388bfd26; }}
  .badge-yellow{{ background: #3a2a0a; color: var(--yellow);border: 1px solid #d2992226; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.82rem; }}
  th {{ text-align: left; color: var(--muted); font-weight: normal;
        padding: 6px 8px; border-bottom: 1px solid var(--border); }}
  td {{ padding: 6px 8px; border-bottom: 1px solid #21262d; }}
  tr:last-child td {{ border-bottom: none; }}
  .open   {{ color: var(--green); }}
  .closed {{ color: var(--muted); }}
  .ok   {{ color: var(--green); }}
  .warn {{ color: var(--red); }}
  footer {{ margin-top: 3rem; color: var(--muted); font-size: 0.75rem; text-align: center; }}
</style>
</head>
<body>

<h1>// shadow-recon</h1>
<p class="meta">Target: <strong style="color:var(--blue)">{target}</strong> &nbsp;|&nbsp; Scan: {scan_date} &nbsp;|&nbsp; Tool: shadow-recon by @shade</p>

<div class="grid-2">
  <div class="card score-card">
    <div class="score-num" style="color:{_score_color(score)}">{score}<span style="font-size:1.2rem">/100</span></div>
    <div class="score-label">Security Score</div>
    <div style="margin-top:0.75rem; font-size:0.78rem; color:var(--muted)">{_score_label(score)}</div>
  </div>
  <div class="card">
    <div style="font-size:0.8rem; color:var(--muted); margin-bottom:0.75rem">QUICK STATS</div>
    <div class="kv"><span class="key">Open ports</span><span class="val">{len(open_ports)}</span></div>
    <div class="kv"><span class="key">DNS records</span><span class="val">{sum(len(v) for v in dns.values() if isinstance(v, list))}</span></div>
    <div class="kv"><span class="key">HTTPS</span><span class="val">{'✓ Yes' if http.get('https') else '✗ No'}</span></div>
    <div class="kv"><span class="key">SSL expiry</span><span class="val">{http.get('ssl_expiry') or 'N/A'}</span></div>
    <div class="kv"><span class="key">Technologies</span><span class="val">{', '.join(http.get('technologies', [])) or 'N/A'}</span></div>
  </div>
</div>

<h2>WHOIS</h2>
<div class="card">
  {''.join(f'<div class="kv"><span class="key">{k}</span><span class="val">{v}</span></div>' for k, v in whois.items() if v and k != "error" and k != "name_servers")}
  {'<div class="kv"><span class="key">name_servers</span><span class="val">' + '<br>'.join(whois.get('name_servers', [])) + '</span></div>' if whois.get('name_servers') else ''}
</div>

<h2>DNS Records</h2>
<div class="card">
  {''.join(f'<div class="kv"><span class="key" style="color:var(--purple)">{rtype}</span><span class="val">{"<br>".join(str(r) for r in records)}</span></div>' for rtype, records in dns.items() if records and isinstance(records, list) and not str(records[0]).startswith("Error") and not str(records[0]).startswith("Install"))}
</div>

<h2>Open Ports</h2>
<div class="card">
  <table>
    <tr><th>Port</th><th>State</th><th>Service</th><th>Banner</th></tr>
    {''.join(f"<tr><td><strong>{p}</strong></td><td class='open'>OPEN</td><td>{info.get('service','?')}</td><td style='color:var(--muted);font-size:0.78rem'>{info.get('banner','')[:60]}</td></tr>" for p, info in open_ports.items()) or "<tr><td colspan='4' style='color:var(--muted)'>No open ports found</td></tr>"}
  </table>
</div>

<h2>HTTP Headers & Security</h2>
<div class="grid-2">
  <div class="card">
    <div style="font-size:0.8rem; color:var(--muted); margin-bottom:0.75rem">RESPONSE</div>
    <div class="kv"><span class="key">Status</span><span class="val">{http.get('status_code','N/A')}</span></div>
    <div class="kv"><span class="key">Server</span><span class="val">{http.get('server','N/A')}</span></div>
    <div class="kv"><span class="key">Content-Type</span><span class="val">{http.get('content_type','N/A')}</span></div>
    <div class="kv"><span class="key">Final URL</span><span class="val" style="font-size:0.75rem">{http.get('final_url','N/A')}</span></div>
  </div>
  <div class="card">
    <div style="font-size:0.8rem; color:var(--muted); margin-bottom:0.75rem">SECURITY HEADERS</div>
    {''.join(f'<div class="kv"><span class="key">{h.replace("-","‑")}</span><span class="val {"ok" if present else "warn"}">{"✓ present" if present else "✗ missing"}</span></div>' for h, present in sec_headers.items())}
  </div>
</div>

<footer>Generated by shadow-recon by @shade &nbsp;|&nbsp; {scan_date}</footer>
</body>
</html>"""

    with open(path, "w", encoding="utf-8") as f:
        f.write(html)


def _security_score(open_ports: dict, sec_headers: dict, http: dict) -> int:
    score = 100

    risky_ports = {21, 23, 445, 3389, 5900}
    for p in open_ports:
        try:
            if int(p) in risky_ports:
                score -= 15
            else:
                score -= 3
        except Exception:
            pass

    total_headers = len(sec_headers)
    present = sum(1 for v in sec_headers.values() if v)
    if total_headers:
        header_score = (present / total_headers) * 30
        score = score - 30 + int(header_score)

    if not http.get("https"):
        score -= 15

    return max(0, min(100, score))


def _score_color(score: int) -> str:
    if score >= 70:
        return "var(--green)"
    if score >= 40:
        return "var(--yellow)"
    return "var(--red)"


def _score_label(score: int) -> str:
    if score >= 80:
        return "Good security posture"
    if score >= 60:
        return "Moderate — some improvements needed"
    if score >= 40:
        return "Weak — several issues found"
    return "Critical — high exposure"
