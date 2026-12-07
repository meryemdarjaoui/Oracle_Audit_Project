"""Generate a self-contained HTML security dashboard (no external library, works offline).
    python Python/dashboard.py <audit.csv> [--out reports/dashboard.html]
"""
import argparse
import json
import os
from collections import Counter
from datetime import datetime
from html import escape

import detect_suspicious as d

SEV_COLOR = {"CRITICAL": "#a32d2d", "HIGH": "#d85a30", "MEDIUM": "#ba7517", "LOW": "#3b8bd4"}


def bars(items, width=520, bar_h=22, color="#378add"):
    """Horizontal bar chart as inline SVG. items = [(label, value)]"""
    if not items:
        return "<p class='muted'>No data</p>"
    mx = max(v for _, v in items) or 1
    h = len(items) * (bar_h + 6) + 4
    rows = []
    for i, (lab, v) in enumerate(items):
        y = i * (bar_h + 6) + 2
        w = max(2, int((width - 190) * v / mx))
        rows.append(f"<text x='0' y='{y+15}' class='lbl'>{escape(str(lab))}</text>"
                    f"<rect x='150' y='{y}' width='{w}' height='{bar_h}' rx='3' fill='{color}'/>"
                    f"<text x='{150+w+6}' y='{y+15}' class='lbl'>{v}</text>")
    return f"<svg viewBox='0 0 {width} {h}' width='100%' role='img'>{''.join(rows)}</svg>"


def build(events, findings, source):
    sev = Counter(f["severity"] for f in findings)
    by_hour = Counter(e["ts"].hour for e in events)
    by_user = Counter(e["user"] for e in events)
    by_rule = Counter(f["rule"] for f in findings if f["severity"] != "LOW")
    failed = sum(1 for e in events if e["action"] == "LOGON" and e["rc"] != 0)
    cards = "".join(
        f"<div class='card'><div class='k'>{v}</div><div class='t'>{escape(t)}</div></div>"
        for t, v in [("Events analysed", len(events)), ("Failed logons", failed),
                     ("Findings", len(findings)), ("CRITICAL + HIGH", sev["CRITICAL"] + sev["HIGH"])])
    rows = "".join(
        f"<tr><td>{escape(f['rule'])}</td>"
        f"<td><span class='sev' style='background:{SEV_COLOR[f['severity']]}'>{f['severity']}</span></td>"
        f"<td>{escape(f['user'])}</td><td>{escape(f['first_event'])}</td><td>{f['event_count']}</td>"
        f"<td>{escape(f['detail'])}<div class='muted'>{escape(f.get('evidence_sql',''))}</div></td></tr>"
        for f in findings)
    hours = [(f"{h:02d}h", by_hour.get(h, 0)) for h in range(24)]
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>Oracle Audit - Security Dashboard</title>
<style>
:root{{--bg:#fff;--fg:#1f2328;--mut:#6b7280;--card:#f3f4f6;--line:#d8dce1}}
@media (prefers-color-scheme:dark){{:root{{--bg:#16181d;--fg:#e6e8eb;--mut:#9aa3ad;--card:#232730;--line:#343a46}}}}
body{{font:14px/1.5 system-ui,sans-serif;background:var(--bg);color:var(--fg);margin:0;padding:24px;max-width:1100px;margin:auto}}
h1{{font-size:22px;margin:0 0 4px}} h2{{font-size:16px;margin:28px 0 8px}}
.muted{{color:var(--mut);font-size:12px}} .grid{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}}
.card{{background:var(--card);border-radius:8px;padding:14px}} .k{{font-size:28px;font-weight:600}} .t{{color:var(--mut)}}
.two{{display:grid;grid-template-columns:1fr 1fr;gap:24px}} .lbl{{font-size:12px;fill:var(--fg)}}
table{{border-collapse:collapse;width:100%}} th,td{{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}}
.sev{{color:#fff;padding:1px 8px;border-radius:10px;font-size:12px}} .wrap{{overflow-x:auto}}
@media(max-width:700px){{.grid{{grid-template-columns:1fr 1fr}}.two{{grid-template-columns:1fr}}}}
</style></head><body>
<h1>Healthcare DB - Security Monitoring Dashboard</h1>
<div class="muted">Source: {escape(os.path.basename(source))} &middot; generated {datetime.now():%Y-%m-%d %H:%M:%S}</div>
<h2>Overview</h2><div class="grid">{cards}</div>
<div class="two"><div><h2>Events per hour of day</h2>{bars(hours, color="#378add")}</div>
<div><h2>Events per database user</h2>{bars(by_user.most_common(8), color="#1d9e75")}
<h2>Findings per scenario</h2>{bars(sorted(by_rule.items()), color="#d85a30")}</div></div>
<h2>Findings</h2><div class="wrap"><table><tr><th>Rule</th><th>Severity</th><th>User</th><th>First event</th><th>Count</th><th>Detail / evidence</th></tr>{rows}</table></div>
</body></html>"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("csv_file")
    ap.add_argument("--config", default=d.DEFAULT_CONFIG)
    ap.add_argument("--out", default="reports/dashboard.html")
    a = ap.parse_args()
    cfg = json.load(open(a.config, encoding="utf-8"))
    events = d.load_events(a.csv_file)
    findings = d.run_detection(events, cfg)
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    open(a.out, "w", encoding="utf-8").write(build(events, findings, a.csv_file))
    print("Dashboard written:", a.out)


if __name__ == "__main__":
    main()
