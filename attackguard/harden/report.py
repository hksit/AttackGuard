"""Hardening report: console text and a self-contained HTML file."""
from __future__ import annotations

import html

from .model import E8, OTHER

ICON = {"PASS": "OK  ", "FAIL": "FAIL", "WARN": "WARN", "MANUAL": "ASK ", "NA": "n/a "}


def text(rep):
    out = [f"ASD Essential Eight self-assessment - {rep['host']} ({rep['platform']}, {rep['role']}) - {rep['generated']}",
           "Indicative maturity from automated checks (MANUAL items must be confirmed by you):", ""]
    for key, name in E8:
        m = rep["maturity"][key]
        lv = "n/a" if m["level"] is None else f"ML{m['level']}" + ("*" if m.get("unverified_above") else "")
        out.append(f"  {name:38} {lv:4}  ({m['pass']} ok, {m['fail']} fail, {m['warn']} warn, {m['manual']} to confirm)")
    out.append("  * the next level needs items you must confirm yourself (see ASK lines)")
    out.append("")
    for key, name in E8 + list(OTHER.items()):
        cs = [c for c in rep["checks"] if c["strategy"] == key]
        if not cs:
            continue
        out.append(name.upper())
        for c in cs:
            lv = f"ML{c['level']}" if c["level"] else "   "
            out.append(f"  [{ICON[c['status']]}] {lv} {c['title']}")
            if c["status"] in ("FAIL", "WARN") and c["evidence"]:
                out.append(f"         found: {c['evidence']}")
            if c["status"] in ("FAIL", "WARN", "MANUAL") and c["fix"]:
                out.append(f"         fix:   {c['fix']}" + (f"   [auto-fix: {c['fix_id']}]" if c["fix_id"] else ""))
        out.append("")
    fixes = sorted({c["fix_id"] for c in rep["checks"] if c["fix_id"] and c["status"] in ("FAIL", "WARN")})
    if fixes:
        out.append("Automatic fixes available: " + ", ".join(fixes))
        out.append("  Apply:  attackguard harden --fix ID[,ID]   (or --fix safe)      Undo: attackguard harden --undo")
    return "\n".join(out)


CSS = """
body{font:14px/1.5 system-ui,Segoe UI,Roboto,sans-serif;margin:0;background:#f6f7f9;color:#1d232a}
header{background:#0f1419;color:#fff;padding:22px 32px}header h1{margin:0;font-size:22px}header p{margin:4px 0 0;color:#a9b4bf}
main{padding:24px 32px;max-width:1150px}
.grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:24px}
.card{background:#fff;border:1px solid #e1e5ea;border-radius:8px;padding:12px 14px}
.card h3{margin:0 0 6px;font-size:13px;font-weight:600}
.lv{font-size:26px;font-weight:700;font-variant-numeric:tabular-nums}
.meter{display:flex;gap:4px;margin:6px 0}.meter i{flex:1;height:8px;border-radius:3px;background:#e1e5ea}
.meter i.on{background:#1f883d}.small{color:#57606a;font-size:12px}
h2{font-size:16px;margin:28px 0 8px;border-bottom:2px solid #e1e5ea;padding-bottom:4px}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e1e5ea}
td,th{padding:7px 10px;border-bottom:1px solid #eef0f3;vertical-align:top;text-align:left}th{font-size:12px;color:#57606a;font-weight:600}
.s{display:inline-block;min-width:56px;text-align:center;font-size:11px;font-weight:700;border-radius:10px;padding:1px 8px}
.PASS{background:#dafbe1;color:#116329}.FAIL{background:#ffebe9;color:#a40e26}.WARN{background:#fff8c5;color:#7d4e00}
.MANUAL{background:#ddf4ff;color:#0a3069}.NA{background:#eef0f3;color:#57606a}
code{background:#eef0f3;padding:1px 5px;border-radius:4px;font-size:12px}
.note{background:#fff;border-left:4px solid #0969da;padding:10px 14px;margin:16px 0}
@media print{header{background:#fff;color:#000}}
@media(max-width:800px){.grid{grid-template-columns:repeat(2,1fr)}}
"""


def html_report(rep):
    e = html.escape
    cards = []
    for key, name in E8:
        m = rep["maturity"][key]
        lv = m["level"]
        meter = "".join(f'<i class="{"on" if lv and i <= lv else ""}"></i>' for i in (1, 2, 3))
        cards.append(f'<div class="card"><h3>{e(name)}</h3><div class="lv">{"n/a" if lv is None else "ML" + str(lv)}{"<sup>*</sup>" if m.get("unverified_above") else ""}</div>'
                     f'<div class="meter">{meter}</div><div class="small">{m["fail"]} fail &middot; {m["warn"]} warn &middot; '
                     f'{m["manual"]} to confirm</div></div>')
    sections = []
    for key, name in E8 + list(OTHER.items()):
        cs = [c for c in rep["checks"] if c["strategy"] == key]
        if not cs:
            continue
        rows = []
        for c in cs:
            fix = e(c["fix"]) + (f'<br><code>attackguard harden --fix {e(c["fix_id"])}</code>' if c["fix_id"] and c["status"] in ("FAIL", "WARN") else "")
            rows.append(f'<tr><td><span class="s {c["status"]}">{c["status"]}</span></td>'
                        f'<td>{"ML" + str(c["level"]) if c["level"] else ""}</td><td><b>{e(c["title"])}</b><br>'
                        f'<span class="small">{e(c["evidence"])}</span></td><td>{fix if c["status"] != "PASS" else ""}</td>'
                        f'<td class="small"><a href="{e(c["ref_url"])}">ASD</a> {e(c["id"])}</td></tr>')
        sections.append(f'<h2>{e(name)}</h2><table><tr><th>Status</th><th>Level</th><th>Check</th><th>How to fix</th><th>Ref</th></tr>'
                        + "".join(rows) + "</table>")
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>AttackGuard ASD hardening report - {e(rep['host'])}</title>
<style>{CSS}</style></head><body><header><h1>ASD Essential Eight &amp; hardening report</h1>
<p>{e(rep['host'])} &middot; {e(rep['platform'])} {e(rep['role'])} &middot; {e(rep['generated'])} &middot; AttackGuard</p></header><main>
<div class="note"><b>Indicative self-assessment.</b> Maturity levels come from the automated checks on this computer against the
ASD Essential Eight maturity model (November 2023). Items marked MANUAL (for example MFA on cloud services and backup restore tests)
must be confirmed by you. A formal assessment follows the ASD Essential Eight assessment process guide.</div>
<div class="grid">{''.join(cards)}</div><p class="small">* the next level depends on items you must confirm yourself (status MANUAL).</p>{''.join(sections)}
<p class="small">Generated by AttackGuard. References: ASD Essential Eight maturity model; ASD hardening guides for Windows, Linux and Microsoft Office; ISM Guidelines for system hardening.</p>
</main></body></html>"""
