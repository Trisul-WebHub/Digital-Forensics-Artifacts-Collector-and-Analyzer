"""Builds one list of report blocks and writes it as HTML and Word. Black and grey only."""
import html, os, re
from datetime import timedelta
from .rules import *

OSN = {"windows": "Windows", "linux": "Linux", "macos": "macOS", "esxi": "VMware ESXi", "bsd": "BSD", "solaris": "Solaris", "aix": "AIX"}
def cut(s, n): s = re.sub(r"\s+", " ", str(s)).strip(); return s if len(s) <= n else s[:n - 3] + "..."

def low1(s): return s if s[1:2].isupper() or s.startswith(('PowerShell', 'Microsoft', 'Windows', 'ESX')) else s[:1].lower() + s[1:]

def blocks(r, case="", analyst=""):
    tz = r["tz"]; T = lambda t: t.astimezone(tz).strftime("%d %b %Y %H:%M:%S") if t else "time not recorded"
    z = r["started"].astimezone(tz).strftime("%z"); z = f"UTC{z[:3]}:{z[3:]}"
    G = r["groups"]; B = []; h = lambda t: B.append(("h", t)); p = lambda t: B.append(("p", t)); tb = lambda *a: B.append(("t",) + a)
    n = r["counts"]; ep = r["episode"]; en = r["entry"]
    h("1. Summary")
    p(f"Result: {r['verdict']}.")
    s = f"Evidence from {r['host']} ({OSN.get(r['os'], r['os'])}) was examined. {r['parsed']} of {r['files']} files held data the tool can read. This gave {n['Critical']} critical, {n['High']} high and {n['Medium']} medium findings after repeated entries were merged."
    p(s)
    if ep:
        a, b = r["window"]
        p(f"The most serious cluster of activity {'was at' if a == b else 'ran from'} {T(a)}{'' if a == b else ' to ' + T(b)} ({z}). It includes: " + "; ".join(dict.fromkeys(low1(g["title"]) for g in sorted(ep, key=lambda g: g["first"]))) + ".")
    if en:
        x = en["finding"]; q = f"Likely entry point ({en['confidence'].lower()} evidence): {x['title']}, first seen {T(x['first'])}" + (f", source {', '.join(sorted(x['ips']))}" if x["ips"] else "") + "."
        if en["next"]: q += f" The next suspicious action followed {int(en['gap'])} seconds later: {low1(en['next']['title'])}."
        p(q + " This link is based on timing and should be confirmed by an analyst.")
    elif ep: p("The entry point could not be established from this evidence.")
    if r["gaps"]: p("The result is limited by missing evidence: " + ", ".join(r["gaps"]) + ".")

    h("2. Indicators: what was flagged and what it did")
    if r["iocs"]:
        p("Each entry is listed because of its activity in this evidence. No online reputation check was made, so verify an entry before blocking it.")
        tb(["Indicator", "Suspicious activity", "Severity", "First seen", "Last seen", "Count"], [(cut(x["value"], 160), cut("; ".join(x["did"]), 260), SEV[x["sev"]], T(x["first"]), T(x["last"]), x["count"]) for x in r["iocs"][:60]], [24, 34, 10, 13, 12, 7])
        if len(r["iocs"]) > 60: p(f"{len(r['iocs']) - 60} more are in iocs.csv.")
    else: p("No address or file was tied to suspicious activity of medium severity or higher.")

    h("3. Case details"); m = r["meta"]
    rows = [("Case", case or "-"), ("Analyst", analyst or "-"), ("Host", r["host"]), ("Operating system", r["release"] or OSN.get(r["os"], r["os"])), ("Collected", (m.get("collected_utc") or "not recorded") + (" (with administrator rights)" if m.get("root") == "yes" else " (WITHOUT administrator rights, incomplete)" if m.get("root") == "no" else "")),
            ("Evidence", r["evidence"]), ("Analysed", T(r["started"])), ("Times shown in", z)]
    if r["archive_sha256"]: rows.append(("Archive SHA-256", r["archive_sha256"]))
    if r["manifest"]:
        ok, bad, miss = r["manifest"]; rows.append(("Integrity check", f"{ok} files match the collection manifest" + (f"; {len(bad)} CHANGED: {cut(', '.join(bad), 300)}" if bad else "") + (f"; {len(miss)} missing" if miss else "")))
    else: rows.append(("Integrity check", "No ufir manifest in this evidence. Hashes taken at analysis time are in evidence_hashes.csv."))
    tb(["Item", "Value"], rows, [22, 78])

    h("4. Timeline")
    if ep:
        a, b = r["window"]; a -= timedelta(hours=1); b += timedelta(hours=2)
        ev = [g for g in G if g["first"] and (g["sev"] >= HIGH or g["sev"] >= INFO and a <= g["first"] <= b and g["cat"] != "logon" or g["sev"] >= MEDIUM)]
    else: ev = [g for g in G if g["first"] and g["sev"] >= LOW]
    if len(ev) > 120: ev = sorted(ev, key=lambda g: -g["sev"])[:120]; p("Only the 120 most serious events are shown. The full list is in timeline.csv.")
    ev.sort(key=lambda g: g["first"])
    if ev: tb(["Time", "Severity", "Event", "Detail"], [(T(g["first"]) + (f" (x{g['count']})" if g["count"] > 1 else ""), SEV[g["sev"]], g["title"], cut(g["detail"], 420)) for g in ev], [16, 9, 25, 50])
    else: p("No dated suspicious events were found.")

    h("5. Findings")
    main = [g for g in G if g["sev"] >= MEDIUM]
    if not main: p("No finding of medium severity or higher.")
    by = {}
    for g in main: by.setdefault((g["rule"], g["title"]), []).append(g)
    for i, ((_, t), gs) in enumerate(sorted(by.items(), key=lambda k: -max(g["sev"] for g in k[1])), 1):
        sv = max(g["sev"] for g in gs); tot = sum(g["count"] for g in gs)
        B.append(("h2", f"5.{i} {t} ({SEV[sv]})"))
        fs = [g["first"] for g in gs if g["first"]]
        p(f"Seen {tot} time{'s' if tot > 1 else ''}" + (f", first {T(min(fs))}, last {T(max(g['last'] or g['first'] for g in gs if g['first']))}" if fs else ", time not recorded") + (f". MITRE ATT&CK {gs[0]['mitre']}." if gs[0]["mitre"] else "."))
        for g in gs[:5]: B.append(("code", cut(g["detail"], 900) + "\nSource: " + "; ".join(g["srcs"])))
        if len(gs) > 5: p(f"{len(gs) - 5} more variants are in findings.csv.")
    low = [g for g in G if g["sev"] == LOW]
    if low:
        B.append(("h2", "Lower-priority items")); c = {}
        for g in low: c.setdefault(g["title"], []).append(g)
        tb(["Item", "Count", "Example"], [(t, sum(g["count"] for g in x), cut(x[0]["detail"], 200)) for t, x in c.items()], [35, 9, 56])

    h("6. Logons and outside connections")
    if r["logons"]: tb(["User", "From", "Type", "Count"], [(*k, v) for k, v in r["logons"].most_common(25)], [30, 34, 24, 12])
    else: p("No remote logons were found in the evidence.")
    if r["conns"]: p("Connections to public addresses at the time of collection. Most are normally legitimate."); tb(["Address", "Port", "Program", "Count"], [(*k, v) for k, v in r["conns"].most_common(30)], [34, 10, 44, 12])

    h("7. Recommended actions")
    cats = []
    for g in main:
        if g["cat"] not in cats: cats.append(g["cat"])
    acts = [ADVICE[k] for k in ("impact", "execution", "initial-access", "c2", "credential", "lateral", "persistence", "defense-evasion", "exfil", "discovery", "weakness") if k in cats]
    if r["gaps"]: acts.append("Obtain the missing evidence listed in section 8 and run the analysis again.")
    acts.append("Keep the original evidence and its hash list unchanged.")
    B.append(("l", acts))

    h("8. Evidence coverage and limits")
    tb(["Evidence type", "Files", "Covers"], [(k, len(v), (lambda x: f"{T(x[0])} to {T(x[1])}" if x else "-")(r["ranges"].get(k))) for k, v in sorted(r["coverage"].items())], [48, 9, 43])
    if r["gaps"]: p("Not present or not readable: " + ", ".join(r["gaps"]) + ".")
    B.append(("l", [cut(x, 400) for x in r["notes"][:40]] + ["Findings come from fixed rules. A clean result does not prove that a host is clean, and a match can be legitimate administration."]))

    h("9. Tools and commands")
    p(f"Analysis: ufir {r['version']}. Event logs were read with pyevtx-rs and registry hives with python-registry.")
    if r["commands"]: tb(["Command", "Result"], [(a, b) for a, b in r["commands"]], [70, 30])
    if r["collection"]:
        run = [x for x in r["collection"] if x[1] == "RUN"]; cp = [x for x in r["collection"] if x[1] == "COPY"]; bad = [x for x in cp if x[2] != "ok"]
        p(f"Collection: {m.get('collector', '')}. {len(run)} commands were run and {len(cp) - len(bad)} files copied; {len(bad)} copies failed or were cut to the size limit. The complete record is collection.log in the evidence.")
        tb(["Command", "Output file", "Result"], [(cut(x[4], 230), x[3], x[2]) for x in run if "wevtutil epl" not in x[4]], [58, 28, 14])
    return B

CSS = """body{font:15px/1.5 Georgia,'Times New Roman',serif;color:#111;background:#fff;max-width:1000px;margin:32px auto;padding:0 20px}
h1{font-size:28px;margin:0}h2{font-size:20px;border-bottom:1px solid #111;padding-bottom:4px;margin-top:36px}h3{font-size:16px;margin:24px 0 4px}
table{border-collapse:collapse;width:100%;font:13px/1.4 Arial,sans-serif;table-layout:fixed;margin:10px 0}th{background:#e4e4e4;text-align:left}
th,td{border:1px solid #aaa;padding:5px 7px;vertical-align:top;overflow-wrap:anywhere}pre{font:12px/1.45 Consolas,monospace;background:#f3f3f3;border:1px solid #ccc;padding:8px;white-space:pre-wrap;overflow-wrap:anywhere;margin:6px 0}
.sCritical{font-weight:700;background:#111;color:#fff}.sHigh{font-weight:700;background:#ccc}input{font:14px Arial;padding:6px;width:100%;box-sizing:border-box;margin-top:16px}
@media print{input{display:none}body{margin:0;max-width:none}tr{break-inside:avoid}}"""

def to_html(B, title, sub, path):
    e = lambda s: html.escape(str(s)); o = []
    for b in B:
        k = b[0]
        if k == "h": o.append(f"<h2>{e(b[1])}</h2>")
        elif k == "h2": o.append(f"<h3>{e(b[1])}</h3>")
        elif k == "p": o.append(f"<p>{e(b[1])}</p>")
        elif k == "code": o.append(f"<pre>{e(b[1])}</pre>")
        elif k == "l": o.append("<ul>" + "".join(f"<li>{e(x)}</li>" for x in b[1]) + "</ul>")
        else:
            cg = "".join(f'<col style="width:{w}%">' for w in b[3])
            o.append(f"<table><colgroup>{cg}</colgroup><thead><tr>" + "".join(f"<th>{e(x)}</th>" for x in b[1]) + "</tr></thead><tbody>" + "".join("<tr>" + "".join(f'<td class="s{x}">{x}</td>' if x in ("Critical", "High") else f"<td>{e(x)}</td>" for x in row) + "</tr>" for row in b[2]) + "</tbody></table>")
    js = "document.getElementById('q').oninput=e=>{const q=e.target.value.toLowerCase();document.querySelectorAll('tbody tr').forEach(r=>r.hidden=!r.textContent.toLowerCase().includes(q))}"
    with open(path, "w", encoding="utf-8") as f:
        f.write(f"<!DOCTYPE html><html lang=en><meta charset=utf-8><meta http-equiv=Content-Security-Policy content=\"default-src 'none';style-src 'unsafe-inline';script-src 'unsafe-inline'\"><title>{e(title)}</title><style>{CSS}</style><h1>{e(title)}</h1><p>{e(sub)}</p><input id=q placeholder='Filter table rows'>{''.join(o)}<script>{js}</script></html>")

def to_docx(B, title, sub, path):
    from docx import Document
    from docx.shared import Pt, RGBColor, Cm
    from docx.oxml.ns import qn
    from docx.oxml import OxmlElement
    ok = lambda s: re.sub(r"[^\t\n\r\x20-\uD7FF\uE000-\uFFFD\U00010000-\U0010FFFF]", "?", str(s))
    d = Document(); black = RGBColor(0x11, 0x11, 0x11)
    for x in d.sections: x.left_margin = x.right_margin = Cm(1.9); x.top_margin = x.bottom_margin = Cm(1.9)
    for nme, sz in (("Normal", 10.5), ("Title", 22), ("Heading 1", 15), ("Heading 2", 11.5)):
        st = d.styles[nme]; st.font.name = "Calibri"; st.font.size = Pt(sz); st.font.color.rgb = black
        rf = st.element.get_or_add_rPr().get_or_add_rFonts()
        for a in ("w:asciiTheme", "w:hAnsiTheme", "w:eastAsiaTheme", "w:cstheme"): rf.attrib.pop(qn(a), None)
    def shade(cel, col): s = OxmlElement("w:shd"); s.set(qn("w:val"), "clear"); s.set(qn("w:fill"), col); cel._tc.get_or_add_tcPr().append(s)
    d.add_heading(ok(title), 0); d.add_paragraph(ok(sub))
    for b in B:
        k = b[0]
        if k == "h": d.add_heading(ok(b[1]), 1)
        elif k == "h2": d.add_heading(ok(b[1]), 2)
        elif k == "p": d.add_paragraph(ok(b[1]))
        elif k == "code": q = d.add_paragraph().add_run(ok(b[1])); q.font.name = "Consolas"; q.font.size = Pt(8)
        elif k == "l":
            for x in b[1]: d.add_paragraph(ok(x), style="List Bullet")
        else:
            t = d.add_table(rows=1, cols=len(b[1])); t.style = "Table Grid"; t.autofit = False
            def fill(cs, row, bold=False):
                for cel, v, w in zip(cs, row, b[3]):
                    cel.width = Cm(17.2 * w / 100); q = cel.paragraphs[0].add_run(ok(v)); q.font.size = Pt(8.5); q.bold = bold or v in ("Critical", "High")
                    if bold: shade(cel, "E4E4E4")
            fill(t.rows[0].cells, b[1], True)
            hd = OxmlElement("w:tblHeader"); hd.set(qn("w:val"), "true"); t.rows[0]._tr.get_or_add_trPr().append(hd)
            for row in b[2]: fill(t.add_row().cells, row)
            d.add_paragraph()
    d.save(path)

def write(r, out, case="", analyst="", log=print):
    B = blocks(r, case, analyst); title = "Forensic Analysis Report"; sub = f"{r['host']}  |  {OSN.get(r['os'], r['os'])}  |  Confidential"
    made = [os.path.join(out, "report.html")]; to_html(B, title, sub, made[0])
    try: to_docx(B, title, sub, os.path.join(out, "report.docx")); made.append(os.path.join(out, "report.docx"))
    except ImportError: log("Word report skipped: python-docx is not installed (pip install python-docx)")
    return made
