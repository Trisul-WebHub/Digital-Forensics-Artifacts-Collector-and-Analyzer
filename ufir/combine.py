"""Runs the universal engine as the first step of a GUI analysis and folds its result into the one report."""
import json, os, re, subprocess, sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
DUMP = re.compile(r"\.(?:raw|mem|lime|dmp|vmem)$", re.I)
IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DEEP = ("windows", "linux", "macos")          # the detailed engine supports these
NAMES = {"windows": "Windows", "linux": "Linux", "macos": "macOS", "esxi": "VMware ESXi", "bsd": "BSD", "unknown": "Unknown system"}
SAME = [re.compile(x, re.I) for x in (      # both engines name the same event differently; a successful logon is never folded into the failures before it
    r"^(?!.*successful logon).*(?:brute|password guess|failed (?:password|log))", r"reverse shell|/dev/tcp", r"log (?:was )?cleared|\b(?:1102|104)\]", r"web ?shell", r"ransom|shadow cop",
    r"malware detected|defender alert|defender threat|antivirus|file quarantined", r"new (?:user|account)|account created|user created", r"\b7045\b|new service|service install", r"\b4104\b|script block|encoded powershell", r"history (?:clear|deleted|disabled)", r"piped to shell|downloaded and run")]

def dumps_in(path):
    if os.path.isfile(path): return [path] if DUMP.search(path) else []
    return sorted(os.path.join(d, f) for d, _, fs in os.walk(path) for f in fs if DUMP.search(f) and os.path.getsize(os.path.join(d, f)) > 1 << 20)

def quick(evidence, out, log, started=None, args=()):
    """First pass over a folder or archive. Returns results.json as a dict; raises RuntimeError when it fails."""
    cmd = [sys.executable, "-u", str(HERE / "ufir.py"), "analyze", os.path.abspath(evidence), "--report-dir", str(out), "--data-only", *args]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", start_new_session=os.name != "nt")
    if started: started(p)
    last = ""
    for l in p.stdout:
        if l.strip(): last = l.strip(); log(last)
    if p.wait(): raise RuntimeError(last or f"exit code {p.returncode}")
    return json.loads((Path(out) / "results.json").read_text(encoding="utf-8"))

def _t(s, utc):
    """Host-local ISO time -> the naive form the report uses (UTC for Windows event logs, host time for the rest)."""
    if not s: return ""
    d = datetime.fromisoformat(s)
    return (d.astimezone(timezone.utc) if utc else d).strftime("%Y-%m-%d %H:%M:%S")

def merge(data, q, extra_notes=()):
    """Add the universal findings to the report data. One already reported by the detailed engine is not counted twice."""
    for k in ("critical", "high", "medium", "timeline", "external_ips", "registry_hits", "c2_indicators"): data.setdefault(k, [])
    utc = q["os"] == "windows"; have = []
    rank = {"critical": 3, "high": 2, "medium": 1}
    for s in rank:
        for f in data[s]:
            text = f"{f.get('source', '')} {f.get('desc', '')} {f.get('data', '')}"
            have.append((rank[s], str(f.get("ts", ""))[:19].replace("T", " "), text, {i for i, rx in enumerate(SAME) if rx.search(text)}))
    both = 0
    for g in q["findings"]:
        s = g["severity"].lower()
        if s not in rank: continue
        text = f"{g['title']} {g['detail']}"; kinds = {i for i, rx in enumerate(SAME) if rx.search(text)}
        times = set()                        # the detailed engine mixes UTC and host time, so accept either
        for t in (g["first"], g["last"]):
            if t: times |= {(datetime.strptime(_t(t, u), "%Y-%m-%d %H:%M:%S") + timedelta(seconds=n)).strftime("%Y-%m-%d %H:%M:%S") for u in (True, False) for n in (-1, 0, 1)}
        d = g["detail"].strip()[:60]
        def same(h):
            if h[0] < rank[s]: return False
            if len(d) >= 20 and d in h[2]: return True
            if not kinds & h[3]: return False
            if h[1] in times or any(ip in h[2] for ip in g["ips"]): return True
            return not h[1] and not IP.search(h[2])          # the other engine recorded neither time nor address, so only the kind can be compared
        if any(same(h) for h in have): both += 1; continue
        ips = [i for i in g["ips"] if i not in g["detail"]]
        row = dict(severity=s.upper(), source="Quick check", desc=g["title"], ts=_t(g["first"], utc), data=(g["detail"] + (" | " + ", ".join(ips) if ips else ""))[:300], file="; ".join(g["srcs"]))
        data[s].append(row)
        if row["ts"] and s != "medium": data["timeline"].append(dict(ts=row["ts"], sev=row["severity"], src=row["source"], desc=row["desc"], det=row["data"][:200]))
    data["timeline"].sort(key=lambda e: str(e.get("ts", "")))
    e = q.get("entry")
    data["quick"] = dict(verdict=q["verdict"], both=both, gaps=q["gaps"], notes=[*extra_notes, *(n for n in q["notes"] if "Run again with --memory" not in n)],
                         entry=dict(e, time=_t(e["time"], utc) + (" UTC" if utc else "")) if e else None,
                         ips=[dict(ip=i["indicator"], sev=i["severity"].upper(), did=i["activity"].split("; "), first=_t(i["first"], utc), last=_t(i["last"], utc), count=int(i["count"])) for i in q["iocs"] if i["type"] == "IP address" and i["severity"].upper() in ("CRITICAL", "HIGH", "MEDIUM")],
                         files=[["file", os.path.basename(i["indicator"].replace("\\", "/"))[:40], i["indicator"][:110], i["activity"][:150]] for i in q["iocs"] if i["type"] != "IP address"][:25])
    return data

def scope(q):
    """Host and scope section for systems the detailed engine does not cover."""
    return dict(hosts=[q["host"]], os=NAMES.get(q["os"], q["os"]), host_rows=[["Host", q["host"]], ["Operating system", NAMES.get(q["os"], q["os"])], ["Files examined", str(q["files"])]],
                inventory=[], missing=[[g, "not found", ""] for g in q["gaps"]], coverage=[])
