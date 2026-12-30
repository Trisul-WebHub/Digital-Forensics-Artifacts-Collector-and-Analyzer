"""Runs the parsers over an evidence folder, groups the results and works out the likely sequence."""
import csv, hashlib, json, os, re, shutil, subprocess, sys, tarfile, zipfile
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from . import __version__, parsers as P
from .rules import *

EXPECT = {
 "windows": [("Security", "Security event log"), ("System", "System event log"), ("Microsoft-Windows-TaskScheduler/Operational", "Task Scheduler log"), ("Microsoft-Windows-PowerShell/Operational", "PowerShell log"),
             ("Microsoft-Windows-Sysmon/Operational", "Sysmon log"), ("Registry", "Registry hives"), ("File timeline", "Changed-files list")],
 "linux": [("Login and system logs", "Login and system logs"), ("Shell history", "Shell history"), ("Process list", "Process list"), ("Network connections", "Network connections"), ("Persistence", "Cron and service files"), ("Audit log", "auditd log"), ("File timeline", "Changed-files list")],
 "macos": [("Login and system logs", "System and unified logs"), ("Shell history", "Shell history"), ("Process list", "Process list"), ("Persistence", "Launch agents and daemons"), ("File timeline", "Changed-files list")],
 "esxi": [("Login and system logs", "hostd, shell and auth logs"), ("ESXi state", "ESXi settings and packages"), ("Process list", "Process list"), ("File timeline", "Changed-files list")],
}

CORE = {"windows": ("Security",), "linux": ("Login and system logs",), "macos": ("Login and system logs",), "esxi": ("Login and system logs",)}

def parse_tz(s):
    m = re.fullmatch(r"([+-])(\d\d):?(\d\d)", s or "")
    return timezone((1 if m[1] == "+" else -1) * timedelta(hours=int(m[2]), minutes=int(m[3]))) if m else None

def unpack(src, dest):
    """Extract .zip / .tar.gz without allowing any path to leave dest."""
    os.makedirs(dest); base = os.path.realpath(dest)
    if zipfile.is_zipfile(src):
        with zipfile.ZipFile(src) as z:
            for i in z.infolist():
                n = i.filename.replace("\\", "/")          # old .NET writes backslashes
                t = os.path.realpath(os.path.join(base, n))
                if not t.startswith(base + os.sep): continue
                if n.endswith("/"): os.makedirs(t, exist_ok=True); continue
                os.makedirs(os.path.dirname(t), exist_ok=True)
                with z.open(i) as a, open(t, "wb") as b: shutil.copyfileobj(a, b, 1 << 20)
    else:
        with tarfile.open(src) as t: t.extractall(dest, filter="data")
    items = os.listdir(dest)
    return os.path.join(dest, items[0]) if len(items) == 1 and os.path.isdir(os.path.join(dest, items[0])) else dest

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while b := f.read(1 << 20): h.update(b)
    return h.hexdigest()

def verify(root):
    """Compare files with MANIFEST.sha256. Returns (ok, changed, missing) or None if there is no manifest."""
    m = os.path.join(root, "MANIFEST.sha256")
    if not os.path.isfile(m): return None
    ok, bad, miss = 0, [], []
    for l in P.lines(m):
        x = re.match(r"([0-9a-f]{64})\s+\*?(.+)", l)
        if not x: continue
        f = os.path.join(root, x[2].removeprefix("./"))
        if not os.path.isfile(f): miss.append(x[2])
        elif x[2].endswith("collection.log"): ok += 1      # still being written when hashed
        elif sha256(f) == x[1]: ok += 1
        else: bad.append(x[2])
    return ok, bad, miss

def cut_dump(path):
    """Why a RAM image is unusable, or "". WinPmem says so in its output; a FAT32 drive stops every file just below 4 GB."""
    size = os.path.getsize(path); gb = f"{size / 2**30:.1f} GB"
    try:
        with open(os.path.join(os.path.dirname(path), "winpmem_output.txt"), errors="replace") as f: bad = re.search(r"Failed to write|terribly wrong", f.read())
    except OSError: bad = None
    if 2**32 - 2**24 <= size < 2**32: return f"it stops at {gb}, the largest file a FAT32 drive can hold. Capture the RAM again on a drive formatted as exFAT or NTFS"
    if bad: return f"the capture stopped early at {gb} (disk full?). Capture the RAM again on a drive with more free space than the RAM"
    return ""

def memory(c, dumps, log):
    vol = shutil.which("vol") or shutil.which("vol3")
    if not vol: c.notes.append("Memory image present but Volatility 3 is not installed, so it was not analysed."); return
    for d in dumps:
        rel = os.path.relpath(d, c.root)
        if c.os and c.os != "windows": c.notes.append(f"{rel}: only Windows memory images are analysed automatically. Linux images need a matching symbol table."); continue
        why = cut_dump(d)
        if why:
            c.incomplete = True; c.notes.append(f"The RAM image {rel} is incomplete and was not analysed: {why}."); log(f"memory: {rel} is incomplete, skipped: {why}"); continue
        plug = ["windows.pslist", "windows.cmdline", "windows.netscan", "windows.malfind", "windows.svcscan"]
        def go(p):
            cmd = [vol, "-q", "-r", "json", "-f", d, p]
            try: r = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
            except subprocess.TimeoutExpired: return p, None, "timed out"
            try: return p, json.loads(r.stdout), ""
            except ValueError: return p, None, (r.stderr.strip().splitlines() or ["no output"])[-1][:200]
        log(f"memory: {rel} (Volatility, can take several minutes)")
        first = go(plug[0])                      # alone first: it prepares the symbol cache the others share
        if first[1] is None and "kernel.layer_name" in first[2]:
            c.incomplete = True; c.notes.append(f"The RAM image {rel} could not be read: no Windows kernel was found in it. The capture is damaged or incomplete, or this Windows build is not supported by Volatility yet."); c.commands.append((f"vol -r json -f {rel} {plug[0]}", "failed: no kernel found")); continue
        with ThreadPoolExecutor(3) as ex: res = {p: (v, e) for p, v, e in [first, *ex.map(go, plug[1:])]}
        for p, (v, e) in res.items():
            if v is None: c.notes.append(f"Memory: {p} failed, so its results are missing ({e})")
        for p, (v, e) in res.items():
            c.commands.append((f"vol -r json -f {rel} {p}", f"{len(v)} rows" if v is not None else f"failed: {e}"))
        names = {x.get("PID"): x.get("ImageFileName") for x in res["windows.pslist"][0] or []}
        for x in res["windows.cmdline"][0] or []: c.command(x.get("Args") or "", rel, who=f"memory, PID {x.get('PID')}")
        for x in res["windows.netscan"][0] or []:
            ip = str(x.get("ForeignAddr") or "")
            if P.is_public(ip): c.conns[(ip, str(x.get("ForeignPort")), f"{x.get('Owner')} (PID {x.get('PID')}, {x.get('State')}, memory)")] += 1
        for x in res["windows.svcscan"][0] or []:
            b = str(x.get("Binary") or "")
            if re.search(TMP, b, re.I): P._service(c, str(x.get("Name")), b, None, rel)
        mf = Counter((x.get("PID"), x.get("Process")) for x in res["windows.malfind"][0] or [])
        for (pid, pr), n in mf.items():
            quiet = re.search(r"msmpeng|powershell|smartscreen|search(?:app|ui)|mssense|firefox|chrome|msedge|^mmc|microsoft\.acti", str(pr), re.I)
            c.add(LOW if quiet else MEDIUM, "defense-evasion", "malfind", "Injected-looking code in process memory (needs manual check)", f"{pr} (PID {pid}), {n} region(s)", src=rel, mitre="T1055")
        if any(v is not None for v, _ in res.values()): c.cover("Memory image", rel)

def analyse(evidence, out, tz=None, use_memory=False, iocs=None, log=print):
    started = datetime.now(timezone.utc)
    root = evidence; os.makedirs(out, exist_ok=True); arch = None
    if os.path.isfile(evidence):
        arch = sha256(evidence); log(f"unpacking {os.path.basename(evidence)}")
        root = unpack(evidence, os.path.join(out, "evidence"))
    mp = os.path.join(root, "meta.json"); meta = {}
    if os.path.isfile(mp):
        try:
            with open(mp, encoding="utf-8-sig") as f: meta = json.load(f)
        except ValueError: pass
    given = tz or parse_tz(meta.get("tz_offset"))
    local = datetime.now().astimezone().tzinfo
    c = P.Case(root, meta, given or local, log)
    man = verify(root)
    dead = sum(1 for d, ds, fs in os.walk(root) for f in fs + ds if os.path.islink(os.path.join(d, f)))
    if dead: c.notes.append(f"{dead} entries are symbolic links and were not followed. Point the tool at the original evidence folder.")
    files = sorted(os.path.join(d, f) for d, _, fs in os.walk(root) for f in fs if not os.path.islink(os.path.join(d, f)))
    log(f"{len(files)} files"); hashes = {}; seen = {}; skipped = 0
    def h(p):
        try: return p, sha256(p) if os.path.getsize(p) <= 1 << 30 else "not hashed (over 1 GB)"
        except OSError: return p, "unreadable"
    with ThreadPoolExecutor(4) as ex: hashes = dict(ex.map(h, files))
    for i, p in enumerate(files):
        rel = os.path.relpath(p, root); x = hashes[p]
        if x in seen and len(x) == 64: skipped += 1; continue
        seen[x] = rel
        try: k = P.route(c, p, rel)
        except Exception as e: c.notes.append(f"{rel}: parser error ({type(e).__name__}: {e})"); continue
        if k and k != "package": c.files_done += 1
        if i and i % 500 == 0: log(f"  {i}/{len(files)}")
    if not c.os:
        c.os = "windows" if any(k in c.coverage for k in ("Security", "System", "Registry")) or any(k.startswith("Microsoft-Windows") for k in c.coverage) else "linux" if c.coverage else "unknown"
    dumps = getattr(c, "dumps", [])
    if dumps and use_memory: memory(c, dumps, log)
    elif dumps: c.notes.append("A memory image is present but was not analysed. Run again with --memory.")
    P.finish_tasks(c); P.finish_auth(c)
    P.finish_ransom(c, [os.path.relpath(p, root) for p in files])
    if iocs: match_iocs(c, iocs, files, hashes)
    if not given and "tz_minutes" in c.sysinfo: c.tz = timezone(timedelta(minutes=c.sysinfo["tz_minutes"]))
    if skipped: c.notes.append(f"{skipped} files were exact copies of another evidence file and were read once.")
    host = meta.get("host") or c.sysinfo.get("host") or (c.sysinfo["computers"].most_common(1)[0][0] if c.sysinfo.get("computers") else os.path.basename(os.path.abspath(root)))
    col = []
    cl = os.path.join(root, "collection.log")
    if os.path.isfile(cl):
        for l in P.lines(cl):
            x = l.split("\t")
            if len(x) >= 5 and not l.startswith("#"): col.append(x + [""] * (6 - len(x)))
    r = dict(host=host, os=c.os, release=meta.get("release", ""), meta=meta, tz=c.tz, evidence=os.path.abspath(evidence), archive_sha256=arch, manifest=man, files=len(files), parsed=c.files_done,
             groups=group(c.findings), coverage=c.coverage, ranges=c.log_range, notes=c.notes, commands=c.commands, collection=col, conns=c.conns, logons=c.logons, started=started, version=__version__)
    r["gaps"] = [t for k, t in EXPECT.get(c.os, []) if k not in c.coverage] + (["RAM (the image is unusable, see section 8)"] if getattr(c, "incomplete", False) else [])
    correlate(r)
    write_data(r, c, hashes, root, out)
    return r

def match_iocs(c, path, files, hashes):
    """One indicator per line: IP, domain, file name or SHA-256. # starts a comment."""
    want = {l.split("#")[0].strip().lower() for l in P.lines(path)} - {""}
    for f, x in hashes.items():
        if x in want: c.add(CRITICAL, "execution", "ioc-hash", "Evidence file matches a supplied hash", f, src=os.path.relpath(f, c.root), files=[f])
    hl = {w for w in want if len(w) == 64}; tx = [w for w in want if len(w) != 64]
    rx = re.compile("|".join(r"(?<![\w.])" + re.escape(w) + r"(?![\w])" for w in tx), re.I) if tx else None
    for f in files:
        if os.path.getsize(f) > P.MAX_TEXT or re.search(r"\.(?:evtx|raw|lime|dmp|mem|zip|gz)$", f, re.I): continue
        if "\0" in P.head(f, 512): continue
        rel = os.path.relpath(f, c.root)
        for l in P.lines(f):
            m = rx.search(l) if rx else None
            if m: c.add(HIGH, "c2", "ioc-text", "Supplied indicator found", f"{m[0]}: {l[:400]}", P.line_ts(c, l, c.ref or datetime.now(timezone.utc)), rel, key=m[0] + rel)
            elif hl and any(h in l.lower() for h in re.findall(r"\b[0-9a-fA-F]{64}\b", l) and hl): c.add(CRITICAL, "execution", "ioc-hash", "Supplied hash found on the host", l[:400], src=rel)

def group(fs):
    g = {}
    for f in fs:
        k = (f["rule"], f["title"], f["key"])
        x = g.get(k)
        if not x: g[k] = x = dict(f, count=0, first=f["ts"], last=None, srcs=[], ips=set(), files=set())
        x["count"] += 1; x["sev"] = max(x["sev"], f["sev"]); x["ips"] |= set(f["ips"]); x["files"] |= set(f["files"])
        for t in (f["ts"], f.get("last")):
            if t: x["first"] = min(x["first"] or t, t); x["last"] = max(x["last"] or t, t)
        if f["src"] not in x["srcs"] and len(x["srcs"]) < 5: x["srcs"].append(f["src"])
    return sorted(g.values(), key=lambda x: (-x["sev"], x["first"] or datetime.max.replace(tzinfo=timezone.utc)))

def correlate(r):
    timed = sorted((g for g in r["groups"] if g["sev"] >= HIGH and g["first"]), key=lambda g: g["first"])
    eps = []
    for g in timed:
        if eps and g["first"] - eps[-1][-1]["first"] <= timedelta(hours=2): eps[-1].append(g)
        else: eps.append([g])
    def score(e): return sum({HIGH: 3, CRITICAL: 8}[s] for s in {g["rule"]: g["sev"] for g in e}.values()) + 3 * len({g["cat"] for g in e})
    r["episode"] = ep = max(eps, key=score) if eps else []
    r["entry"] = None
    if ep:
        a, b = ep[0]["first"], max(g["first"] for g in ep)
        r["window"] = (a, b)
        act = [g for g in r["groups"] if g["first"] and g["sev"] >= MEDIUM and g["cat"] in ("execution", "impact", "persistence", "c2", "lateral") and a - timedelta(hours=1) <= g["first"] <= b + timedelta(hours=2)]
        t0 = min((g["first"] for g in act), default=b)
        cand = [g for g in r["groups"] if g["cat"] == "initial-access" and g["sev"] >= MEDIUM and g["first"] and t0 - timedelta(hours=24) <= g["first"] <= t0 + timedelta(seconds=5)]
        cand.sort(key=lambda g: (-g["sev"], t0 - g["first"]))
        if cand:
            x = cand[0]; nxt = min((g for g in act if g["first"] >= x["first"]), key=lambda g: g["first"], default=None)
            gap = (nxt["first"] - x["first"]).total_seconds() if nxt else None
            r["entry"] = dict(finding=x, next=nxt, gap=gap, confidence="Strong" if x["sev"] >= HIGH and gap is not None and gap <= 600 else "Possible")
    top = max((g["sev"] for g in r["groups"]), default=INFO)
    cats = {g["cat"] for g in ep}
    if top == CRITICAL and (len(cats) >= 2 or sum(g["sev"] == CRITICAL for g in r["groups"]) >= 2): v = "Compromise indicated"
    elif top >= HIGH: v = "Suspicious activity found, review needed"
    elif not r["parsed"]: v = "No result: the evidence held nothing this tool can read"
    elif not any(k in r["coverage"] for k in CORE.get(r["os"], ("Login and system logs", "Web logs", "Security"))): v = "Inconclusive: nothing was flagged, but the main security logs are missing"
    else: v = "No clear sign of compromise in the evidence supplied"
    r["verdict"] = v; r["counts"] = Counter(SEV[g["sev"]] for g in r["groups"])
    flagged = {}
    for g in r["groups"]:
        if g["sev"] < MEDIUM: continue
        for kind, vals in (("IP address", g["ips"]), ("File or path", g["files"])):
            for v in vals:
                x = flagged.setdefault((kind, v), dict(type=kind, value=v, sev=INFO, did=[], first=None, last=None, count=0, srcs=[]))
                x["sev"] = max(x["sev"], g["sev"]); x["count"] += g["count"]
                if g["title"] not in x["did"]: x["did"].append(g["title"])
                x["srcs"] += [q for q in g["srcs"] if q not in x["srcs"]]
                if g["first"]: x["first"] = min(x["first"] or g["first"], g["first"]); x["last"] = max(x["last"] or g["last"], g["last"])
    r["iocs"] = sorted(flagged.values(), key=lambda x: (-x["sev"], x["type"], x["value"]))

def cell(v):
    """Evidence is attacker-controlled: stop spreadsheet programs from running it as a formula."""
    v = str(v if v is not None else ""); return "'" + v if v[:1] in "=+-@\t\r" else v

def write_data(r, c, hashes, root, out):
    def w(name, hdr, rows):
        with open(os.path.join(out, name), "w", newline="", encoding="utf-8-sig") as f:
            x = csv.writer(f); x.writerow(hdr); x.writerows([cell(v) for v in q] for q in rows)
    iso = lambda t: t.astimezone(r["tz"]).isoformat(timespec="seconds") if t else ""
    w("timeline.csv", ["time", "severity", "category", "attack_id", "finding", "detail", "source"], [(iso(f["ts"]), SEV[f["sev"]], f["cat"], f["mitre"], f["title"], f["detail"], f["src"]) for f in sorted(c.findings, key=lambda f: (f["ts"] is None, f["ts"] or 0))])
    w("findings.csv", ["severity", "category", "attack_id", "finding", "count", "first", "last", "detail", "sources"], [(SEV[g["sev"]], g["cat"], g["mitre"], g["title"], g["count"], iso(g["first"]), iso(g["last"]), g["detail"], "; ".join(g["srcs"])) for g in r["groups"]])
    ioc = [dict(type=x["type"], indicator=x["value"], severity=SEV[x["sev"]], activity="; ".join(x["did"]), first=iso(x["first"]), last=iso(x["last"]), count=x["count"], sources="; ".join(x["srcs"][:5])) for x in r["iocs"]]
    w("iocs.csv", ["type", "indicator", "severity", "activity", "first", "last", "count", "sources"], [x.values() for x in ioc])
    w("evidence_hashes.csv", ["file", "sha256"], [(os.path.relpath(p, root), h) for p, h in sorted(hashes.items())])
    e = r["entry"]; ent = dict(title=e["finding"]["title"], detail=e["finding"]["detail"][:300], time=iso(e["finding"]["first"]), ips=sorted(e["finding"]["ips"]), confidence=e["confidence"]) if e else None
    js = dict(host=r["host"], os=r["os"], root=os.path.abspath(root), files=r["files"], entry=ent, verdict=r["verdict"], counts=r["counts"], notes=r["notes"], gaps=r["gaps"], iocs=ioc,
              findings=[{**{k: g[k] for k in ("rule", "cat", "title", "detail", "count", "mitre", "srcs")}, "severity": SEV[g["sev"]], "first": iso(g["first"]), "last": iso(g["last"]), "ips": sorted(g["ips"])} for g in r["groups"]])
    with open(os.path.join(out, "results.json"), "w", encoding="utf-8") as f: json.dump(js, f, indent=1, ensure_ascii=False)
