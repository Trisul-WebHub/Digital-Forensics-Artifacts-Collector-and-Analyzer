"""Turns evidence files into findings. Works on ufir packages and on any other folder of collected evidence."""
import csv, gzip, hashlib, ipaddress, json, os, re, sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote_plus, unquote
from .rules import *

csv.field_size_limit(1 << 27)
UTC = timezone.utc
MAX_TEXT = 600 << 20
IP = re.compile(r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w.]*\d)")

def is_public(ip):
    try: return ipaddress.ip_address(ip).is_global
    except ValueError: return False

def clean_ip(s):
    s = (s or "").strip().strip("[]")
    if s.lower().startswith("::ffff:"): s = s[7:]
    try: a = ipaddress.ip_address(s.split("%")[0])
    except ValueError: return ""
    return "" if a.is_loopback or a.is_unspecified else str(a)

def lines(path):
    """Yield text lines from plain, gzip, UTF-8 or UTF-16 files."""
    op = gzip.open if path.lower().endswith(".gz") else open
    try:
        with op(path, "rb") as f: head = f.read(4)
        enc = "utf-16" if head[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
        n = 0
        with op(path, "rt", encoding=enc, errors="replace", newline=None) as f:
            for l in f:
                n += len(l)
                if n > MAX_TEXT: return
                yield l.rstrip("\r\n").replace("\0", "")
    except (OSError, EOFError, UnicodeError):
        return

class Case:
    def __init__(self, root, meta, tz, log):
        self.root, self.meta, self.tz, self.log = root, meta, tz, log
        self.os = meta.get("os", "")
        self.findings, self.coverage, self.notes, self.commands = [], defaultdict(list), [], []
        self.fail, self.ok = defaultdict(list), defaultdict(list)     # ip -> [(ts, user)]
        self.logons = Counter(); self.conns = Counter(); self.seen_evt = set()
        self.sysinfo = {}; self.log_range = {}; self.files_done = 0
        c = meta.get("collected_utc")
        self.ref = datetime.fromisoformat(c.replace("Z", "+00:00")) if c else None

    def add(self, sev, cat, rule, title, detail="", ts=None, src="", key=None, mitre="", ips=(), files=()):
        self.findings.append(dict(sev=sev, cat=cat, rule=rule, title=title, detail=str(detail)[:3000], ts=ts, src=src,
                                  key=str(key if key is not None else detail)[:300].lower(), mitre=mitre, ips=[i for i in ips if i], files=list(files)))
    def cover(self, kind, rel): self.coverage[kind].append(rel)
    def span(self, kind, ts):
        a, b = self.log_range.get(kind, (ts, ts)); self.log_range[kind] = (min(a, ts), max(b, ts))

    def command(self, cmd, src, ts=None, who="", cap=CRITICAL):
        """Match one command line against the command rules."""
        if not cmd or len(cmd) < 4: return 0
        if re.search(r"collect\.(?:sh|ps1|bat)\b", cmd) and "ufir" not in cmd and len(cmd) < 400: return 0
        n = 0
        for i, s, c, m, t, rx in CMD:
            if rx.search(cmd[:20000]):
                n += 1
                self.add(min(s, cap), c, i, t, (f"[{who}] " if who else "") + cmd[:1200], ts, src, key=re.sub(r"\d+", "#", cmd[:200]), mitre=m,
                         ips=[x for x in IP.findall(cmd[:5000]) if is_public(x)])
        return n

    def web(self, ts, ip, method, uri, status, ua, src):
        u = uri
        for _ in range(2): u = unquote_plus(u)
        try: st = int(status)
        except ValueError: st = 0
        for i, s, c, m, t, rx in WEB:
            hit = rx.search(u) or (i in ("web-log4shell", "web-shellshock") and rx.search(unquote_plus(ua)))
            if not hit: continue
            served = 200 <= st < 300 or st == 500
            if i in ("web-aspnet-inject",) and served: s, t = CRITICAL, t + " and accepted by the server"
            elif not served: s = min(s, MEDIUM if s >= HIGH else LOW)
            elif i in ("web-traversal", "web-sqli"): t += " (server answered normally; check the result)"
            self.add(s, c, i, t, f"{ip} {method} {u[:900]} -> HTTP {status} | {ua[:160]}", ts, src, key=f"{ip} {served}", mitre=m, ips=[ip])
            return
        if SCANNER_UA.search(ua): self.add(LOW, "discovery", "web-scanner", "Web scanner", f"{ip} {ua[:200]}", ts, src, key=ip, mitre="T1595", ips=[ip])

# ------------------------------------------------------------------ Windows event logs
EVT_IDS = {
 "Security": {1102,4624,4625,4648,4662,4688,4697,4698,4719,4720,4724,4728,4732,4740,4756,4768,4769,5136},
 "System": {104,7045}, "Application": {1000,1026,1309,1325},
 "Microsoft-Windows-TaskScheduler/Operational": {106,129,140,141,200},
 "Microsoft-Windows-PowerShell/Operational": {4104}, "Windows PowerShell": {400,600,800},
 "Microsoft-Windows-Windows Defender/Operational": {1006,1015,1116,1117,1119,5001,5007,5010,5012},
 "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational": {21,25},
 "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational": {1149},
 "Microsoft-Windows-WMI-Activity/Operational": {5861}, "Microsoft-Windows-Bits-Client/Operational": {59},
 "Microsoft-Windows-Sysmon/Operational": {1,3,8,10,11,13,22,25},
}
PRIV = re.compile(r"-(?:512|518|519|520|500)$|^S-1-5-32-(?:544|548|549|551|555)$")
LOLBIN = re.compile(r"\\(?:msbuild|installutil|regasm|regsvcs|mshta|rundll32|regsvr32|wscript|cscript|powershell|pwsh|cmd|certutil|bitsadmin)\.exe", re.I)

def _flat(d):
    out = {}
    def walk(k, v):
        if isinstance(v, dict):
            for a, b in v.items():
                if a != "#attributes": walk(k if a == "#text" else a, b)
        elif isinstance(v, list): out[k] = " | ".join("" if x is None else str(x) for x in v)
        elif v is not None: out[k] = str(v)
    walk("Data", d or {})
    return out

def parse_evtx(c, path, rel):
    try: from evtx import PyEvtxParser
    except ImportError:
        note = "Windows event logs were NOT analysed: Python package 'evtx' is missing (pip install evtx)."
        if note not in c.notes: c.notes.append(note)
        return
    if os.path.getsize(path) <= 69632: return     # empty log
    chan = None; want = set(); n = 0
    try: recs = PyEvtxParser(path).records_json()
    except Exception as e: c.notes.append(f"{rel}: unreadable event log ({e})"); return
    tasks = c.__dict__.setdefault("tasks", defaultdict(dict))
    it = iter(recs)
    while True:
        try: r = next(it)
        except StopIteration: break
        except Exception: continue
        raw = r["data"]
        try: ev = json.loads(raw)["Event"]; s = ev["System"]
        except Exception: continue
        if chan is None:
            chan = s.get("Channel") or ""; want = EVT_IDS.get(chan)
            if not want: return
            c.cover(chan, rel)
        eid = s["EventID"]; eid = eid.get("#text") if isinstance(eid, dict) else eid
        t = (s.get("TimeCreated") or {}).get("#attributes", {}).get("SystemTime", "")
        try: ts = datetime.fromisoformat(re.sub(r"(\.\d{1,6})\d*", r"\1", t).replace("Z", "+00:00"))
        except ValueError: continue
        c.span(chan, ts); n += 1
        if eid not in want: continue
        uid = (s.get("Computer"), chan, r["event_record_id"], t)
        if uid in c.seen_evt: continue
        c.seen_evt.add(uid)
        if s.get("Computer"): c.sysinfo.setdefault("computers", Counter())[s["Computer"]] += 1
        d = _flat(ev.get("EventData") or ev.get("UserData")); g = lambda k: d.get(k, "")
        _event(c, chan, eid, ts, g, d, f"{rel} (event {eid})", tasks)

def _event(c, chan, eid, ts, g, d, src, tasks):
    actor = f"{g('SubjectDomainName')}\\{g('SubjectUserName')}"
    if chan == "Security":
        if eid == 4624 or eid == 4625:
            ip = clean_ip(g("IpAddress")); user = g("TargetUserName"); lt = g("LogonType")
            if eid == 4625: c.fail[ip or g("WorkstationName") or "local"].append((ts, user)); return
            if user.endswith("$") or user.upper() in ("SYSTEM", "ANONYMOUS LOGON") or user.startswith(("DWM-", "UMFD-")): return
            if ip: c.ok[ip].append((ts, user)); c.logons[(user, ip, {"10": "RDP", "3": "Network", "7": "Unlock"}.get(lt, "type " + lt))] += 1
            if lt == "10": c.add(MEDIUM if is_public(ip) else INFO, "initial-access" if is_public(ip) else "logon", "rdp-logon", "RDP logon" + (" from the internet" if is_public(ip) else ""), f"{user} from {ip or 'console'}", ts, src, key=f"{user} {ip}", mitre="T1021.001", ips=[ip] if is_public(ip) else [])
        elif eid == 1102: c.add(HIGH, "defense-evasion", "log-cleared", "Security event log cleared", f"by {actor}", ts, src, mitre="T1070.001")
        elif eid == 4688: c.command(g("CommandLine") or g("NewProcessName"), src, ts, actor)
        elif eid in (4697,): _service(c, g("ServiceName"), g("ServiceFileName"), ts, src)
        elif eid == 4698:
            body = g("TaskContent"); cmd = " ".join(re.findall(r"<(?:Command|Arguments)>(.*?)</", body, re.S))
            tasks[g("TaskName")].setdefault("reg", (ts, actor, src)); c.command(cmd, src, ts, "task " + g("TaskName"))
        elif eid == 4719 and "%%8448" in g("AuditPolicyChanges"): c.add(MEDIUM, "defense-evasion", "audit-off", "Audit policy switched off", f"by {actor} {g('SubcategoryGuid')}", ts, src, key="audit", mitre="T1562.002")
        elif eid == 4720: c.add(MEDIUM, "persistence", "user-created", "User account created", f"{g('TargetUserName')} by {actor}", ts, src, mitre="T1136")
        elif eid == 4724 and g("TargetUserName") != g("SubjectUserName"): c.add(LOW, "persistence", "pw-reset", "Password reset by another user", f"{g('TargetUserName')} by {actor}", ts, src, mitre="T1098")
        elif eid in (4728, 4732, 4756) and PRIV.search(g("TargetSid")): c.add(HIGH, "persistence", "priv-group", "Member added to a privileged group", f"{g('MemberName') if g('MemberName') not in ('', '-') else g('MemberSid')} added to {g('TargetUserName')} by {actor}", ts, src, mitre="T1098")
        elif eid == 4740: c.add(LOW, "credential", "lockout", "Account locked out", f"{g('TargetUserName')} from {g('TargetDomainName')}", ts, src, mitre="T1110")
        elif eid == 4662 and re.search(r"1131f6a[ad]-9c07-11d1", g("Properties"), re.I) and not g("SubjectUserName").endswith("$") and not g("SubjectUserName").startswith("MSOL_"):
            c.add(CRITICAL, "credential", "dcsync", "Directory replication by a normal account (possible DCSync)", f"by {actor}", ts, src, mitre="T1003.006")
        elif eid == 4769 and g("TicketEncryptionType") == "0x17" and not g("ServiceName").endswith("$") and g("ServiceName") != "krbtgt" and g("Status") == "0x0":
            c.add(MEDIUM, "credential", "kerberoast", "Weak (RC4) Kerberos service ticket (possible Kerberoasting)", f"{g('TargetUserName')} asked for {g('ServiceName')} from {clean_ip(g('IpAddress'))}", ts, src, key=g("TargetUserName"), mitre="T1558.003")
    elif chan == "System":
        if eid == 104: c.add(HIGH if g("Channel") in ("System", "Application", "Security", "") or "PowerShell" in g("Channel") else MEDIUM, "defense-evasion", "log-cleared", "Event log cleared", f"{g('Channel')} by {g('SubjectUserName')}", ts, src, mitre="T1070.001")
        else: _service(c, g("ServiceName"), g("ImagePath"), ts, src)
    elif chan == "Application":
        t = " ".join(d.values())
        if eid in (1309, 1325) and re.search(r"Reflection\.Assembly|unloadappdomain|Code generation|HttpCompileException|virtual path", t, re.I) or re.search(r"viewstate.{0,60}(?:mac|invalid)", t, re.I):
            c.add(HIGH, "initial-access", "aspnet-error", "ASP.NET error that matches exploitation", t[:1200], ts, src, key=str(eid), mitre="T1190")
        elif eid == 1000 and re.search(r"\b(?:w3wp|lsass|spoolsv)\.exe", t, re.I): c.add(MEDIUM, "execution", "svc-crash", "Sensitive Windows process crashed", t[:500], ts, src, key=t[:30])
    elif chan.startswith("Microsoft-Windows-TaskScheduler"):
        k = tasks[g("TaskName")]
        if eid == 106: k["reg"] = (ts, g("UserContext"), src)
        elif eid == 141: k["del"] = (ts, g("UserName"), src)
        elif eid in (129, 200):
            p = g("Path") or g("ActionName"); k.setdefault("runs", []).append((ts, p, src, g("ProcessID")))
    elif chan == "Microsoft-Windows-PowerShell/Operational":
        own = re.search(r"\\(?:Program Files|WindowsPowerShell\\v1\.0\\Modules|Windows Defender Advanced Threat Protection)\\", g("Path"), re.I)
        if "ufir" in g("ScriptBlockText")[:9000] and "Universal forensics collector" in g("ScriptBlockText"): return
        c.command(g("ScriptBlockText"), src, ts, g("Path") or "script block", cap=LOW if own else CRITICAL)
    elif chan == "Windows PowerShell":
        m = re.search(r"HostApplication=(.*?)(?:\n|\r| \| |$)", " ".join(d.values()))
        if m: c.command(m.group(1), src, ts)
    elif "Windows Defender" in chan:
        if eid in (5001, 5010, 5012): c.add(HIGH, "defense-evasion", "defender-disabled", "Microsoft Defender protection disabled", "", ts, src, key=str(eid), mitre="T1562.001")
        elif eid == 5007:
            v = g("New Value") or g("New_Value")
            own = re.search(r"\\Features\\EcsConfigs\\|\\NIS\\Consumers\\IPS\\DisableBm", v)      # feature flags that Defender updates by itself
            if not own and re.search(r"\\Exclusions\\|Disable\w+ = 0x1", v): c.add(MEDIUM, "defense-evasion", "defender-config", "Defender exclusion or disable setting changed", v, ts, src, mitre="T1562.001")
        else:
            n = g("Threat Name"); p = re.sub(r"^(?:file|containerfile):_", "", g("Path"))
            c.add(HIGH, "execution", "av-detect", "Malware detected by Microsoft Defender", f"{n} in {p}", ts, src, key=f"{n} {p}", mitre="T1204", files=[p] if p else [])
    elif "LocalSessionManager" in chan:
        ip = clean_ip(g("Address"))
        if ip: c.logons[(g("User"), ip, "RDP session")] += 1; c.add(MEDIUM if is_public(ip) else INFO, "logon", "rdp-session", "RDP session" + (" from the internet" if is_public(ip) else ""), f"{g('User')} from {ip}", ts, src, mitre="T1021.001", ips=[ip] if is_public(ip) else [])
    elif "RemoteConnectionManager" in chan:
        ip = clean_ip(g("Param3")); 
        if is_public(ip): c.add(MEDIUM, "initial-access", "rdp-auth", "RDP connection from the internet", f"{g('Param1')} from {ip}", ts, src, mitre="T1133", ips=[ip])
    elif "WMI-Activity" in chan:
        t = " ".join(d.values()); own = "SCM Event Log" in t
        c.add(INFO if own else HIGH, "persistence", "wmi-sub", "Permanent WMI subscription", t[:1000], ts, src, key=t[:120], mitre="T1546.003")
    elif "Bits-Client" in chan:
        u = g("url") or g("Url")
        if re.match(r"https?://(?:\d+\.){3}\d+", u) and is_public(re.search(r"[\d.]+\d", u).group()): c.add(MEDIUM, "execution", "bits-ip", "BITS download from a bare IP address", u, ts, src, key=u.split("?")[0], mitre="T1197", ips=IP.findall(u))
    elif "Sysmon" in chan:
        if eid == 1: c.command(g("CommandLine"), src, ts, g("User"))
        elif eid == 10 and re.search(r"\\lsass\.exe$", g("TargetImage"), re.I) and g("GrantedAccess").lower() in ("0x1010", "0x1410", "0x1438", "0x143a", "0x1fffff"): c.add(HIGH, "credential", "lsass-access", "Process opened LSASS memory", g("SourceImage"), ts, src, mitre="T1003.001")
        elif eid == 8: c.add(MEDIUM, "defense-evasion", "remote-thread", "Code injected into another process", f"{g('SourceImage')} -> {g('TargetImage')}", ts, src, mitre="T1055")
        elif eid == 25: c.add(HIGH, "defense-evasion", "proc-tamper", "Process tampering", g("Image"), ts, src, mitre="T1055.012")

def _service(c, name, img, ts, src):
    if re.fullmatch(r"(?:win)?pmem\w*", name, re.I):
        c.add(LOW, "change", "ram-tool", "Memory-capture driver loaded (normal if your team captured RAM at this time)", f"{name}: {img}", ts, src, key=name); return
    if c.command(img, src, ts, "service " + name): return
    bad = re.search(TMP, img, re.I) or re.search(r"%comspec%|cmd(?:\.exe)?\s+/c|powershell", img, re.I) or re.search(r"\\admin\$|^\\\\", img, re.I)
    c.add(HIGH if bad else INFO, "persistence" if bad else "change", "service-new", "Suspicious service installed" if bad else "Service installed", f"{name}: {img}", ts, src, mitre="T1543.003", files=[img] if bad else [])

def finish_tasks(c):
    """A task that is registered and at once starts a script host or build tool is a strong malware pattern."""
    for name, t in getattr(c, "tasks", {}).items():
        reg, runs = t.get("reg"), t.get("runs", [])
        if not reg: continue
        first = min((r for r in runs if r[0] >= reg[0] - timedelta(seconds=5)), default=None)
        prog = next((r[1] for r in runs if r[1] and LOLBIN.search(r[1])), "") or (first[1] if first else "")
        fast = first and abs((first[0] - reg[0]).total_seconds()) <= 60
        rnd = re.search(r"\\[A-Za-z]{0,3}(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{8,}$|\\[A-Za-z]{8}$", name) and "{" not in name
        tmp = re.search(TMP, prog, re.I); lol = LOLBIN.search(prog)
        score = 2 * bool(lol) + 2 * bool(tmp) + bool(fast) + bool(rnd)
        sev = CRITICAL if score >= 4 else HIGH if score == 3 else MEDIUM if score == 2 else INFO
        why = "; ".join(x for x, y in [("ran within seconds of being created", fast), ("random-looking name", rnd), ("starts a tool often abused to run code", lol), ("program is in a temporary folder", tmp)] if y)
        c.add(sev, "execution" if sev >= MEDIUM else "change", "task-new", "Suspicious scheduled task" if sev >= MEDIUM else "Scheduled task created",
              f"{name} | created by {reg[1]} | runs {prog or 'unknown program'}" + (f" (PID {first[3]})" if first and first[3] else "") + (f" | {why}" if why else ""), reg[0], reg[2], key=name, mitre="T1053.005", files=[prog] if tmp else [])

# ------------------------------------------------------------------ text logs
MON = {m: i + 1 for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}
RX_ISO = re.compile(r"^(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(?:[.,](\d{1,6})\d*)?\s?(Z|[+-]\d\d:?\d\d)?")
RX_BSD = re.compile(r"^(?:<\d+>)?([A-Z][a-z]{2})\s+(\d{1,2})\s(\d\d):(\d\d):(\d\d)")

def line_ts(c, l, ref):
    m = RX_ISO.match(l)
    if m:
        z = m[4]
        try: t = datetime.fromisoformat(f"{m[1]}T{m[2]}")
        except ValueError: return None
        if z == "Z": return t.replace(tzinfo=UTC)
        if z:
            z = z.replace(":", ""); o = timedelta(hours=int(z[1:3]), minutes=int(z[3:5]))
            return t.replace(tzinfo=timezone(o if z[0] == "+" else -o)).astimezone(UTC)
        return t.replace(tzinfo=c.tz).astimezone(UTC)
    m = RX_BSD.match(l)
    if m and m[1] in MON:
        for y in (ref.year, ref.year - 1):       # syslog has no year: take the latest one that is not in the future
            try: t = datetime(y, MON[m[1]], int(m[2]), int(m[3]), int(m[4]), int(m[5]), tzinfo=c.tz).astimezone(UTC)
            except ValueError: continue
            if t <= ref + timedelta(days=1): return t
    return None

RX_FAIL = re.compile(r"Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(\S*) from ([0-9a-fA-F.:]+)")
RX_OK = re.compile(r"Accepted (\S+) for (\S+) from ([0-9a-fA-F.:]+)")
RX_SUDO = re.compile(r"sudo(?:\[\d+\])?:\s+(\S+) : .*?COMMAND=(.*)$")
RX_ESX_FAIL = re.compile(r"(?:Rejected password for user|Cannot login|authentication failure).*?(\S+?)(?:@| from )([0-9a-fA-F.:]{7,})")
RX_ESX_SH = re.compile(r"(?:shell|ESXShell|SSH)\S*\[\d+\]:\s*\[(\S+?)\]:\s*(.*)$")

def parse_syslog(c, path, rel):
    ref = c.ref or datetime.fromtimestamp(os.path.getmtime(path), UTC); n = 0
    for l in lines(path):
        if len(l) > 20000: l = l[:20000]
        ts = line_ts(c, l, ref)
        if ts: n += 1; c.span("Text logs", ts)
        elif n == 0 and not l.strip(): continue
        m = RX_FAIL.search(l) or RX_ESX_FAIL.search(l)
        if m and ts: c.fail[clean_ip(m[2]) or "local"].append((ts, m[1])); continue
        m = RX_OK.search(l)
        if m and ts:
            ip = clean_ip(m[3]) or "local"; c.ok[ip].append((ts, m[2])); c.logons[(m[2], ip, "SSH " + m[1])] += 1
            c.add(LOW if is_public(ip) else INFO, "logon", "ssh-logon", "SSH logon" + (" from the internet" if is_public(ip) else ""), f"{m[2]} from {ip} ({m[1]})", ts, rel, mitre="T1021.004", ips=[ip] if is_public(ip) else [])
            continue
        m = RX_SUDO.search(l)
        if m: c.command(m[2], rel, ts, m[1] + " via sudo"); continue
        m = RX_ESX_SH.search(l)
        if m: c.command(m[2], rel, ts, m[1]); c.add(INFO, "change", "esxi-shell", "Command typed in the ESXi shell", f"{m[1]}: {m[2]}", ts, rel); continue
        if "useradd" in l and "new user" in l:
            svc = re.search(r"shell=\S*(?:nologin|false)\b", l); c.add(HIGH if re.search(r"UID=0\b", l) else INFO if svc else MEDIUM, "change" if svc else "persistence", "user-created", "User account created", l[-300:], ts, rel, key=re.sub(r"^.*new user", "", l), mitre="T1136.001")
        elif re.search(r"(?:usermod|gpasswd).*(?:add|to group).*(?:sudo|wheel|root|docker|admin)\b", l): c.add(MEDIUM, "persistence", "priv-group", "User added to an administrative group", l[-300:], ts, rel, key=l[-120:], mitre="T1098")
        elif re.search(r"(?:SSH|ESXi Shell) (?:access|shell)? ?(?:has been|for the host.*) enabled|esx\.audit\.(?:ssh|shell)\.enabled", l): c.add(MEDIUM, "persistence", "esxi-ssh-on", "ESXi SSH or shell enabled", l[-300:], ts, rel, key="ssh", mitre="T1021.004")
        elif "ESX Admins" in l: c.add(HIGH, "persistence", "esx-admins", "'ESX Admins' group used (CVE-2024-37085 pattern)", l[-400:], ts, rel, key="esxadmins", mitre="T1098")
        elif re.search(r"promiscuous mode", l) and not re.search(r"docker|veth|br-", l): c.add(LOW, "credential", "promisc", "Network card put in capture mode", l[-200:], ts, rel, key="promisc", mitre="T1040")
        elif re.search(r"XProtect.{0,80}(?:malware|remediat).{0,60}(?:found|detected|infected)", l, re.I): c.add(HIGH, "execution", "av-detect", "Malware detected by XProtect", l[-400:], ts, rel, key=l[-100:])
    return n

def parse_audit(c, path, rel):
    for l in lines(path):
        m = re.search(r"msg=audit\((\d+)\.", l)
        if not m: continue
        ts = datetime.fromtimestamp(int(m[1]), UTC); c.span("Audit log", ts)
        if "type=EXECVE" in l:
            args = []
            for a in re.findall(r"\ba\d+=(\"[^\"]*\"|[0-9A-F]+)", l):
                if a[0] == '"': args.append(a[1:-1])
                else:
                    try: args.append(bytes.fromhex(a).decode("utf-8", "replace"))
                    except ValueError: args.append(a)
            c.command(" ".join(args), rel, ts, "auditd")

RX_CLF = re.compile(r'^(\S+) \S+ .*?\[(\d\d)/(\w{3})/(\d{4}):(\d\d:\d\d:\d\d) ([+-]\d{4})\] "(\S*) ?(.*?)(?: HTTP/[\d.]+)?" (\d{3}) \S+(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?')
def parse_clf(c, path, rel):
    for l in lines(path):
        m = RX_CLF.match(l)
        if not m: continue
        try: ts = datetime.strptime(f"{m[4]}-{MON[m[3]]:02}-{m[2]} {m[5]} {m[6]}", "%Y-%m-%d %H:%M:%S %z").astimezone(UTC)
        except (ValueError, KeyError): continue
        c.span("Web logs", ts); c.web(ts, clean_ip(m[1]) or m[1], m[7], m[8], m[9], m[11] or "", rel)

def parse_w3c(c, path, rel):
    """IIS / HTTPERR. Exploit URLs may contain raw spaces, so fields are taken from both ends of the line."""
    F = []
    for l in lines(path):
        if l.startswith("#Fields:"): F = l.split()[1:]; continue
        if l.startswith("#") or not F: continue
        p = l.split(" ")
        if len(p) < len(F): continue
        if "cs-uri-stem" in F and len(p) > len(F):
            i = F.index("cs-uri-stem"); extra = len(p) - len(F); p = p[:i] + [" ".join(p[i:i + extra + 1])] + p[i + extra + 1:]
        r = dict(zip(F, p))
        try: ts = datetime.fromisoformat(r["date"] + "T" + r["time"]).replace(tzinfo=UTC)
        except (KeyError, ValueError): continue
        c.span("Web logs", ts)
        q = r.get("cs-uri-query", "-"); u = r.get("cs-uri-stem") or r.get("cs-uri", "") 
        c.web(ts, r.get("c-ip", ""), r.get("cs-method", ""), u + ("?" + q if q != "-" else ""), r.get("sc-status", "0"), r.get("cs(User-Agent)", "-"), rel)

# ------------------------------------------------------------------ state files
def parse_history(c, path, rel):
    ts = None; who = "/".join(rel.replace("\\", "/").split("/")[-3:-1])
    for l in lines(path):
        m = re.match(r"^#(\d{9,10})$", l)
        if m: ts = datetime.fromtimestamp(int(m[1]), UTC); continue      # bash HISTTIMEFORMAT: applies to the next line
        m = re.match(r"^: (\d{9,10}):\d+;(.*)", l)                        # zsh extended history
        if m: ts, l = datetime.fromtimestamp(int(m[1]), UTC), m[2]
        c.command(l, rel, ts, who); ts = None

def parse_ps(c, path, rel):
    for l in lines(path):
        m = re.match(r"^\s*(\d+)\s+(\d+)\s+(\S+)\s+(?:(\w{3} \w{3}\s+\d+ [\d:]{8} \d{4})\s+)?(.*)", l)
        cmd = m[5] if m else l; ts = None
        if m and m[4]:
            try: ts = datetime.strptime(re.sub(r"\s+", " ", m[4]), "%a %b %d %H:%M:%S %Y").replace(tzinfo=c.tz).astimezone(UTC)
            except ValueError: pass
        c.command(cmd, rel, ts, f"running, PID {m[1]}, {m[3]}" if m else "running")

def parse_proc_exe(c, path, rel):
    for l in lines(path):
        p = l.split("\t")
        if len(p) < 2: continue
        gone = p[1].endswith(" (deleted)"); mem = "memfd:" in p[1]
        if re.match(r"/(?:tmp|var/tmp|dev/shm)/", p[1]) or mem:
            known = re.search(r"memfd:(?:pulseaudio|xshmfence|wayland|doublemapper|runc_cloned)|/\.mount_\w+/", p[1])
            c.add(LOW if known or not (gone or mem) and "/tmp/claude" in p[1] else HIGH if gone or mem else MEDIUM, "execution", "proc-tmp", "Program running from memory or a temporary folder", f"PID {p[0]}: {p[1]}", src=rel, key=p[1], mitre="T1036", files=[p[1].replace(" (deleted)", "")])
        elif gone: c.add(INFO, "change", "proc-deleted", "Running program was replaced or removed on disk (normal after updates)", f"PID {p[0]}: {p[1]}", src=rel, key=p[1])

def parse_conns(c, path, rel):
    for l in lines(path):
        if re.search(r"ESTAB|CLOSE_WAIT|SYN_SENT", l):
            ips = [i for i in IP.findall(l) if is_public(i)]
            m = re.search(r'users:\(\("([^"]+)",pid=(\d+)', l); pr = f"{m[1]} (PID {m[2]})" if m else ""
            if not pr:
                q = l.split(); pr = (f"PID {q[-1]}" if q and q[-1].isdigit() else q[0] if q and not re.match(r"tcp|udp", q[0], re.I) else "")
            port = re.search(re.escape(ips[-1]) + r"[:.](\d+)", l) if ips else None
            if ips: c.conns[(ips[-1], port[1] if port else "", pr)] += 1

def parse_filelist(c, path, rel):
    fl = c.__dict__.setdefault("filelist", [])
    for l in lines(path):
        p = l.split("\t")
        if len(p) < 5: continue
        try: ts = datetime.fromtimestamp(float(p[0]), UTC)
        except (ValueError, OverflowError, OSError): continue
        f = "\t".join(p[4:]); fl.append((ts, f))
        suspicious = re.match(r"/(?:tmp|var/tmp|dev/shm|private/tmp)/", f) and (EXEC_EXT.search(f) or re.fullmatch(r"[0-7]*[1357][0-7]*", p[3])) or re.search(r"(?:\\windows\\temp|\\users\\public|\\perflogs)\\.*\.(?:exe|dll|ps1|bat|cmd|vbs|hta|scr)$|\\programdata\\[^\\]+\.(?:exe|dll|ps1|bat)$", f, re.I)
        if suspicious: c.add(LOW, "execution", "tmp-program", "Program or script in a temporary folder", f, ts, rel, key=re.sub(r"[^/\\]+$", "", f), mitre="T1036", files=[f])
        if re.search(r"(?:/var/www|/htdocs|\\inetpub\\wwwroot|\\frontend\\httpproxy|\\aspnet_client).*\.(?:php|aspx|ashx|jspx?)$", f, re.I): c.add(LOW, "persistence", "web-new", "Web script changed recently", f, ts, rel, mitre="T1505.003", files=[f])

def parse_suid(c, path, rel):
    for l in lines(path):
        f = l.split("\t")[-1]
        if re.match(r"/(?:tmp|var/tmp|dev/shm|home|root|private/tmp|Users)/", f) and "/snap/" not in f and "/docker/" not in f:
            c.add(HIGH, "persistence", "suid", "Root-privileged (SUID) file in a user-writable folder", f, src=rel, mitre="T1548.001", files=[f])

def parse_passwd(c, path, rel):
    for l in lines(path):
        p = l.split(":")
        if len(p) >= 7 and p[2] == "0" and p[0] not in ("root", "toor"): c.add(CRITICAL, "persistence", "uid0", "Second account with root rights", l, src=rel, mitre="T1136.001")

def parse_shadow(c, path, rel):
    for l in lines(path):
        p = l.split(":")
        if len(p) > 3 and p[1] == "" and p[0]: c.add(HIGH, "weakness", "no-password", "Account without a password", p[0], src=rel)

def parse_keys(c, path, rel):
    for l in lines(path):
        m = re.search(r"((?:ssh|ecdsa|sk)-\S+) (\S+)\s*(.*)", l)
        if m and not l.startswith("#"): c.add(INFO, "change", "ssh-key", "SSH key that can log in (confirm owner)", f"{m[1]} ...{m[2][-16:]} {m[3]}", src=rel)

def parse_sshd(c, path, rel):
    for l in lines(path):
        if re.match(r"\s*PermitRootLogin\s+yes", l, re.I) and c.os != "esxi": c.add(LOW, "weakness", "sshd-root", "Root can log in over SSH with a password", l.strip(), src=rel)
        if re.match(r"\s*PermitEmptyPasswords\s+yes", l, re.I): c.add(HIGH, "weakness", "sshd-empty", "SSH accepts empty passwords", l.strip(), src=rel)

def parse_persist(c, path, rel):
    """cron, systemd, launchd, rc files, Windows task XML."""
    for l in lines(path):
        s = l.strip()
        if not s or s.startswith(("#", ";")): continue
        s2 = re.sub(r"</?\w+>", " ", s).strip()
        hit = c.command(s2, rel, who="autostart")
        if not hit and re.search(r"(?:ExecStart\s*=\s*\S*|<string>|<Command>|^(?:[\d*/,-]+\s+){5}(?:\w+\s+)?|^@\w+\s+)(?:/tmp/|/var/tmp/|/dev/shm/|/private/tmp/|c:\\windows\\temp\\|c:\\users\\public\\|c:\\perflogs\\)", s, re.I):
            c.add(HIGH, "persistence", "persist-tmp", "Autostart entry runs a program from a temporary folder", s2, src=rel, mitre="T1053", files=[s2])

def parse_preload(c, path, rel):
    t = " ".join(lines(path)).strip()
    if t: c.add(HIGH, "persistence", "preload", "ld.so.preload is in use (rootkit technique)", t, src=rel, mitre="T1574.006", files=t.split())

def parse_csv(c, path, rel):
    it = lines(path); rows = csv.reader(it); hdr = None
    for r in rows:
        if hdr is None: hdr = [h.strip() for h in r]; low = [h.lower() for h in hdr]; continue
        d = dict(zip(low, r)); src = rel
        if "commandline" in d:
            ts = None
            try: ts = datetime.fromisoformat(d.get("created", "").replace("Z", "+00:00"))
            except ValueError: pass
            exe = d.get("executablepath") or ""
            c.command(d["commandline"], src, ts, f"running, PID {d.get('processid', '')}")
            if re.search(TMP, exe, re.I): c.add(MEDIUM, "execution", "proc-tmp", "Program running from a temporary folder", exe, ts, src, mitre="T1036", files=[exe])
        elif "pathname" in d: 
            if re.search(TMP, d["pathname"], re.I) or re.search(r"cmd(?:\.exe)?\s+/c|powershell", d["pathname"], re.I): _service(c, d.get("name", ""), d["pathname"], None, src)
        elif "task to run" in d or "program" in d and "task" in d:
            cmd = d.get("task to run") or f"{d.get('program', '')} {d.get('arguments', '')}"; n = d.get("taskname") or d.get("task", "")
            if not c.command(cmd, src, who="task " + n) and re.search(TMP, cmd, re.I): c.add(HIGH, "persistence", "task-tmp", "Scheduled task runs a program from a temporary folder", f"{n}: {cmd}", src=src, mitre="T1053.005", files=[cmd])
        elif {"key", "value", "data"} <= d.keys(): _reg_value(c, d["key"], d["value"], d["data"], src)
        elif "foreignaddress" in d or "remoteaddress" in d:
            ip = d.get("foreignaddress") or d.get("remoteaddress")
            if is_public(ip): c.conns[(ip, d.get("foreignport") or d.get("remoteport", ""), f"{d.get('processname', '')} (PID {d.get('pid', '')})")] += 1

def _reg_value(c, k, v, data, src, ts=None):
    K = k.lower()
    if re.search(r"\\(?:run|runonce)$", K):
        if not c.command(data, src, ts, "autostart " + v) and re.search(TMP, data, re.I): c.add(HIGH, "persistence", "run-key", "Autostart entry runs a program from a temporary folder", f"{k}\\{v} = {data}", ts, src, mitre="T1547.001", files=[data])
    elif K.endswith("winlogon") and (v.lower() == "shell" and data.strip().lower() not in ("explorer.exe", "") or v.lower() == "userinit" and not re.fullmatch(r"(?:c:\\windows\\system32\\)?userinit\.exe,?", data.strip(), re.I)): c.add(HIGH, "persistence", "winlogon", "Windows logon program changed", f"{v} = {data}", ts, src, mitre="T1547.004")
    elif "image file execution options" in K and v.lower() == "debugger" and re.search(r"(?:sethc|utilman|osk|magnify|narrator|displayswitch|atbroker)\.exe", K): c.add(CRITICAL, "persistence", "ifeo", "Login-screen backdoor (accessibility tool replaced)", f"{k} = {data}", ts, src, mitre="T1546.008")
    elif "windows defender" in K and v.lower().startswith("disable") and data.strip() in ("1", "0x1"): c.add(MEDIUM, "defense-evasion", "defender-policy", "Defender disabled in the registry", f"{k}\\{v} = {data}", ts, src, mitre="T1562.001")
    elif "\\exclusions\\" in K: c.add(MEDIUM, "defense-evasion", "defender-excl", "Defender exclusion", v, ts, src, mitre="T1562.001")

def parse_hive(c, path, rel):
    try: from Registry import Registry
    except ImportError:
        n = "Registry hives were NOT analysed: Python package 'python-registry' is missing."
        if n not in c.notes: c.notes.append(n)
        return
    try: r = Registry.Registry(path)
    except Exception: return
    c.cover("Registry", rel)
    def key(p):
        try: return r.open(p)
        except Exception: return None
    for p in (r"Microsoft\Windows\CurrentVersion\Run", r"Microsoft\Windows\CurrentVersion\RunOnce", r"Wow6432Node\Microsoft\Windows\CurrentVersion\Run", r"Microsoft\Windows NT\CurrentVersion\Winlogon",
              r"Policies\Microsoft\Windows Defender", r"Policies\Microsoft\Windows Defender\Real-Time Protection", r"Microsoft\Windows Defender\Exclusions\Paths",
              r"Software\Microsoft\Windows\CurrentVersion\Run", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"):
        k = key(p)
        for v in (k.values() if k else []):
            try: _reg_value(c, p, v.name(), str(v.value()), rel, k.timestamp().replace(tzinfo=UTC))
            except Exception: pass
    k = key(r"Microsoft\Windows NT\CurrentVersion\Image File Execution Options")
    for s in (k.subkeys() if k else []):
        for v in s.values():
            if v.name().lower() == "debugger": _reg_value(c, r"Image File Execution Options\%s" % s.name(), "Debugger", str(v.value()), rel, s.timestamp().replace(tzinfo=UTC))
    try: cs = key("Select").value("Current").value()
    except Exception: return
    k = key(r"ControlSet%03d\Services" % cs)
    for s in (k.subkeys() if k else []):
        try: img = str(s.value("ImagePath").value())
        except Exception: continue
        if re.search(TMP, img, re.I) or re.search(r"%comspec%|cmd(?:\.exe)?\s+/c|powershell", img, re.I): _service(c, s.name(), img, s.timestamp().replace(tzinfo=UTC), rel)
    try:
        cn = key(r"ControlSet%03d\Control\ComputerName\ComputerName" % cs).value("ComputerName").value(); c.sysinfo.setdefault("host", cn)
        b = key(r"ControlSet%03d\Control\TimeZoneInformation" % cs).value("ActiveTimeBias").value(); b = b - (1 << 32) if b > (1 << 31) else b
        c.sysinfo["tz_minutes"] = -b
    except Exception: pass

def parse_esxi_state(c, path, rel):
    t = "\n".join(lines(path)); b = os.path.basename(path)
    if b == "acceptance.txt" and "CommunitySupported" in t: c.add(MEDIUM, "weakness", "esxi-accept", "ESXi accepts unsigned community packages", t.strip(), src=rel)
    if b == "vib_list.txt":
        for l in t.splitlines():
            if "CommunitySupported" in l: c.add(HIGH, "persistence", "esxi-vib-comm", "Unsigned (CommunitySupported) VIB installed", l, src=rel, mitre="T1505.006")
    if b == "advanced_security.txt" and re.search(r"execinstalledonly\s+Bool\s+FALSE\s+FALSE|execInstalledOnly[\s\S]{0,60}Int Value: 0", t, re.I): c.add(LOW, "weakness", "esxi-exec", "ESXi allows programs that were not installed as packages (execInstalledOnly off)", "", src=rel)

def parse_webshell(c, path, rel):
    for l in lines(path):
        if l.strip(): c.add(HIGH, "persistence", "webshell-file", "Web script contains web-shell code (review the file)", l, src=rel, mitre="T1505.003", files=[l])

# ------------------------------------------------------------------ cross-file checks
def finish_auth(c):
    for ip, ev in c.fail.items():
        ev.sort(); users = {u for _, u in ev if u}
        if len(ev) < 20 and len(users) < 8: continue
        good = sorted(x for x in c.ok.get(ip, []) if sum(1 for t, _ in ev if timedelta(0) <= x[0] - t <= timedelta(hours=24)) >= 10)
        # one user mistyping, then logging in, is normal: only call it a break-in when that account was among those guessed
        good = [g for g in good if g[1] in users]
        c.add(MEDIUM if is_public(ip) or len(ev) >= 100 else LOW, "credential", "bruteforce", "Password guessing", f"{len(ev)} failed logons from {ip}, {len(users)} user names ({', '.join(sorted(users)[:8])})", ev[0][0], "logon events", key=ip, mitre="T1110", ips=[ip] if is_public(ip) else [])
        c.findings[-1]["last"] = ev[-1][0]
        if good: c.add(HIGH, "initial-access", "bruteforce-ok", "Successful logon after password guessing", f"{good[0][1]} from {ip} after {sum(1 for t, _ in ev if t < good[0][0])} failures", good[0][0], "logon events", key=ip, mitre="T1078", ips=[ip])

def finish_ransom(c, names):
    """Many ordinary files with the same unknown extra extension = mass encryption."""
    per = defaultdict(list)
    times = {f: t for t, f in getattr(c, "filelist", [])}
    for f in list(times) + names:
        b = re.split(r"[/\\]", f)[-1]; p = b.rsplit(".", 2)
        if len(p) == 3 and p[1].lower() in DATA_EXT and re.fullmatch(r"[A-Za-z0-9_-]{3,16}", p[2]) and p[2].lower() not in OK_SUFFIX and p[2].lower() not in DATA_EXT and not p[2].isdigit(): per[p[2]].append((f, p[1].lower()))
    for ext, fs in per.items():
        if len(fs) < 20: continue
        kinds = {k for _, k in fs}; ts = sorted(times[f] for f, _ in fs if f in times)
        dirs = {re.sub(r"[^/\\]+$", "", f) for f, _ in fs}; sib = Counter()
        for f in list(times) + names:
            d = re.sub(r"[^/\\]+$", "", f)
            if d in dirs and re.search(r"\.(?:txt|html?|hta|md)$", f, re.I): sib[f[len(d):]] += 1
        note = next((n for n, k in sib.most_common(1) if k >= max(2, len(dirs) // 2) and len(dirs) > 2), "")
        c.add(CRITICAL if len(kinds) >= 3 or note or len(fs) >= 100 else HIGH, "impact", "ransom-ext", "Files encrypted (mass rename)", f"{len(fs)} files in this evidence carry the extra extension .{ext} (original types: {', '.join(sorted(kinds)[:8])})" + (f"; same note file '{note}' in most folders" if note else ""), ts[0] if ts else None, "file names", key=ext, mitre="T1486", files=[f"*.{ext}"])
        if ts: c.findings[-1]["last"] = ts[-1]
    for f in list(times) + names:
        if NOTE.search(f): c.add(HIGH, "impact", "ransom-note", "File name matches a ransom note", f, times.get(f), "file names", key=re.split(r"[/\\]", f)[-1], mitre="T1486", files=[f])

# ------------------------------------------------------------------ dispatcher
def head(path, n=4096):
    try:
        with (gzip.open if path.lower().endswith(".gz") else open)(path, "rb") as f: b = f.read(n)
    except (OSError, EOFError): return ""
    return b.decode("utf-16", "replace") if b[:2] in (b"\xff\xfe", b"\xfe\xff") else b.decode("utf-8", "replace")

def route(c, path, rel):
    """Pick a parser from the name first, then from the content. Returns the kind used, or None."""
    n = os.path.basename(path); low = n.lower(); r = "/" + rel.replace("\\", "/").lower()
    if low.endswith(".evtx"): parse_evtx(c, path, rel); return "Windows event logs"
    if low in ("collection.log", "manifest.sha256", "meta.json", "forensics_run.log"): return "package"
    table = [
     (r"history(?:\.txt)?$|/\.zsh_sessions/|fish_history$|consolehost_history", parse_history, "Shell history"),
     (r"/(?:ps|ps_aux|ps_auxf|pslist)\.txt$", parse_ps, "Process list"), (r"/proc_exe\.txt$", parse_proc_exe, "Process list"),
     (r"/(?:connections|netstat|lsof|network_connections|ss)\.txt$", parse_conns, "Network connections"),
     (r"/changed_files\.tsv$|/datastore_files\.tsv$", parse_filelist, "File timeline"), (r"/suid\.tsv$", parse_suid, "SUID files"),
     (r"/webshell_grep\.txt$", parse_webshell, "Web scripts"),
     (r"/passwd$", parse_passwd, "Accounts"), (r"/shadow_masked\.txt$|/shadow$", parse_shadow, "Accounts"),
     (r"/authorized_keys2?$|/keys-root/", parse_keys, "SSH keys"), (r"/sshd_config(?:\.d/.*)?$", parse_sshd, "SSH config"),
     (r"/ld\.so\.preload$", parse_preload, "Persistence"),
     (r"/(?:acceptance|vib_list|advanced_security)\.txt$", parse_esxi_state, "ESXi state"),
     (r"/audit\.log(?:\.\d+)?(?:\.gz)?$", parse_audit, "Audit log"),
     (r"/etc/cron|/spool/cron|/cron/tabs/|/at/tabs/|/crontabs?(?:/|$)|/systemd/|/init\.d/|/rc\.local|/local\.sh$|launch(?:agents|daemons)/|/autostart/|/profile\.d/|/\.(?:bashrc|bash_profile|profile|zshrc|zprofile|bash_login)$|/etc/profile$|/etc/bash|/system32/tasks/|/startup/.*\.(?:bat|cmd|vbs|ps1|js)$", parse_persist, "Persistence"),
    ]
    for rx, fn, kind in table:
        if re.search(rx, r): fn(c, path, rel); c.cover(kind, rel); return kind
    size = os.path.getsize(path)
    if size == 0: return None
    try:
        with open(path, "rb") as f: magic = f.read(4)
    except OSError: c.notes.append(f"{rel}: cannot be read (permissions)"); return None
    if magic == b"regf": parse_hive(c, path, rel); return "Registry"
    if re.search(r"\.(?:raw|mem|lime|dmp|vmem)$", low): c.__dict__.setdefault("dumps", []).append(path); return "Memory image"
    if re.search(r"\.(?:reg|pf|dat|db|pcap|pcapng|png|jpe?g|zip|7z|exe|dll|journal|xz|bz2)$", low): return None
    h = head(path)
    if "#Fields:" in h and "date time" in h: parse_w3c(c, path, rel); c.cover("Web logs", rel); return "Web logs"
    if any(RX_CLF.match(x) for x in h.splitlines()[:5]): parse_clf(c, path, rel); c.cover("Web logs", rel); return "Web logs"
    if low.endswith(".csv"): parse_csv(c, path, rel); c.cover("Tables", rel); return "Tables"
    if any(RX_BSD.match(x) or RX_ISO.match(x) for x in h.splitlines()[:8]):
        if re.search(r"/(?:cbs|dism)[/.]|setupapi|changed_files|dpkg\.log|alternatives\.log|/apt/", r): return None
        parse_syslog(c, path, rel); c.cover("Login and system logs" if re.search(r"auth|secure|messages|syslog|journal|system\.log|hostd|vobd|shell\.log|unified", r) else "Other text logs", rel); return "Text logs"
    return None
