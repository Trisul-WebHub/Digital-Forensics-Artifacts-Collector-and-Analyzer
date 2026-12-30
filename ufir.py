#!/usr/bin/env python3
"""ufir - Universal Forensics: collect evidence from any OS, analyse it, write the report."""
import argparse, os, re, secrets, shlex, shutil, subprocess, sys
from datetime import datetime
HERE = os.path.dirname(os.path.abspath(__file__)); COL = os.path.join(HERE, "collectors")

def die(m): sys.exit("error: " + m)

def collect_local(a):
    os.makedirs(a.out, exist_ok=True)
    if os.name == "nt":
        cmd = ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", os.path.join(COL, "collect.ps1"), "-Out", a.out, "-Days", str(a.days)] + (["-Memory"] if a.ram else [])
    else:
        cmd = ["sh", os.path.join(COL, "collect.sh"), "-o", a.out, "-d", str(a.days)] + (["-M"] if a.ram else [])
        if os.geteuid() != 0 and not a.no_sudo: cmd = ["sudo"] + cmd
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, errors="replace"); ev = None
    for l in p.stdout:
        print(l, end="")
        if l.startswith("EVIDENCE="): ev = l.strip()[9:]
    if p.wait() or not ev: die("collection failed")
    return ev

def collect_ssh(a):
    """Unix-like target over SSH. Only a private temporary folder is used on the target and it is removed after a verified download."""
    if a.ssh.startswith("-"): die("bad SSH target")
    os.makedirs(a.out, exist_ok=True)
    ssh = ["ssh"] + (["-p", str(a.port)] if a.port else []) + (["-i", a.key] if a.key else []) + [a.ssh]
    rd = a.remote_dir.rstrip("/") + "/ufir_" + secrets.token_hex(6); q = shlex.quote(rd)
    with open(os.path.join(COL, "collect.sh"), "rb") as f: subprocess.run(ssh + [f"umask 077; mkdir {q} && cat > {q}/collect.sh"], stdin=f, check=True)
    su = "sudo " if a.sudo else ""
    if subprocess.run(ssh[:1] + (["-t"] if a.sudo else []) + ssh[1:] + [f"{su}sh {q}/collect.sh -o {q}/out -d {a.days}"]).returncode: die(f"collection failed on the target; files are left in {rd}")
    name = subprocess.run(ssh + [f"ls {q}/out"], capture_output=True, text=True, check=True).stdout.split()
    name = next((n for n in name if re.fullmatch(r"[\w.-]+\.tar\.gz", n)), None) or die(f"no archive was made (disk full?). Look in {rd} on the target")
    dst = os.path.join(a.out, name)
    with open(dst, "xb") as f: subprocess.run(ssh + [f"cat {q}/out/{name}"], stdout=f, check=True)
    want = subprocess.run(ssh + [f"cat {q}/out/{name}.sha256"], capture_output=True, text=True).stdout[:64]
    from ufir.analyze import sha256
    if sha256(dst) != want: die(f"download does not match the hash made on the target; the original is still in {rd}")
    subprocess.run(ssh + [f"rm -rf {q}"]); print("EVIDENCE=" + dst); return dst

def collect(a): return collect_ssh(a) if a.ssh else collect_local(a)

def full(a, ev, out):
    """The same job as the web page: quick check first, then the detailed analysis, one report."""
    ev, out = os.path.abspath(ev), os.path.abspath(out); os.makedirs(out, exist_ok=True); iocs = os.path.abspath(a.iocs) if a.iocs else None
    os.chdir(HERE)                               # downloaded tools are kept in one place
    import time
    import forensics_master_FINAL as M
    class Log(list):
        def append(self, l): super().append(l); print(l, file=sys.__stdout__, flush=True)
    job = M.JOBS["cli"] = {"id": "cli", "status": "pending", "log": Log(), "results": {}, "summary": {}, "output_dir": out, "os_type": "auto", "evidence": ev, "started": f"{datetime.now():%Y-%m-%d %H:%M:%S}", "ai": None}
    extra = ([f"--tz={a.tz}"] if a.tz else []) + ([f"--iocs={iocs}"] if iocs else [])
    try:
        M._run_job("cli", dict(os_type="auto", evidence=ev, report_dir=out, case_name=a.case, analyst=a.analyst, ai_provider="none", skip_memory=a.skip_memory, quick_args=extra))
        while job["status"] == "done" and job["analyses"].get("full", {}).get("state") not in ("done", "error"): time.sleep(.3)
    except KeyboardInterrupt:
        M._kill_children(job); die("stopped" + (f"; the quick report is in {out}" if job.get("analyses") else ""))
    r = (job.get("analyses") or {}).get("full", {})
    if r.get("state") != "done": die("the detailed analysis failed: " + (r.get("error") or str(job["log"][-1]).strip()[-300:]))
    k = r["kpis"]; print(f"\nOverall risk: {k['risk']}   Critical {k['critical']}, High {k['high']}")
    for f in ("html", "docx", "pdf"):
        if r.get(f): print("Report: " + str(r[f]))
    print("Data:   " + os.path.join(out, "supporting_data")); return out

def analyze(a, ev=None):
    from ufir import analyze as A, report as R
    ev = ev or a.evidence
    if not os.path.exists(ev): die(f"{ev} does not exist")
    tz = A.parse_tz(a.tz) if a.tz else None
    if a.tz and not tz: die("--tz must look like +05:30")
    base = re.sub(r"\.(zip|tar\.gz|tgz)$", "", os.path.basename(os.path.abspath(ev)))
    out = a.report_dir or os.path.join(os.path.dirname(os.path.abspath(ev)), f"{base}_report_{datetime.now():%Y%m%d_%H%M%S}")
    if os.path.isdir(ev) and os.path.realpath(out).startswith(os.path.realpath(ev) + os.sep): die("the report folder must be outside the evidence folder")
    if os.path.exists(out) and os.listdir(out): die(f"{out} is not empty")
    if not (a.quick or a.data_only): return full(a, ev, out)
    r = A.analyse(ev, out, tz, a.memory, a.iocs); made = [] if a.data_only else R.write(r, out, a.case, a.analyst)
    n = r["counts"]; print(f"\nResult: {r['verdict']}\nCritical {n['Critical']}, High {n['High']}, Medium {n['Medium']}, Low {n['Low']}")
    if r["entry"]: print(f"Likely entry ({r['entry']['confidence'].lower()}): {r['entry']['finding']['title']} {', '.join(sorted(r['entry']['finding']['ips']))}")
    for m in made: print("Report: " + m)
    print("Data:   " + out); return out

OSES = {"windows": "Windows", "linux": "Linux", "macos": "macOS", "esxi": "VMware ESXi", "bsd": "BSD or other Unix"}
STEPS = {
 "windows": "1. Open this folder on the Windows device.\n2. Right-click collect.bat and choose Run as administrator.\n3. Wait for Done and EVIDENCE=...\n\nWith RAM: use collect_with_RAM.bat in step 2 instead (needs tools\\winpmem.exe, a USB drive formatted\nas exFAT or NTFS because FAT32 cannot hold files over 4 GB, 64-bit Windows and free space\nlarger than the RAM). No zip is made then: copy the whole folder inside evidence.",
 "linux": "1. Open a terminal in this folder.\n2. sudo sh collect.sh -o ./evidence\n\nWith RAM (needs tools/avml):\n   sudo sh collect.sh -M -o ./evidence",
 "macos": "1. Open Terminal in this folder.\n2. sudo sh collect.sh -o ./evidence\n\nIf files are missing, give Terminal Full Disk Access in System Settings and run it again.",
 "esxi": "1. Upload collect.sh to a datastore with the vSphere or Host Client.\n2. In the ESXi shell:\n   cd /vmfs/volumes/DATASTORE && sh collect.sh -o ./evidence\n3. Download the .tar.gz from the datastore.",
 "bsd": "1. Open a terminal in this folder.\n2. As root: sh collect.sh -o ./evidence",
}

def kit(a):
    if os.path.exists(a.dest) and os.listdir(a.dest): die(f"{a.dest} is not empty")
    osn = getattr(a, "os", None); tool = {"windows": "winpmem.exe", "linux": "avml"}
    os.makedirs(os.path.join(a.dest, "tools"), exist_ok=True)
    for f in ("collect.bat", "collect_with_RAM.bat", "collect.ps1", "collect.sh"):
        if "RAM" in f and not os.path.exists(os.path.join(COL, "tools", "winpmem.exe")): continue
        if not osn or (osn == "windows") == (f != "collect.sh"): shutil.copy2(os.path.join(COL, f), a.dest)
    for o, t in tool.items():
        src = os.path.join(COL, "tools", t)
        if osn in (None, o):
            if os.path.exists(src): shutil.copy2(src, os.path.join(a.dest, "tools"))
            else: print(f"note: {t} is not in collectors/tools, so this kit cannot capture RAM on {OSES[o]}")
    ftk = os.path.join(COL, "tools", "FTK_Imager"); has_ftk = osn in (None, "windows") and os.path.isfile(os.path.join(ftk, "FTK Imager.exe"))
    if has_ftk: shutil.copytree(ftk, os.path.join(a.dest, "tools", "FTK_Imager"))
    text = "\n\n".join(f"{OSES[o]}\n{'-' * len(OSES[o])}\n{STEPS[o]}" for o in ([osn] if osn else OSES))
    if has_ftk: text += "\n\nFTK Imager (full disk image): run tools\\FTK_Imager\\FTK Imager.exe as administrator. Save the image to an external drive,\nnever to the disk being examined. Do it after collect.bat."
    text += "\n\nDo not restart the device before collecting. Copy the .zip or .tar.gz (or the folder, when RAM was captured)\nand its .sha256 file to the analysis computer, then choose Analyse in the menu.\n"
    with open(os.path.join(a.dest, "START_HERE.txt"), "w", newline="\r\n") as f: f.write(text)
    print(f"Kit written to {a.dest}\n\n{text}")

def check(a):
    from ufir.analyze import verify
    v = verify(a.evidence) or die("no MANIFEST.sha256 in this folder")
    print(f"{v[0]} files match, {len(v[1])} changed, {len(v[2])} missing"); [print("  changed: " + x) for x in v[1]]; [print("  missing: " + x) for x in v[2]]
    sys.exit(1 if v[1] or v[2] else 0)

def doctor(a=None):
    """Show what is installed and what is missing."""
    import importlib.util as u
    def row(ok, n, why): print(f"  [{'OK' if ok else '--'}] {n:<18} {why}")
    row(sys.version_info >= (3, 12), "Python 3.12+", "needed")
    for m, n, w in (("evtx", "evtx", "Windows event logs"), ("Registry", "python-registry", "registry hives"), ("docx", "python-docx", "Word report")): row(u.find_spec(m), n, w)
    row(shutil.which("vol") or shutil.which("vol3"), "Volatility 3", "memory analysis (optional)")
    row(os.path.exists(os.path.join(COL, "tools", "avml")), "avml", "RAM capture on Linux (optional)")
    row(os.path.isfile(os.path.join(COL, "tools", "FTK_Imager", "FTK Imager.exe")), "FTK Imager", "disk image on Windows (optional; copy the installed folder)")
    row(os.path.exists(os.path.join(COL, "tools", "winpmem.exe")), "winpmem.exe", "RAM capture on Windows (optional)")
    print("  Missing Python packages: pip install -r requirements.txt")

def this_os():
    return {"win32": "windows", "linux": "linux", "darwin": "macos"}.get(sys.platform, "bsd")

def usb_drives():
    import glob
    if os.name == "nt": return []
    return [d for p in ("/media/*/*", "/run/media/*/*", "/Volumes/*") for d in sorted(glob.glob(p)) if os.path.ismount(d) and os.access(d, os.W_OK) and os.path.realpath(d) != "/"]

def menu():
    def ask(q, d=""): return input(f"{q}{f' [{d}]' if d else ''}: ").strip().strip("'\"") or d
    yes = lambda q: ask(q + " (y/n)", "n").lower().startswith("y")
    def pick(title, items):
        """items: [(value, label)]. Repeats until the answer is valid."""
        print(f"\n{title}\n"); [print(f"  {i}  {t}") for i, (_, t) in enumerate(items, 1)]; print("  0  Exit\n")
        while True:
            k = ask("Choose")
            if k == "0": sys.exit(0)
            if k.isdigit() and 1 <= int(k) <= len(items): return items[int(k) - 1][0]
            print(f"Enter a number from 0 to {len(items)}.")
    def folder(q, d=""):
        while True:
            p = os.path.abspath(os.path.expanduser(ask(q, d) or "."))
            if os.path.isdir(p) and os.access(p, os.W_OK): return p
            print(f"{p} does not exist or cannot be written to.")
    def existing(q):
        while True:
            p = os.path.abspath(os.path.expanduser(ask(q) or "?"))
            if os.path.exists(p): return p
            print(f"{p} does not exist.")
    def report_args(base):
        name = ask("Case name", "case"); d = os.path.join(base, re.sub(r"[^\w.-]+", "_", name) + datetime.now().strftime("_%Y%m%d_%H%M%S"))
        return d, ["--case=" + name, "--analyst=" + ask("Analyst name (optional)"), "--report-dir", os.path.join(d, "report")]
    def depth(ram):
        if pick("How deep should the analysis go?", [("full", "Full: quick check first, then the detailed analysis (same as the web page)"), ("quick", "Quick check only (fast, works offline)")]) == "quick": return ["--quick"]
        return ["--skip-memory"] if ram and not yes("Include the memory image, if there is one? (adds several minutes)") else []
    cases = os.path.join(HERE, "cases"); os.makedirs(cases, exist_ok=True)

    print("\nUNIVERSAL FORENSICS")
    o = pick("Step 1: Which operating system is the evidence from?", [*OSES.items(), ("analyze", "Evidence is already collected: analyse it"), ("verify", "Check evidence for changes"), ("doctor", "Setup check")])
    if o == "doctor": return main(["doctor"])
    if o == "verify": return main(["verify", existing("Evidence folder")])
    if o == "analyze":
        ev = existing("Path of the evidence folder, .zip or .tar.gz"); v = depth(True)
        d, tail = report_args(cases); return main(["analyze", ev] + v + tail)

    here = this_os()
    while True:
        where = pick(f"Step 2: Where is the {OSES[o]} system?", [("this", "This system"), ("other", "Another device")])
        if where == "other" or o == here: break
        print(f"\nThis computer runs {OSES[here]}, not {OSES[o]}. Choose Another device.")
    if where == "other" and o != "windows":
        where = pick("How will you reach the device?", [("usb", "Kit folder to copy to the device (works without network)"), ("ssh", "SSH over the network")])

    if where in ("usb", "other"):
        print("\nStep 3: Path"); dr = usb_drives()
        print("The kit is a normal folder. Save it anywhere, then copy it to the device by USB, shared folder, remote desktop or ISO.")
        if dr: print("USB drives connected: " + ", ".join(dr))
        base = folder("Folder to save the kit in", os.path.join(HERE, "cases"))
        dest = os.path.join(base, f"forensics_kit_{o}"); n = 2
        while os.path.exists(dest): dest = os.path.join(base, f"forensics_kit_{o}_{n}"); n += 1
        return main(["kit", dest, "--os", o])
    if where == "ssh":
        t = ask("Device (user@host)"); sudo = o != "esxi" and not t.startswith("root@") and yes("Use sudo on the device?")
        rd = ask("Working folder on the device" + (" (use a datastore: /vmfs/volumes/NAME)" if o == "esxi" else ""), "/tmp")
    print("\nStep 3: Path"); base = folder("Where to save the evidence and report", cases)
    d, tail = report_args(base); v = ["run", "-o", os.path.join(d, "evidence"), "-d", ask("Days of logs", "30")]
    if where == "ssh": v += ["--ssh", t, "--remote-dir", rd] + (["--sudo"] if sudo else [])
    elif os.path.exists(os.path.join(COL, "tools", {"windows": "winpmem.exe", "linux": "avml"}.get(o, "-"))) and yes("Capture RAM too?"): v.append("--ram")
    main(v + depth(False) + tail)

def main(argv=None):
    p = argparse.ArgumentParser(prog="ufir.py", description=__doc__); s = p.add_subparsers(dest="cmd", required=True)
    def co(q):
        q.add_argument("-o", "--out", default="evidence", help="where to save evidence (default: ./evidence)"); q.add_argument("-d", "--days", type=int, default=30, help="days of logs and changed files (30)")
        q.add_argument("--ram", action="store_true", help="also capture RAM on this machine (needs collectors/tools/avml or winpmem.exe)"); q.add_argument("--no-sudo", action="store_true", help="collect without root (incomplete)")
        q.add_argument("--ssh", metavar="USER@HOST", help="collect from a remote Linux, macOS, BSD or ESXi host"); q.add_argument("--sudo", action="store_true", help="use sudo on the remote host")
        q.add_argument("--port", type=int); q.add_argument("--key", help="SSH private key"); q.add_argument("--remote-dir", default="/tmp", help="working folder on the remote host; on ESXi use a datastore, e.g. /vmfs/volumes/datastore1")
    def an(q):
        q.add_argument("--report-dir", help="new folder for the report"); q.add_argument("--tz", help="time zone of the host, e.g. +05:30 (default: read from the evidence)")
        q.add_argument("--quick", action="store_true", help="quick check only: under a minute for most evidence, works offline"); q.add_argument("--skip-memory", action="store_true", help="full analysis without the memory image")
        q.add_argument("--memory", action="store_true", help="with --quick: also analyse Windows memory images (the full analysis always does)"); q.add_argument("--iocs", help="text file of known-bad IPs, domains, file names or SHA-256, one per line")
        q.add_argument("--data-only", action="store_true", help=argparse.SUPPRESS)        # used by the GUI, which writes the report itself
        q.add_argument("--case", default="", help="case name for the report"); q.add_argument("--analyst", default="", help="your name for the report")
    q = s.add_parser("run", help="collect, analyse and report in one step"); co(q); an(q); q.set_defaults(f=lambda a: analyze(a, collect(a)))
    q = s.add_parser("collect", help="collect evidence only"); co(q); q.set_defaults(f=collect)
    q = s.add_parser("analyze", help="analyse a package or any evidence folder"); q.add_argument("evidence"); an(q); q.set_defaults(f=analyze)
    q = s.add_parser("kit", help="write the collectors to a USB drive"); q.add_argument("dest"); q.add_argument("--os", choices=list(OSES), help="only the files for this system (default: all)"); q.set_defaults(f=kit)
    q = s.add_parser("verify", help="check evidence against its manifest"); q.add_argument("evidence"); q.set_defaults(f=check)
    q = s.add_parser("doctor", help="check what is installed"); q.set_defaults(f=doctor)
    a = p.parse_args(argv)
    try: a.f(a)
    except subprocess.CalledProcessError as e: die(f"command failed: {e.cmd[0]} (exit {e.returncode})")
    except KeyboardInterrupt: die("stopped")
if __name__ == "__main__":
    try: main() if len(sys.argv) > 1 else menu()
    except (KeyboardInterrupt, EOFError): sys.exit("\nstopped")
