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
    r = A.analyse(ev, out, tz, a.memory, a.iocs); made = R.write(r, out, a.case, a.analyst)
    n = r["counts"]; print(f"\nResult: {r['verdict']}\nCritical {n['Critical']}, High {n['High']}, Medium {n['Medium']}, Low {n['Low']}")
    if r["entry"]: print(f"Likely entry ({r['entry']['confidence'].lower()}): {r['entry']['finding']['title']} {', '.join(sorted(r['entry']['finding']['ips']))}")
    for m in made: print("Report: " + m)
    print("Data:   " + out); return out

def kit(a):
    if os.path.exists(a.dest) and os.listdir(a.dest): die(f"{a.dest} is not empty")
    shutil.copytree(COL, a.dest, dirs_exist_ok=True)
    print(f"USB kit written to {a.dest}\n  Windows: right-click collect.bat, Run as administrator\n  Linux, macOS, BSD, ESXi: sudo sh collect.sh -o /path/on/usb\nBring the .zip or .tar.gz back and run: ufir.py analyze FILE")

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
    row(os.path.exists(os.path.join(COL, "tools", "winpmem.exe")), "winpmem.exe", "RAM capture on Windows (optional)")
    print("  Missing Python packages: pip install -r requirements.txt")

def menu():
    def ask(q, d=""): return input(f"{q}{f' [{d}]' if d else ''}: ").strip().strip("'\"") or d
    yes = lambda q: ask(q + " (y/n)", "n").lower().startswith("y")
    print("\nUniversal Forensics\n\n  1  This computer: collect, analyse, report\n  2  Remote computer over SSH (Linux, macOS, BSD, ESXi)\n  3  Make a USB kit (Windows or isolated computers)\n  4  Analyse evidence already collected\n  5  Check evidence for changes\n  6  Setup check\n  0  Exit\n")
    k = ask("Choose")
    if k in ("1", "2", "4"):
        name = ask("Case name", "case"); d = os.path.join(HERE, "cases", re.sub(r"[^\w.-]+", "_", name) + datetime.now().strftime("_%Y%m%d_%H%M%S"))
        tail = ["--case", name, "--analyst", ask("Analyst name (optional)"), "--report-dir", os.path.join(d, "report")]
    if k == "1": v = ["run", "-o", os.path.join(d, "evidence"), "-d", ask("Days of logs", "30")] + (["--ram"] if yes("Capture RAM too?") else []) + tail
    elif k == "2":
        v = ["run", "--ssh", ask("Target (user@host)"), "-o", os.path.join(d, "evidence"), "-d", ask("Days of logs", "30"), "--remote-dir", ask("Working folder on target (ESXi: /vmfs/volumes/DATASTORE)", "/tmp")] + (["--sudo"] if yes("Use sudo on the target?") else []) + tail
    elif k == "3": v = ["kit", ask("Folder on the USB drive")]
    elif k == "4": v = ["analyze", ask("Evidence folder, .zip or .tar.gz")] + (["--memory"] if yes("Analyse memory image too? (several minutes)") else []) + tail
    elif k == "5": v = ["verify", ask("Evidence folder")]
    elif k == "6": v = ["doctor"]
    else: return
    main(v)

def main(argv=None):
    p = argparse.ArgumentParser(prog="ufir.py", description=__doc__); s = p.add_subparsers(dest="cmd", required=True)
    def co(q):
        q.add_argument("-o", "--out", default="evidence", help="where to save evidence (default: ./evidence)"); q.add_argument("-d", "--days", type=int, default=30, help="days of logs and changed files (30)")
        q.add_argument("--ram", action="store_true", help="also capture RAM on this machine (needs collectors/tools/avml or winpmem.exe)"); q.add_argument("--no-sudo", action="store_true", help="collect without root (incomplete)")
        q.add_argument("--ssh", metavar="USER@HOST", help="collect from a remote Linux, macOS, BSD or ESXi host"); q.add_argument("--sudo", action="store_true", help="use sudo on the remote host")
        q.add_argument("--port", type=int); q.add_argument("--key", help="SSH private key"); q.add_argument("--remote-dir", default="/tmp", help="working folder on the remote host; on ESXi use a datastore, e.g. /vmfs/volumes/datastore1")
    def an(q):
        q.add_argument("--report-dir", help="new folder for the report"); q.add_argument("--tz", help="time zone of the host, e.g. +05:30 (default: read from the evidence)")
        q.add_argument("--memory", action="store_true", help="analyse memory images with Volatility 3 (slow)"); q.add_argument("--iocs", help="text file of known-bad IPs, domains, file names or SHA-256, one per line")
        q.add_argument("--case", default="", help="case name for the report"); q.add_argument("--analyst", default="", help="your name for the report")
    q = s.add_parser("run", help="collect, analyse and report in one step"); co(q); an(q); q.set_defaults(f=lambda a: analyze(a, collect(a)))
    q = s.add_parser("collect", help="collect evidence only"); co(q); q.set_defaults(f=collect)
    q = s.add_parser("analyze", help="analyse a package or any evidence folder"); q.add_argument("evidence"); an(q); q.set_defaults(f=analyze)
    q = s.add_parser("kit", help="write the collectors to a USB drive"); q.add_argument("dest"); q.set_defaults(f=kit)
    q = s.add_parser("verify", help="check evidence against its manifest"); q.add_argument("evidence"); q.set_defaults(f=check)
    q = s.add_parser("doctor", help="check what is installed"); q.set_defaults(f=doctor)
    a = p.parse_args(argv)
    try: a.f(a)
    except subprocess.CalledProcessError as e: die(f"command failed: {e.cmd[0]} (exit {e.returncode})")
    except KeyboardInterrupt: die("stopped")
if __name__ == "__main__":
    try: main() if len(sys.argv) > 1 else menu()
    except (KeyboardInterrupt, EOFError): sys.exit("\nstopped")
