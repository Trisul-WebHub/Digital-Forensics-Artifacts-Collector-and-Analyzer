"""Web page for the universal engine (ufir) and request protection for the whole GUI."""
import os, re, subprocess, sys, threading, uuid
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
LOCAL = {"localhost", "127.0.0.1", "::1"}
FILES = {"html": "report.html", "docx": "report.docx", "timeline": "timeline.csv", "findings": "findings.csv", "iocs": "iocs.csv", "json": "results.json"}
RUNS = {}

PAGE = """<!DOCTYPE html><html lang=en><meta charset=utf-8><meta name=viewport content="width=device-width"><title>Universal analysis</title>
<style>body{font:15px/1.5 system-ui,sans-serif;max-width:820px;margin:32px auto;padding:0 16px;background:#f2f4f8;color:#0f172a}label{display:block;margin:14px 0 4px}
input[type=text]{width:100%;box-sizing:border-box;padding:9px;background:#fff;color:#0f172a;border:1px solid #94a3b8;border-radius:4px;font-size:15px}button{padding:10px 18px;margin:18px 8px 0 0;font-size:15px;border:0;border-radius:4px;background:#4f46e5;color:#fff;cursor:pointer}
button:disabled{opacity:.5}pre{background:#fff;border:1px solid #cbd5e1;padding:12px;white-space:pre-wrap;overflow-wrap:anywhere;min-height:60px}a{color:#4338ca;margin-right:14px}.m{color:#475569}</style>
<p><a href="/">&larr; Main tool</a></p><h1>Universal analysis</h1>
<p class=m>Windows, Linux, macOS, ESXi and BSD evidence. Runs only on this computer; no evidence is sent to AI or reputation services.</p>
<form id=f><label for=e>Evidence folder, .zip or .tar.gz (full path)</label><input type=text id=e required>
<label for=c>Case name</label><input type=text id=c><label for=a>Analyst</label><input type=text id=a>
<label><input type=checkbox id=m> Analyse the memory image too (several minutes)</label><button id=go>Start</button><button type=button id=stop disabled>Stop</button></form>
<h2>Progress</h2><pre id=l aria-live=polite>Not started.</pre><p id=d></p>
<script>
const $=i=>document.getElementById(i);let id=null;
$('f').onsubmit=async ev=>{ev.preventDefault();$('d').textContent='';const r=await fetch('/universal/run',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({evidence:$('e').value,case:$('c').value,analyst:$('a').value,memory:$('m').checked})});
const j=await r.json();if(!r.ok){$('l').textContent=j.error;return}id=j.id;$('go').disabled=true;$('stop').disabled=false;poll()};
$('stop').onclick=()=>fetch('/universal/stop/'+id,{method:'POST'});
async function poll(){const j=await(await fetch('/universal/status/'+id)).json();$('l').textContent=j.log||'Working...';if(j.state==='running')return setTimeout(poll,1000);$('go').disabled=false;$('stop').disabled=true;
if(j.state==='done')for(const[k,t]of[['html','Report (HTML)'],['docx','Report (Word)'],['timeline','Timeline CSV'],['findings','Findings CSV'],['iocs','IOCs CSV']]){const a=document.createElement('a');a.href='/universal/file/'+id+'/'+k;a.textContent=t;if(k==='html')a.target='_blank';$('d').append(a)}}
</script></html>"""

def register(app):
    from flask import abort, jsonify, request, send_file

    @app.before_request
    def local_only():
        """The GUI can read files and start programs, so refuse requests that another web site made the browser send."""
        if urlsplit("//" + request.host).hostname not in LOCAL: abort(403)
        o = request.headers.get("Origin")
        if o and urlsplit(o).netloc != request.host: abort(403)
        if not o and request.headers.get("Sec-Fetch-Site", "none") not in ("none", "same-origin") and request.path != "/": abort(403)

    @app.route("/universal")
    def universal_page(): return PAGE

    @app.route("/universal/run", methods=["POST"])
    def universal_run():
        q = request.get_json(silent=True) or {}
        ev = Path(str(q.get("evidence") or "").strip().strip("'\"")).expanduser()
        if not str(q.get("evidence") or "").strip() or not ev.exists(): return jsonify(error="Evidence path not found"), 400
        if any(r["state"] == "running" for r in RUNS.values()): return jsonify(error="An analysis is already running"), 409
        jid = uuid.uuid4().hex; name = re.sub(r"[^\w.-]+", "_", str(q.get("case") or "case"))[:60]
        out = HERE / "cases" / f"{name}_{datetime.now():%Y%m%d_%H%M%S}"
        cmd = [sys.executable, "-u", str(HERE / "ufir.py"), "analyze", str(ev.resolve()), "--report-dir", str(out), "--case=" + str(q.get("case") or ""), "--analyst=" + str(q.get("analyst") or "")] + (["--memory"] if q.get("memory") else [])
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", start_new_session=os.name != "nt")
        r = RUNS[jid] = dict(state="running", log="", out=out, proc=p)
        def follow():
            for l in p.stdout: r["log"] = (r["log"] + l)[-20000:]
            r["state"] = "done" if p.wait() == 0 else "failed"
        threading.Thread(target=follow, daemon=True).start()
        return jsonify(id=jid)

    @app.route("/universal/status/<jid>")
    def universal_status(jid):
        r = RUNS.get(jid) or abort(404); return jsonify(state=r["state"], log=r["log"])

    @app.route("/universal/stop/<jid>", methods=["POST"])
    def universal_stop(jid):
        r = RUNS.get(jid) or abort(404)
        if r["state"] == "running":
            if os.name == "nt": r["proc"].terminate()
            else: os.killpg(r["proc"].pid, 15)        # also stops Volatility
        return jsonify(ok=True)

    @app.route("/universal/file/<jid>/<kind>")
    def universal_file(jid, kind):
        r = RUNS.get(jid) or abort(404); f = r["out"] / (FILES.get(kind) or abort(404))
        if not f.is_file(): abort(404)
        resp = send_file(str(f), as_attachment=kind != "html")
        if kind == "html": resp.headers["Content-Security-Policy"] = "sandbox allow-scripts allow-modals"
        return resp
