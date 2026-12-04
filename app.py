
import os
import re
import time
import base64
import ipaddress
from urllib.parse import urlparse

import requests
from flask import Flask, request, jsonify, render_template_string

app = Flask(__name__)

API_KEY = os.getenv("VT_API_KEY", "").strip()
VT = "https://www.virustotal.com/api/v3"
TIMEOUT = 20

PAGE = r"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>WEB CHECK — Link Intelligence</title>
<style>
:root{
 --bg:#101216;--panel:#181b21;--panel2:#20242c;
 --line:#303640;--text:#e7eaf0;--muted:#929ba9;
 --accent:#65d6a0;--red:#ff646e;--yellow:#f5c66a;
}
*{box-sizing:border-box}
body{
 margin:0;background:var(--bg);color:var(--text);
 font-family:Inter,system-ui,Arial,sans-serif;font-size:14px
}
header{
 height:64px;border-bottom:1px solid var(--line);
 display:flex;align-items:center;justify-content:space-between;
 padding:0 max(4%,calc((100% - 1120px)/2));
 background:#15181d
}
.brand{font-weight:800;letter-spacing:1.4px;font-size:15px}
.brand span{color:var(--accent)}
.online{color:var(--muted);font-size:11px}
.online i{display:inline-block;width:7px;height:7px;border-radius:50%;background:var(--accent);margin-right:7px}
main{width:min(1120px,92%);margin:40px auto}
.heading{margin-bottom:24px}
.heading h1{font-size:25px;margin:0 0 8px}
.heading p{color:var(--muted);margin:0;line-height:1.6}
.search{
 display:flex;gap:10px;background:var(--panel);
 border:1px solid var(--line);padding:9px;border-radius:8px
}
.search input{
 flex:1;min-width:0;background:transparent;border:0;outline:0;
 color:var(--text);padding:12px;font-size:14px
}
.search input::placeholder{color:#737d8b}
button{
 background:var(--accent);color:#10271c;border:0;
 border-radius:6px;padding:0 22px;font-weight:800;cursor:pointer
}
button:disabled{opacity:.55;cursor:wait}
#message{color:var(--muted);margin:18px 0;min-height:18px}
#results{display:none}
.section-title{
 color:var(--muted);font-size:11px;letter-spacing:1px;
 font-weight:700;margin:26px 0 12px;text-transform:uppercase
}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}
.card{
 background:var(--panel);border:1px solid var(--line);
 border-radius:8px;padding:17px;min-width:0
}
.card small{color:var(--muted);font-size:11px}
.card strong{display:block;font-size:25px;margin-top:12px}
.card .green{color:var(--accent)}
.card .red{color:var(--red)}
.card .yellow{color:var(--yellow)}
.card .gray{color:#c2cad5}
.verdict{
 display:flex;align-items:center;justify-content:space-between;
 gap:15px;padding:20px;background:var(--panel);
 border:1px solid var(--line);border-radius:8px
}
.verdict h2{font-size:20px;margin:7px 0 0}
.verdict small{color:var(--muted);font-size:11px}
.pill{font-size:11px;font-weight:800;padding:8px 12px;border-radius:5px}
.safe{color:var(--accent);background:#173629}
.warn{color:var(--yellow);background:#3b301b}
.bad{color:var(--red);background:#3d2024}
.unknown{color:#c2cad5;background:#303640}
.details{display:grid;grid-template-columns:repeat(2,1fr);gap:12px}
.detail{
 background:var(--panel);border:1px solid var(--line);
 border-radius:8px;padding:17px;min-width:0
}
.detail.wide{grid-column:1/-1}
.detail label{display:block;color:var(--muted);font-size:11px;margin-bottom:10px}
.detail div{overflow-wrap:anywhere;line-height:1.6}
footer{
 text-align:center;color:#707987;border-top:1px solid var(--line);
 padding:25px 10px;margin-top:55px;font-size:11px
}
@media(max-width:700px){
 main{margin:28px auto}
 .grid{grid-template-columns:repeat(2,1fr)}
 .search{flex-direction:column}
 .search button{height:46px}
 .details{grid-template-columns:1fr}
 .detail.wide{grid-column:auto}
 .verdict{align-items:flex-start;flex-direction:column}
}
</style>
</head>
<body>
<header>
 <div class="brand">WEB<span>CHECK</span></div>
 <div class="online"><i></i> SCANNER READY</div>
</header>
<main>
 <div class="heading">
  <h1>URL Security Check</h1>
  <p>Analyze a website link and inspect its security reputation.</p>
 </div>

 <form class="search" id="form">
  <input id="url" placeholder="Enter URL (https://example.com)" required>
  <button id="btn">ANALYZE URL</button>
 </form>
 <div id="message">Enter a URL to begin security analysis.</div>

 <div id="results">
  <div class="section-title">Security overview</div>
  <div class="verdict">
   <div><small>FINAL VERDICT</small><h2 id="verdict">—</h2></div>
   <span id="pill" class="pill unknown">WAITING</span>
  </div>

  <div class="section-title">Detection statistics</div>
  <div class="grid">
   <div class="card"><small>Malicious</small><strong class="red" id="mal">0</strong></div>
   <div class="card"><small>Suspicious</small><strong class="yellow" id="sus">0</strong></div>
   <div class="card"><small>Harmless</small><strong class="green" id="safeCount">0</strong></div>
   <div class="card"><small>Undetected</small><strong class="gray" id="und">0</strong></div>
  </div>

  <div class="section-title">Website information</div>
  <div class="details">
   <div class="detail wide"><label>Scanned URL</label><div id="scanned">—</div></div>
   <div class="detail"><label>Domain</label><div id="domain">—</div></div>
   <div class="detail"><label>IP Address</label><div id="ip">—</div></div>
   <div class="detail"><label>Registrar</label><div id="registrar">—</div></div>
   <div class="detail"><label>Domain Reputation</label><div id="rep">—</div></div>
  </div>
  <p style="color:var(--muted);font-size:11px;line-height:1.6">
   No detection does not guarantee that a website is completely safe.
  </p>
 </div>
</main>
<footer>WEB CHECK · URL INTELLIGENCE</footer>

<script>
const form=document.getElementById("form");
const btn=document.getElementById("btn");
const msg=document.getElementById("message");
const results=document.getElementById("results");

function set(id,value){
 document.getElementById(id).textContent=
 value===null||value===undefined||value===""?"Unavailable":value;
}
function wait(ms){return new Promise(resolve=>setTimeout(resolve,ms));}

function display(d){
 results.style.display="block";
 set("mal",d.stats.malicious);
 set("sus",d.stats.suspicious);
 set("safeCount",d.stats.harmless);
 set("und",d.stats.undetected);
 set("scanned",d.url);
 set("domain",d.domain);
 set("ip",d.ip);
 set("registrar",d.registrar);
 set("rep",d.reputation);

 const p=document.getElementById("pill");
 const v=document.getElementById("verdict");
 p.className="pill";
 if(d.stats.malicious>0){
  v.textContent="Malicious activity detected";
  p.textContent="HIGH RISK";p.classList.add("bad");
 }else if(d.stats.suspicious>0){
  v.textContent="Suspicious activity detected";
  p.textContent="CAUTION";p.classList.add("warn");
 }else if(d.stats.harmless>0){
  v.textContent="No threats detected";
  p.textContent="LOW RISK";p.classList.add("safe");
 }else{
  v.textContent="No clear verdict";
  p.textContent="INCONCLUSIVE";p.classList.add("unknown");
 }
}

form.addEventListener("submit",async e=>{
 e.preventDefault();
 btn.disabled=true;results.style.display="none";
 try{
  msg.textContent="Submitting URL...";
  const start=await fetch("/api/scan",{
   method:"POST",headers:{"Content-Type":"application/json"},
   body:JSON.stringify({url:document.getElementById("url").value})
  });
  const s=await start.json();
  if(!start.ok)throw Error(s.error||"Could not start scan");

  let done=false;
  for(let i=0;i<60;i++){
   msg.textContent="Analyzing URL with security engines...";
   await wait(2500);
   const r=await fetch("/api/result/"+encodeURIComponent(s.analysis_id));
   const d=await r.json();
   if(!r.ok)throw Error(d.error||"Could not retrieve result");
   if(d.status==="completed"){
    display(d);msg.textContent="Analysis completed.";done=true;break;
   }
  }
  if(!done)throw Error("Analysis timeout. Please try again.");
 }catch(err){
  msg.textContent=err.message;
 }finally{btn.disabled=false;}
});
</script>
</body>
</html>
"""


def api(method, endpoint, **kwargs):
    if not API_KEY:
        raise RuntimeError("Missing VT_API_KEY in Render Environment.")

    headers = kwargs.pop("headers", {})
    headers["x-apikey"] = API_KEY
    r = requests.request(
        method, VT + endpoint,
        headers=headers, timeout=TIMEOUT, **kwargs
    )

    if r.status_code == 429:
        raise RuntimeError("VirusTotal rate limit reached. Try again later.")
    if r.status_code == 401:
        raise RuntimeError("VirusTotal API key is invalid.")
    if not r.ok:
        raise RuntimeError("VirusTotal returned an error: " + str(r.status_code))
    return r.json()


def clean_url(value):
    if not isinstance(value, str) or len(value) > 2048:
        raise ValueError("Enter a valid URL.")

    value = value.strip()
    if not re.match(r"^https?://", value, re.I):
        value = "https://" + value

    p = urlparse(value)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("Only valid HTTP and HTTPS URLs are supported.")
    if p.username or p.password:
        raise ValueError("URLs containing credentials are not supported.")

    host = p.hostname.lower().rstrip(".")
    if host == "localhost" or host.endswith((".local", ".localhost")):
        raise ValueError("Local addresses cannot be scanned.")

    try:
        address = ipaddress.ip_address(host)
        if not address.is_global:
            raise ValueError("Private IP addresses cannot be scanned.")
    except ValueError as exc:
        if "Private IP" in str(exc):
            raise

    return value, host


def domain_info(host):
    try:
        obj = api("GET", "/domains/" + host)["data"]["attributes"]
        ip = None
        for record in obj.get("last_dns_records", []):
            if record.get("type") == "A":
                candidate = record.get("value")
                try:
                    if ipaddress.ip_address(candidate).is_global:
                        ip = candidate
                        break
                except ValueError:
                    pass
        return {
            "ip": ip,
            "registrar": obj.get("registrar"),
            "reputation": obj.get("reputation")
        }
    except Exception:
        return {"ip": None, "registrar": None, "reputation": None}


@app.get("/")
def index():
    return render_template_string(PAGE)


@app.post("/api/scan")
def scan():
    try:
        body = request.get_json(silent=True) or {}
        url, host = clean_url(body.get("url", ""))
        result = api("POST", "/urls", data={"url": url})
        return jsonify({"analysis_id": result["data"]["id"]})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except RuntimeError as e:
        return jsonify({"error": str(e)}), 503
    except requests.RequestException:
        return jsonify({"error": "Connection to VirusTotal failed."}), 502
    except Exception:
        app.logger.exception("Scan submission error")
        return jsonify({"error": "Unexpected scan error."}), 500


@app.get("/api/result/<path:analysis_id>")
def result(analysis_id):
    try:
        analysis = api("GET", "/analyses/" + analysis_id)["data"]
        attrs = analysis.get("attributes", {})
        if attrs.get("status") != "completed":
            return jsonify({"status": "processing"})

        stats = attrs.get("stats", {})
        stats = {
            key: int(stats.get(key, 0))
            for key in ("malicious", "suspicious", "harmless", "undetected")
        }

        url_id = analysis.get("meta", {}).get("url_info", {}).get("id")
        if not url_id:
            raise RuntimeError("URL details are unavailable.")

        info = api("GET", "/urls/" + url_id)["data"]
        details = info.get("attributes", {})
        url = details.get("url")
        domain = urlparse(url or "").hostname

        extra = domain_info(domain) if domain else {}

        return jsonify({
            "status": "completed",
            "stats": stats,
            "url": url,
            "domain": domain,
            "ip": extra["ip"],
            "registrar": extra["registrar"],
            "reputation": extra["reputation"]
        })
    except RuntimeError as e:
        return jsonify({"error": str(e)}), 503
    except requests.RequestException:
        return jsonify({"error": "Could not retrieve the scan result."}), 502
    except Exception:
        app.logger.exception("Result error")
        return jsonify({"error": "Unexpected result error."}), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")))
