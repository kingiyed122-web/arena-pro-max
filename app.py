
import os
import re
import socket
import base64
import ipaddress
from urllib.parse import urlsplit

import requests
from flask import Flask, request, jsonify, render_template_string

app = Flask(__name__)

API_KEY = os.environ.get("VT_API_KEY", "").strip()
VT = "https://www.virustotal.com/api/v3"
TIMEOUT = 25

PAGE = r"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#080b12">
<title>NEXUS SCAN | Cyber Intelligence</title>
<style>
:root{
 --accent:#00e69a;
 --glow:#00e69a20;
 --bg:#080b12;
 --panel:#101722;
 --panel2:#0c121c;
 --border:#202c3a;
 --text:#edf3ff;
 --muted:#8290a4;
}
*{box-sizing:border-box}
body{
 margin:0;background:var(--bg);color:var(--text);
 font-family:Inter,Arial,sans-serif;
 transition:background .3s;
}
body.warning{--accent:#ffbd45;--glow:#ffbd4520}
body.danger{--accent:#ff4c65;--glow:#ff4c6520}
header{
 height:76px;padding:0 6%;display:flex;
 align-items:center;justify-content:space-between;
 border-bottom:1px solid var(--border);
 background:#0b111b;
}
.brand{font-size:22px;font-weight:900;letter-spacing:2px}
.brand span{color:var(--accent)}
.live{font-size:11px;color:var(--muted);letter-spacing:1px}
.dot{
 display:inline-block;width:7px;height:7px;
 border-radius:50%;background:var(--accent);
 margin-right:8px;box-shadow:0 0 12px var(--accent)
}
main{max-width:1180px;margin:55px auto;padding:0 20px}
.hero{text-align:center;margin-bottom:35px}
.hero h1{font-size:36px;margin:0 0 12px;letter-spacing:-1px}
.hero p{color:var(--muted);font-size:14px}
.scanner{
 max-width:850px;margin:auto;padding:22px;
 background:var(--panel);border:1px solid var(--border);
 border-radius:15px;box-shadow:0 20px 70px #0005;
}
.inputrow{display:flex;gap:10px}
input{
 flex:1;min-width:0;padding:17px 18px;
 background:#080e17;border:1px solid #29384a;
 border-radius:9px;color:white;font-size:14px;outline:none;
}
input:focus{border-color:var(--accent)}
button{
 border:0;border-radius:9px;padding:0 27px;
 background:var(--accent);color:#07130e;
 font-size:13px;font-weight:900;cursor:pointer;
 letter-spacing:.5px;
}
button:disabled{opacity:.5;cursor:wait}
#status{
 text-align:center;margin-top:16px;
 color:var(--accent);font-size:11px;letter-spacing:1px;
}
#results{display:none;margin-top:38px}
.reporthead{
 display:flex;justify-content:space-between;
 align-items:center;gap:12px;flex-wrap:wrap;
 margin-bottom:18px;
}
.reporthead h2{font-size:20px;margin:0}
.verdict{
 padding:9px 15px;border-radius:30px;
 border:1px solid var(--accent);color:var(--accent);
 background:var(--glow);font-size:11px;font-weight:bold;
}
.stats{
 display:grid;grid-template-columns:repeat(4,1fr);
 gap:13px;margin-bottom:16px;
}
.stat{
 background:var(--panel);border:1px solid var(--border);
 border-radius:12px;padding:20px;text-align:center;
}
.stat strong{font-size:30px;display:block;margin-bottom:8px}
.stat span{font-size:11px;color:var(--muted)}
.red{color:#ff4c65}.yellow{color:#ffbd45}
.green{color:#00e69a}.gray{color:#8290a4}
.infogrid{
 display:grid;grid-template-columns:repeat(2,minmax(0,1fr));
 gap:14px;
}
.card{
 min-width:0;background:var(--panel);
 border:1px solid var(--border);
 border-radius:13px;padding:20px;
}
.card h3{
 font-size:12px;letter-spacing:1px;
 color:var(--accent);margin:0 0 13px;
}
.item{
 display:flex;justify-content:space-between;
 gap:15px;padding:11px 0;
 border-bottom:1px solid #202c3a;
 font-size:12px;
}
.item:last-child{border:0}
.key{color:var(--muted);min-width:105px}
.val{text-align:right;overflow-wrap:anywhere}
.note{
 color:var(--muted);font-size:11px;
 line-height:1.7;margin-top:20px;
}
footer{
 text-align:center;padding:35px 10px;
 color:#536174;font-size:10px;letter-spacing:1px;
}
@media(max-width:650px){
 header{padding:0 18px}
 .hero h1{font-size:27px}
 main{margin:35px auto}
 .inputrow{flex-direction:column}
 button{height:49px}
 .stats{grid-template-columns:repeat(2,1fr)}
 .infogrid{grid-template-columns:1fr}
 .item{font-size:11px}
}
</style>
</head>
<body>
<header>
 <div class="brand">NEXUS <span>SCAN</span></div>
 <div class="live"><i class="dot"></i>SECURITY SYSTEM ONLINE</div>
</header>

<main>
 <section class="hero">
  <h1>Website Security Scanner</h1>
  <p>URL Threat Detection · Domain Intelligence · Server Analysis</p>
 </section>

 <section class="scanner">
  <div class="inputrow">
   <input id="url" type="url"
   placeholder="Enter website URL (https://example.com)">
   <button id="scan" onclick="startScan()">START SCAN</button>
  </div>
  <div id="status">SYSTEM READY — AWAITING TARGET</div>
 </section>

 <section id="results">
  <div class="reporthead">
   <h2>Security Report</h2>
   <div id="verdict" class="verdict">ANALYSIS COMPLETE</div>
  </div>

  <div class="stats">
   <div class="stat"><strong id="mal" class="red">-</strong><span>Malicious</span></div>
   <div class="stat"><strong id="sus" class="yellow">-</strong><span>Suspicious</span></div>
   <div class="stat"><strong id="har" class="green">-</strong><span>Harmless</span></div>
   <div class="stat"><strong id="und" class="gray">-</strong><span>Undetected</span></div>
  </div>

  <div class="infogrid">
   <div class="card">
    <h3>01 / URL INFORMATION</h3>
    <div id="urlinfo"></div>
   </div>
   <div class="card">
    <h3>02 / DOMAIN INTELLIGENCE</h3>
    <div id="domaininfo"></div>
   </div>
   <div class="card">
    <h3>03 / SERVER & IP INFORMATION</h3>
    <div id="ipinfo"></div>
   </div>
   <div class="card">
    <h3>04 / SECURITY ENGINES</h3>
    <div id="engines"></div>
   </div>
  </div>
  <p class="note">
   Data is provided by VirusTotal and public DNS/network records.
   A clean report does not guarantee absolute safety.
  </p>
 </section>
</main>

<footer>NEXUS SCAN · CYBER INTELLIGENCE PLATFORM</footer>

<script>
const $=id=>document.getElementById(id);

function esc(v){
 return String(v??"Not available").replace(/[&<>"']/g,
 c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}
function rows(obj){
 return Object.entries(obj||{}).map(([k,v])=>
 `<div class="item"><span class="key">${esc(k)}</span><span class="val">${esc(Array.isArray(v)?v.join(", "):v)}</span></div>`
 ).join("");
}
async function startScan(){
 const url=$("url").value.trim();
 if(!url){$("status").textContent="PLEASE ENTER A URL";return}
 $("scan").disabled=true;
 $("results").style.display="none";
 document.body.className="";
 $("status").textContent="SUBMITTING TARGET...";
 try{
  const r=await fetch("/api/scan",{
   method:"POST",
   headers:{"Content-Type":"application/json"},
   body:JSON.stringify({url})
  });
  const d=await r.json();
  if(!r.ok)throw new Error(d.error||"Scan failed");
  $("results").style.display="block";
  $("status").textContent="ANALYZING SECURITY DATA...";
  await poll(d.analysis_id,url);
 }catch(e){
  $("status").textContent="ERROR: "+e.message;
 }
 $("scan").disabled=false;
}
async function poll(id,url){
 for(let i=0;i<24;i++){
  await new Promise(r=>setTimeout(r,3000));
  const r=await fetch("/api/result/"+encodeURIComponent(id)+"?url="+encodeURIComponent(url));
  const d=await r.json();
  if(!r.ok)throw new Error(d.error||"Report error");
  if(d.status==="completed"){
   show(d);
   $("status").textContent="SCAN COMPLETED";
   return;
  }
  $("status").textContent="SCANNING... "+(i+1)+"/24";
 }
 $("status").textContent="SCAN STILL PROCESSING. TRY AGAIN LATER.";
}
function show(d){
 const s=d.stats||{};
 $("mal").textContent=s.malicious??0;
 $("sus").textContent=s.suspicious??0;
 $("har").textContent=s.harmless??0;
 $("und").textContent=s.undetected??0;

 let cls="",label="";
 if((s.malicious||0)>0){
  cls="danger";label="THREATS DETECTED";
 }else if((s.suspicious||0)>0 || (s.harmless||0)===0){
  cls="warning";label="CAUTION / INCONCLUSIVE";
 }else{
  label="NO THREATS DETECTED";
 }
 document.body.className=cls;
 $("verdict").textContent=label;
 $("urlinfo").innerHTML=rows(d.url_info);
 $("domaininfo").innerHTML=rows(d.domain_info);
 $("ipinfo").innerHTML=rows(d.ip_info);
 const engines=d.engines||{};
 $("engines").innerHTML=Object.keys(engines).length?
 rows(Object.fromEntries(Object.entries(engines).map(([k,v])=>[
  k,(v.category||"unknown")+" — "+(v.result||"No result")
 ]))):"<p class='note'>No engine details available.</p>";
}
</script>
</body>
</html>
"""


def api_headers():
    return {"x-apikey": API_KEY, "accept": "application/json"}


def api_get(path):
    r = requests.get(VT + path, headers=api_headers(), timeout=TIMEOUT)
    if r.status_code == 401:
        raise Exception("Invalid VirusTotal API key.")
    if r.status_code == 429:
        raise Exception("VirusTotal request limit reached.")
    r.raise_for_status()
    return r.json().get("data", {})


def normalize_url(value):
    value = (value or "").strip()
    if not value or len(value) > 2048:
        raise ValueError("Invalid URL length.")
    if not re.match(r"^https?://", value, re.I):
        value = "https://" + value
    p = urlsplit(value)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("Enter a valid HTTP or HTTPS URL.")
    if p.username or p.password:
        raise ValueError("URLs containing credentials are not supported.")
    if p.port and p.port not in (80, 443):
        raise ValueError("Custom ports are not supported.")
    return value, p.hostname.lower()


def public_ips(host):
    found = set()
    try:
        for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM):
            ip = item[4][0].split("%")[0]
            if ipaddress.ip_address(ip).is_global:
                found.add(ip)
    except Exception:
        pass
    return sorted(found)


def attrs(obj):
    return obj.get("attributes", {}) if obj else {}


@app.get("/")
def home():
    return render_template_string(PAGE)


@app.post("/api/scan")
def scan():
    if not API_KEY:
        return jsonify(error="VT_API_KEY is missing in Render Environment."), 503
    try:
        body = request.get_json(silent=True) or {}
        url, host = normalize_url(body.get("url"))
        r = requests.post(
            VT + "/urls",
            headers=api_headers(),
            data={"url": url},
            timeout=TIMEOUT
        )
        if r.status_code == 401:
            return jsonify(error="Invalid VirusTotal API key."), 401
        if r.status_code == 429:
            return jsonify(error="VirusTotal request limit reached."), 429
        r.raise_for_status()
        return jsonify(analysis_id=r.json()["data"]["id"])
    except ValueError as e:
        return jsonify(error=str(e)), 400
    except requests.RequestException:
        return jsonify(error="VirusTotal connection failed."), 502
    except Exception as e:
        return jsonify(error=str(e)), 500


@app.get("/api/result/<analysis_id>")
def result(analysis_id):
    if not API_KEY:
        return jsonify(error="VT_API_KEY is missing."), 503
    try:
        url, host = normalize_url(request.args.get("url", ""))
        analysis = attrs(api_get("/analyses/" + analysis_id))
        if analysis.get("status") != "completed":
            return jsonify(status="running")

        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        url_data = attrs(api_get("/urls/" + url_id))

        stats = analysis.get("stats", {})
        url_info = {
            "URL": url,
            "Domain": host,
            "Last Analysis": url_data.get("last_analysis_date", "Not available"),
            "HTTP Response": url_data.get("last_http_response_code", "Not available"),
            "Page Title": url_data.get("title", "Not available"),
            "Times Submitted": url_data.get("times_submitted", "Not available"),
            "Reputation": url_data.get("reputation", "Not available")
        }

        domain_info = {"Domain": host}
        try:
            da = attrs(api_get("/domains/" + host))
            domain_info.update({
                "Registrar": da.get("registrar", "Not available"),
                "Creation Date": da.get("creation_date", "Not available"),
                "Last Update": da.get("last_update_date", "Not available"),
                "Country": da.get("country", "Not available"),
                "Reputation": da.get("reputation", "Not available"),
                "DNS Records": [
                    x.get("value", "") for x in da.get("last_dns_records", [])[:10]
                ]
            })
        except Exception:
            domain_info["Domain Report"] = "Not available"

        ips = public_ips(host)
        ip_info = {
            "Public IP Addresses": ips or "No public IP found",
            "Note": "CDN or proxy services may hide the origin server."
        }
        if ips:
            try:
                ia = attrs(api_get("/ip_addresses/" + ips[0]))
                ip_info.update({
                    "Selected IP": ips[0],
                    "Network Owner": ia.get("as_owner", "Not available"),
                    "ASN": ia.get("asn", "Not available"),
                    "Country": ia.get("country", "Not available"),
                    "Network": ia.get("network", "Not available"),
                    "Reputation": ia.get("reputation", "Not available"),
                    "WHOIS": (ia.get("whois", "") or "")[:1000]
                })
            except Exception:
                ip_info["IP Report"] = "Not available"

        return jsonify(
            status="completed",
            stats={
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0)
            },
            url_info=url_info,
            domain_info=domain_info,
            ip_info=ip_info,
            engines=url_data.get("last_analysis_results", {})
        )
    except ValueError as e:
        return jsonify(error=str(e)), 400
    except Exception as e:
        return jsonify(error=str(e)), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
