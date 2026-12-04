
import os
import re
import time
import base64
import ipaddress
from urllib.parse import urlparse

import requests
from flask import Flask, request, jsonify, render_template_string

app = Flask(__name__)

VT_API_KEY = os.environ.get("VT_API_KEY", "").strip()
VT_BASE = "https://www.virustotal.com/api/v3"
HEADERS = {"x-apikey": VT_API_KEY}


PAGE = r"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ZERO TRACE — URL Scanner</title>
<style>
:root {
  --bg:#070b0a; --panel:#0d1512; --line:#1b3026;
  --green:#00ff88; --muted:#789084; --text:#e2f5e9;
  --red:#ff5268; --yellow:#ffc857;
}
*{box-sizing:border-box}
body{
  margin:0;background:var(--bg);color:var(--text);
  font-family:Arial,sans-serif;min-height:100vh;
  overflow-x:hidden;
}
#matrix{
  position:fixed;inset:0;width:100%;height:100%;
  opacity:.12;z-index:-1;
}
.wrap{width:min(1050px,92%);margin:45px auto}
header{text-align:center;margin-bottom:38px}
.logo{
  color:var(--green);font-size:13px;letter-spacing:6px;
  font-weight:bold;text-shadow:0 0 15px #00ff8870
}
h1{font-size:clamp(30px,7vw,54px);margin:15px 0 8px}
h1 span{color:var(--green)}
.sub{color:var(--muted);font-size:13px;letter-spacing:2px}
.scanbox{
  background:#0b120fdd;border:1px solid var(--line);
  padding:22px;border-radius:12px;
  box-shadow:0 0 35px #00ff880b;
}
.inputrow{display:flex;gap:10px}
input{
  flex:1;min-width:0;background:#050a08;color:white;
  border:1px solid #244333;border-radius:7px;
  padding:17px;font-size:15px;outline:none;
}
input:focus{border-color:var(--green)}
button{
  background:var(--green);color:#031109;border:0;
  padding:0 25px;border-radius:7px;font-weight:900;
  letter-spacing:1px;cursor:pointer;
}
button:disabled{opacity:.5;cursor:wait}
.status{
  margin-top:17px;color:var(--muted);font-size:13px;
  min-height:18px
}
.loader{
  height:3px;background:#17271f;margin-top:14px;
  overflow:hidden;display:none
}
.loader.active{display:block}
.loader:after{
  content:"";display:block;height:100%;width:35%;
  background:var(--green);animation:load 1s infinite ease-in-out
}
@keyframes load{from{transform:translateX(-110%)}
to{transform:translateX(310%)}}
.section-title{
  color:var(--green);font-size:12px;
  letter-spacing:3px;margin:28px 0 12px
}
.grid{
  display:grid;grid-template-columns:repeat(2,minmax(0,1fr));
  gap:12px
}
.card{
  background:var(--panel);border:1px solid var(--line);
  padding:17px;border-radius:9px;min-width:0
}
.card h3{
  color:var(--muted);font-size:11px;
  letter-spacing:2px;margin:0 0 13px
}
.value{font-size:14px;overflow-wrap:anywhere;line-height:1.6}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:10px}
.stat{
  background:var(--panel);border:1px solid var(--line);
  padding:17px 8px;text-align:center;border-radius:9px
}
.stat strong{display:block;font-size:27px;margin-bottom:7px}
.stat small{color:var(--muted);font-size:10px;letter-spacing:1px}
.green{color:var(--green)} .red{color:var(--red)}
.yellow{color:var(--yellow)}
.hidden{display:none}
footer{text-align:center;color:#52665b;font-size:11px;margin:35px 0}
@media(max-width:600px){
 .inputrow{flex-direction:column}
 button{padding:16px}
 .grid{grid-template-columns:1fr}
 .stats{grid-template-columns:repeat(2,1fr)}
 .wrap{margin:28px auto}
}
</style>
</head>
<body>
<canvas id="matrix"></canvas>
<div class="wrap">
<header>
  <div class="logo">ZERO TRACE / SECURITY LAB</div>
  <h1>URL <span>SCANNER</span></h1>
  <div class="sub">LINK ANALYSIS • THREAT INTELLIGENCE</div>
</header>

<div class="scanbox">
  <div class="inputrow">
    <input id="url" type="text" placeholder="https://example.com"
      autocomplete="url" spellcheck="false">
    <button id="scanBtn" onclick="startScan()">START SCAN</button>
  </div>
  <div class="status" id="status">SYSTEM READY — ENTER A URL TO BEGIN</div>
  <div class="loader" id="loader"></div>
</div>

<div id="results" class="hidden">
  <div class="section-title">THREAT ANALYSIS</div>
  <div class="stats">
    <div class="stat"><strong class="red" id="malicious">—</strong><small>MALICIOUS</small></div>
    <div class="stat"><strong class="yellow" id="suspicious">—</strong><small>SUSPICIOUS</small></div>
    <div class="stat"><strong class="green" id="harmless">—</strong><small>HARMLESS</small></div>
    <div class="stat"><strong id="undetected">—</strong><small>UNDETECTED</small></div>
  </div>

  <div class="section-title">TARGET INFORMATION</div>
  <div class="grid">
    <div class="card"><h3>SUBMITTED URL</h3><div class="value" id="target">—</div></div>
    <div class="card"><h3>DOMAIN</h3><div class="value" id="domain">—</div></div>
    <div class="card"><h3>IP ADDRESS</h3><div class="value" id="ip">—</div></div>
    <div class="card"><h3>REGISTRAR</h3><div class="value" id="registrar">—</div></div>
    <div class="card"><h3>HTTP STATUS</h3><div class="value" id="http">—</div></div>
    <div class="card"><h3>SERVER</h3><div class="value" id="server">—</div></div>
    <div class="card"><h3>CONTENT TYPE</h3><div class="value" id="content">—</div></div>
    <div class="card"><h3>DOMAIN REPUTATION</h3><div class="value" id="reputation">—</div></div>
    <div class="card"><h3>DNS RECORDS</h3><div class="value" id="dns">—</div></div>
    <div class="card"><h3>SCAN STATUS</h3><div class="value green" id="scanStatus">Completed</div></div>
  </div>
</div>
<footer>ZERO TRACE • PASSIVE URL ANALYSIS • POWERED BY VIRUSTOTAL</footer>
</div>

<script>
// Animated background
const canvas = document.getElementById("matrix");
const ctx = canvas.getContext("2d");
let drops = [];
function resizeMatrix(){
  canvas.width = window.innerWidth;
  canvas.height = window.innerHeight;
  drops = Array(Math.ceil(canvas.width / 17)).fill(1);
}
resizeMatrix();
window.addEventListener("resize", resizeMatrix);
setInterval(() => {
  ctx.fillStyle = "rgba(7,11,10,0.08)";
  ctx.fillRect(0,0,canvas.width,canvas.height);
  ctx.fillStyle = "#00ff88";
  ctx.font = "14px monospace";
  drops.forEach((y,i) => {
    ctx.fillText(Math.random() > .5 ? "1" : "0", i*17, y*17);
    if(y*17 > canvas.height && Math.random() > .975) drops[i] = 0;
    drops[i]++;
  });
}, 55);

const $ = id => document.getElementById(id);
function show(id,value){
  $(id).textContent = value === null || value === undefined || value === ""
    ? "Unavailable" : String(value);
}
function setBusy(busy,message){
  $("scanBtn").disabled = busy;
  $("loader").classList.toggle("active",busy);
  $("status").textContent = message;
}
async function api(url,options){
  const response = await fetch(url,options);
  const data = await response.json().catch(() => ({}));
  if(!response.ok) throw new Error(data.error || "Request failed");
  return data;
}
async function startScan(){
  const raw = $("url").value.trim();
  if(!raw){ setBusy(false,"Please enter a URL."); return; }
  $("results").classList.add("hidden");
  setBusy(true,"SUBMITTING URL TO VIRUSTOTAL...");
  try{
    const submitted = await api("/api/scan",{
      method:"POST",
      headers:{"Content-Type":"application/json"},
      body:JSON.stringify({url:raw})
    });
    const analysisId = submitted.analysis_id;
    const urlId = submitted.url_id;
    if(!analysisId || !urlId) throw new Error("Missing scan reference.");

    let result = null;
    for(let i=0;i<35;i++){
      setBusy(true,"ANALYZING TARGET... "+(i+1)+"/35");
      await new Promise(resolve => setTimeout(resolve,2000));

      // url_id is included here automatically — no manual JavaScript fix needed.
      result = await api(
        "/api/result/"+encodeURIComponent(analysisId)+
        "?url_id="+encodeURIComponent(urlId)
      );
      if(result.status === "completed") break;
    }
    if(!result || result.status !== "completed"){
      throw new Error("Analysis is taking too long. Try again later.");
    }
    displayResults(result);
    $("results").classList.remove("hidden");
    setBusy(false,"SCAN COMPLETE — RESULTS LOADED");
  }catch(error){
    setBusy(false,"ERROR: "+error.message);
  }
}
function displayResults(data){
  const stats = data.stats || {};
  show("malicious",stats.malicious ?? 0);
  show("suspicious",stats.suspicious ?? 0);
  show("harmless",stats.harmless ?? 0);
  show("undetected",stats.undetected ?? 0);
  const info = data.info || {};
  show("target",info.url);
  show("domain",info.domain);
  show("ip",info.ip);
  show("registrar",info.registrar);
  show("http",info.http_status);
  show("server",info.server);
  show("content",info.content_type);
  show("reputation",info.reputation);
  show("dns",info.dns);
}
$("url").addEventListener("keydown",e=>{
  if(e.key==="Enter") startScan();
});
</script>
</body>
</html>
"""


def validate_url(value):
    if not isinstance(value, str):
        raise ValueError("Enter a valid URL.")
    value = value.strip()
    if not value or len(value) > 2048:
        raise ValueError("URL is empty or too long.")
    if not re.match(r"^https?://", value, re.I):
        value = "https://" + value

    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Only valid HTTP or HTTPS URLs are supported.")

    host = parsed.hostname
    if any(char in host for char in ("\n", "\r", " ")):
        raise ValueError("Invalid hostname.")

    try:
        address = ipaddress.ip_address(host)
        if not address.is_global:
            raise ValueError("Private or local addresses are not allowed.")
    except ValueError as exc:
        if "not allowed" in str(exc):
            raise

    return value, host


def vt_request(method, endpoint, **kwargs):
    if not VT_API_KEY:
        raise RuntimeError("VT_API_KEY is missing in Render Environment.")
    response = requests.request(
        method, VT_BASE + endpoint,
        headers=HEADERS, timeout=25, **kwargs
    )
    if response.status_code == 429:
        raise RuntimeError("VirusTotal rate limit reached. Wait and try again.")
    if response.status_code == 401:
        raise RuntimeError("VirusTotal API key is invalid.")
    if not response.ok:
        try:
            detail = response.json().get("error", {}).get("message", "")
        except Exception:
            detail = ""
        raise RuntimeError(detail or "VirusTotal request failed.")
    return response.json()


def make_url_id(url):
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def get_header(headers, wanted):
    if isinstance(headers, dict):
        for key, value in headers.items():
            if key.lower() == wanted.lower():
                return value
    elif isinstance(headers, list):
        for item in headers:
            if isinstance(item, dict) and str(item.get("name", "")).lower() == wanted.lower():
                return item.get("value")
    return None


@app.get("/")
def home():
    return render_template_string(PAGE)


@app.post("/api/scan")
def scan():
    try:
        body = request.get_json(silent=True) or {}
        url, host = validate_url(body.get("url"))
        result = vt_request("POST", "/urls", data={"url": url})
        analysis_id = result.get("data", {}).get("id")
        if not analysis_id:
            return jsonify(error="VirusTotal did not return an analysis ID."), 502
        return jsonify(
            analysis_id=analysis_id,
            url_id=make_url_id(url),
            submitted_url=url
        )
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    except RuntimeError as exc:
        return jsonify(error=str(exc)), 502
    except requests.RequestException:
        return jsonify(error="Could not connect to VirusTotal. Try again."), 502


@app.get("/api/result/<analysis_id>")
def result(analysis_id):
    try:
        url_id = request.args.get("url_id", "")
        if not url_id or not re.fullmatch(r"[A-Za-z0-9_-]+", url_id):
            return jsonify(error="Invalid URL reference. Start a new scan."), 400

        analysis = vt_request("GET", "/analyses/" + analysis_id)
        analysis_data = analysis.get("data", {}).get("attributes", {})
        status = analysis_data.get("status")

        if status != "completed":
            return jsonify(status=status or "queued")

        url_data = vt_request("GET", "/urls/" + url_id)
        attributes = url_data.get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats") or {}

        domain = attributes.get("domain") or ""
        domain_info = {}
        if domain:
            try:
                domain_result = vt_request("GET", "/domains/" + domain)
                domain_info = domain_result.get("data", {}).get("attributes", {})
            except Exception:
                domain_info = {}

        headers = attributes.get("last_http_response_headers") or {}
        dns_records = domain_info.get("last_dns_records") or []
        dns_lines = []
        for record in dns_records[:12]:
            if isinstance(record, dict):
                kind = record.get("type", "DNS")
                value = record.get("value") or record.get("ip_address") or ""
                if value:
                    dns_lines.append(str(kind) + ": " + str(value))

        ip_values = []
        for record in dns_records:
            if isinstance(record, dict):
                value = record.get("value") or record.get("ip_address")
                if value and record.get("type") in ("A", "AAAA"):
                    ip_values.append(str(value))

        info = {
            "url": attributes.get("url"),
            "domain": domain,
            "ip": ", ".join(dict.fromkeys(ip_values)) or None,
            "registrar": domain_info.get("registrar"),
            "http_status": attributes.get("last_http_response_code"),
            "server": get_header(headers, "server"),
            "content_type": get_header(headers, "content-type"),
            "reputation": domain_info.get("reputation"),
            "dns": "\n".join(dns_lines) if dns_lines else None
        }

        return jsonify(
            status="completed",
            stats={
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0)
            },
            info=info
        )
    except RuntimeError as exc:
        return jsonify(error=str(exc)), 502
    except requests.RequestException:
        return jsonify(error="Could not retrieve scan results. Try again."), 502
    except Exception:
        app.logger.exception("Unexpected scan result error")
        return jsonify(error="Unexpected server error. Check Render logs."), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
