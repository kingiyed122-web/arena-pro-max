
import os
import re
import time
import ipaddress
from urllib.parse import urlparse

import requests
from flask import Flask, request, jsonify, render_template_string

app = Flask(__name__)

VT_API_KEY = os.getenv("VT_API_KEY", "").strip()
VT_BASE = "https://www.virustotal.com/api/v3"
VT_TIMEOUT = 20

HTML = r"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>LINKCHECK — URL Scanner</title>
<style>
:root {
  color-scheme: dark;
  --bg: #080d0c;
  --panel: #101917;
  --panel2: #0c1412;
  --line: #1d302b;
  --green: #43f5a1;
  --muted: #81958d;
  --text: #e9f5ef;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  min-height: 100vh;
  background:
    radial-gradient(ellipse at 50% -15%, #123b2a 0%, transparent 48%),
    var(--bg);
  color: var(--text);
  font-family: Inter, system-ui, Arial, sans-serif;
}
.wrap { width: min(920px, 92%); margin: auto; padding: 34px 0 50px; }
.top {
  display: flex; align-items: center; justify-content: space-between;
  margin-bottom: 65px;
}
.brand { display: flex; align-items: center; gap: 11px; font-weight: 800; letter-spacing: 1.5px; }
.logo {
  width: 35px; height: 35px; border: 1px solid #287c55;
  border-radius: 10px; display: grid; place-items: center;
  color: var(--green); box-shadow: 0 0 20px #27d98020;
}
.status { color: var(--muted); font-size: 12px; }
.status i {
  display: inline-block; width: 7px; height: 7px; border-radius: 50%;
  background: var(--green); margin-right: 7px; box-shadow: 0 0 9px var(--green);
}
.hero { text-align: center; margin-bottom: 30px; }
.tag {
  display: inline-block; border: 1px solid #24523e; color: var(--green);
  background: #10251b; border-radius: 30px; padding: 7px 13px;
  font-size: 11px; letter-spacing: 1.5px; font-weight: 700;
}
h1 { font-size: clamp(34px, 7vw, 56px); margin: 17px 0 10px; letter-spacing: -2px; }
h1 span { color: var(--green); }
.subtitle { color: var(--muted); font-size: 14px; line-height: 1.7; }
.scan-box {
  margin: 30px auto 0; max-width: 760px; padding: 9px;
  display: flex; gap: 9px; background: #101a17;
  border: 1px solid #294239; border-radius: 15px;
  box-shadow: 0 15px 60px #0008, 0 0 35px #31dc8510;
}
.scan-box input {
  min-width: 0; flex: 1; background: transparent; border: 0; outline: 0;
  color: white; padding: 14px; font-size: 14px;
}
.scan-box input::placeholder { color: #63766e; }
button {
  border: 0; border-radius: 10px; padding: 0 23px;
  background: var(--green); color: #062015; font-weight: 800;
  cursor: pointer; font-size: 13px; transition: .2s;
}
button:hover { filter: brightness(1.08); transform: translateY(-1px); }
button:disabled { opacity: .55; cursor: wait; transform: none; }
.note { margin-top: 13px; color: #71857c; font-size: 11px; }
#message { text-align: center; color: var(--muted); margin: 22px 0; font-size: 13px; min-height: 20px; }
.loader {
  display: inline-block; width: 13px; height: 13px; border: 2px solid #315444;
  border-top-color: var(--green); border-radius: 50%;
  animation: spin .8s linear infinite; vertical-align: -2px; margin-right: 8px;
}
@keyframes spin { to { transform: rotate(360deg); } }
#results { display: none; margin-top: 28px; }
.verdict {
  background: var(--panel); border: 1px solid var(--line);
  border-radius: 16px; padding: 23px; display: flex;
  align-items: center; justify-content: space-between; gap: 15px;
  margin-bottom: 13px;
}
.verdict small, .label { color: var(--muted); font-size: 11px; letter-spacing: 1px; text-transform: uppercase; }
.verdict h2 { margin: 8px 0 0; font-size: 25px; }
.pill {
  padding: 8px 13px; border-radius: 30px; font-size: 11px;
  font-weight: 800; letter-spacing: .7px; white-space: nowrap;
}
.safe { color: #43f5a1; background: #123525; border: 1px solid #286344; }
.suspicious { color: #ffd36a; background: #392d13; border: 1px solid #735b24; }
.danger { color: #ff7777; background: #3b191b; border: 1px solid #783235; }
.neutral { color: #b4c3bc; background: #202b27; border: 1px solid #3a4942; }
.stats {
  display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 13px;
}
.stat, .info {
  background: var(--panel); border: 1px solid var(--line);
  border-radius: 13px; padding: 17px;
}
.stat strong { display: block; font-size: 27px; margin-bottom: 6px; }
.stat span { color: var(--muted); font-size: 11px; }
.stat.red strong { color: #ff7777; }
.stat.yellow strong { color: #ffd36a; }
.stat.green strong { color: var(--green); }
.stat.gray strong { color: #aabbb2; }
.info-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
.info { min-width: 0; }
.info .value {
  margin-top: 9px; font-size: 13px; overflow-wrap: anywhere; line-height: 1.6;
}
.info.wide { grid-column: 1 / -1; }
.footer {
  text-align: center; color: #61736b; font-size: 11px; margin-top: 45px;
}
@media(max-width: 600px) {
  .wrap { padding-top: 23px; }
  .top { margin-bottom: 48px; }
  .scan-box { flex-direction: column; }
  .scan-box input { padding: 14px 11px; }
  .scan-box button { min-height: 47px; }
  .stats { grid-template-columns: repeat(2, 1fr); }
  .verdict { align-items: flex-start; flex-direction: column; }
  .info-grid { grid-template-columns: 1fr; }
  .info.wide { grid-column: auto; }
}
</style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <div class="brand"><div class="logo">↗</div> LINKCHECK</div>
    <div class="status"><i></i> SCANNER ONLINE</div>
  </header>

  <main>
    <section class="hero">
      <div class="tag">URL SECURITY ANALYSIS</div>
      <h1>Check before <span>you click.</span></h1>
      <div class="subtitle">Analyze a link for malicious activity and security threats.</div>

      <form class="scan-box" id="scanForm">
        <input id="urlInput" type="text" placeholder="https://example.com" autocomplete="url" required>
        <button id="scanBtn" type="submit">START SCAN ↗</button>
      </form>
      <div class="note">Powered by VirusTotal threat intelligence</div>
    </section>

    <div id="message"></div>

    <section id="results">
      <div class="verdict">
        <div>
          <small>SCAN VERDICT</small>
          <h2 id="verdictText">Analyzing</h2>
        </div>
        <div id="verdictPill" class="pill neutral">RESULT</div>
      </div>

      <div class="stats">
        <div class="stat red"><strong id="malicious">0</strong><span>Malicious</span></div>
        <div class="stat yellow"><strong id="suspicious">0</strong><span>Suspicious</span></div>
        <div class="stat green"><strong id="harmless">0</strong><span>Harmless</span></div>
        <div class="stat gray"><strong id="undetected">0</strong><span>Undetected</span></div>
      </div>

      <div class="info-grid">
        <div class="info wide">
          <div class="label">Scanned URL</div>
          <div class="value" id="resultUrl">—</div>
        </div>
        <div class="info">
          <div class="label">Domain</div>
          <div class="value" id="domain">—</div>
        </div>
        <div class="info">
          <div class="label">IP Address</div>
          <div class="value" id="ip">—</div>
        </div>
        <div class="info">
          <div class="label">Registrar</div>
          <div class="value" id="registrar">—</div>
        </div>
        <div class="info">
          <div class="label">Domain Reputation</div>
          <div class="value" id="reputation">—</div>
        </div>
      </div>
      <div class="note">A clean result does not guarantee that a link is completely safe.</div>
    </section>
  </main>
  <footer class="footer">LINKCHECK · REAL-TIME URL THREAT ANALYSIS</footer>
</div>

<script>
const form = document.getElementById("scanForm");
const input = document.getElementById("urlInput");
const button = document.getElementById("scanBtn");
const message = document.getElementById("message");
const results = document.getElementById("results");

function showMessage(text, loading=false) {
  message.innerHTML = loading ? '<span class="loader"></span>' + text : text;
}

function setText(id, value) {
  document.getElementById(id).textContent =
    value === null || value === undefined || value === "" ? "Unavailable" : value;
}

function showResult(data) {
  results.style.display = "block";
  setText("malicious", data.stats.malicious ?? 0);
  setText("suspicious", data.stats.suspicious ?? 0);
  setText("harmless", data.stats.harmless ?? 0);
  setText("undetected", data.stats.undetected ?? 0);
  setText("resultUrl", data.url);
  setText("domain", data.domain);
  setText("ip", data.ip);
  setText("registrar", data.registrar);
  setText("reputation", data.reputation);

  const pill = document.getElementById("verdictPill");
  const title = document.getElementById("verdictText");
  pill.className = "pill";

  if (data.stats.malicious > 0) {
    title.textContent = "Malicious activity detected";
    pill.textContent = "HIGH RISK";
    pill.classList.add("danger");
  } else if (data.stats.suspicious > 0) {
    title.textContent = "Suspicious activity detected";
    pill.textContent = "CAUTION";
    pill.classList.add("suspicious");
  } else if (data.stats.harmless > 0) {
    title.textContent = "No threats detected";
    pill.textContent = "LOW RISK";
    pill.classList.add("safe");
  } else {
    title.textContent = "No clear verdict";
    pill.textContent = "INCONCLUSIVE";
    pill.classList.add("neutral");
  }
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const url = input.value.trim();
  if (!url) return;

  button.disabled = true;
  results.style.display = "none";
  showMessage("Submitting URL for security analysis...", true);

  try {
    const start = await fetch("/api/scan", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({url})
    });
    const startData = await start.json();
    if (!start.ok) throw new Error(startData.error || "Could not start scan.");

    const analysisId = startData.analysis_id;
    showMessage("Analyzing link with security engines...", true);

    let completed = false;
    for (let i = 0; i < 60; i++) {
      await new Promise(resolve => setTimeout(resolve, 2500));
      const response = await fetch("/api/result/" + encodeURIComponent(analysisId));
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "Scan failed.");

      if (data.status === "completed") {
        showResult(data);
        showMessage("Analysis completed.");
        completed = true;
        break;
      }
      if (data.status === "failed") throw new Error(data.error || "Analysis failed.");
    }
    if (!completed) throw new Error("The scan is taking too long. Please try again later.");
  } catch (error) {
    showMessage(error.message);
  } finally {
    button.disabled = false;
  }
});
</script>
</body>
</html>
"""


def vt_request(method, endpoint, **kwargs):
    if not VT_API_KEY:
        raise RuntimeError("Scanner is not configured. Add VT_API_KEY in Render Environment.")

    headers = kwargs.pop("headers", {})
    headers["x-apikey"] = VT_API_KEY
    response = requests.request(
        method,
        VT_BASE + endpoint,
        headers=headers,
        timeout=VT_TIMEOUT,
        **kwargs
    )

    if response.status_code == 429:
        raise RuntimeError("VirusTotal rate limit reached. Please wait and try again.")
    if response.status_code == 401:
        raise RuntimeError("VirusTotal rejected the API key. Check the Render environment setting.")
    if not response.ok:
        try:
            detail = response.json().get("error", {}).get("message", "")
        except Exception:
            detail = ""
        raise RuntimeError(detail or f"VirusTotal error ({response.status_code}).")

    return response.json()


def validate_url(raw_url):
    if not isinstance(raw_url, str) or len(raw_url) > 2048:
        raise ValueError("Enter a valid URL.")

    raw_url = raw_url.strip()
    if not re.match(r"^https?://", raw_url, re.IGNORECASE):
        raw_url = "https://" + raw_url

    parsed = urlparse(raw_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Enter a valid HTTP or HTTPS URL.")

    if parsed.username or parsed.password:
        raise ValueError("URLs containing usernames or passwords are not supported.")

    host = parsed.hostname.rstrip(".").lower()
    if host == "localhost" or host.endswith(".localhost") or host.endswith(".local"):
        raise ValueError("Local network addresses cannot be scanned.")

    try:
        ip = ipaddress.ip_address(host)
        if not ip.is_global:
            raise ValueError("Private or local IP addresses cannot be scanned.")
    except ValueError as exc:
        if str(exc) == "Private or local IP addresses cannot be scanned.":
            raise
        # A non-IP hostname is acceptable.

    return raw_url, host


def get_domain_data(domain):
    try:
        data = vt_request("GET", "/domains/" + domain)["data"]["attributes"]
        dns_records = data.get("last_dns_records", [])
        ips = []
        for record in dns_records:
            if record.get("type") == "A" and record.get("value"):
                try:
                    address = ipaddress.ip_address(record["value"])
                    if address.is_global:
                        ips.append(str(address))
                except ValueError:
                    pass

        return {
            "ip": ips[0] if ips else None,
            "registrar": data.get("registrar"),
            "reputation": data.get("reputation"),
        }
    except Exception:
        return {"ip": None, "registrar": None, "reputation": None}


@app.get("/")
def home():
    return render_template_string(HTML)


@app.post("/api/scan")
def start_scan():
    try:
        body = request.get_json(silent=True) or {}
        url, domain = validate_url(body.get("url", ""))

        result = vt_request("POST", "/urls", data={"url": url})
        analysis_id = result["data"]["id"]

        return jsonify({
            "analysis_id": analysis_id,
            "domain": domain
        })
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except RuntimeError as exc:
        return jsonify({"error": str(exc)}), 503
    except requests.RequestException:
        return jsonify({"error": "Could not connect to the scanning service. Try again."}), 502
    except Exception:
        app.logger.exception("Scan submission failed")
        return jsonify({"error": "Unexpected error while starting the scan."}), 500


@app.get("/api/result/<path:analysis_id>")
def scan_result(analysis_id):
    try:
        analysis = vt_request("GET", "/analyses/" + analysis_id)["data"]
        attributes = analysis.get("attributes", {})

        if attributes.get("status") != "completed":
            return jsonify({"status": "processing"})

        stats = attributes.get("stats") or {}
        stats = {
            "malicious": int(stats.get("malicious", 0)),
            "suspicious": int(stats.get("suspicious", 0)),
            "harmless": int(stats.get("harmless", 0)),
            "undetected": int(stats.get("undetected", 0)),
        }

        url_id = analysis.get("meta", {}).get("url_info", {}).get("id")
        if not url_id:
            return jsonify({"error": "The scan completed, but URL details were unavailable."}), 502

        url_data = vt_request("GET", "/urls/" + url_id)["data"]
        url_attributes = url_data.get("attributes", {})
        domain = url_attributes.get("last_final_url")
        original_url = url_attributes.get("url")

        if domain:
            parsed = urlparse(domain)
            domain = parsed.hostname
        else:
            domain = urlparse(original_url or "").hostname

        domain_info = get_domain_data(domain) if domain else {}

        return jsonify({
            "status": "completed",
            "stats": stats,
            "url": original_url,
            "domain": domain,
            "ip": domain_info.get("ip"),
            "registrar": domain_info.get("registrar"),
            "reputation": domain_info.get("reputation"),
        })

    except RuntimeError as exc:
        return jsonify({"error": str(exc)}), 503
    except requests.RequestException:
        return jsonify({"error": "Could not retrieve the scan result. Try again."}), 502
    except Exception:
        app.logger.exception("Could not retrieve scan result")
        return jsonify({"error": "Could not retrieve the scan result."}), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")))
