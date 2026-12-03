from flask import Flask, Response, request, render_template_string
import os
import time

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  # max upload per request: 2 MB

# Reusable test data: generated once when the app starts, not on every request.
TEST_DATA = os.urandom(3 * 1024 * 1024)  # 3 MB per download request

HTML = r"""
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="theme-color" content="#090a10">
  <title>ARENA PRO • Network Speed Test</title>
  <style>
    *{box-sizing:border-box}
    body{margin:0;min-height:100vh;padding:22px 14px;display:flex;justify-content:center;align-items:center;
      background:radial-gradient(circle at 50% 5%,#32101d 0%,#110910 38%,#07080d 78%,#030407 100%);
      color:#f8fafc;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
    .wrap{width:100%;max-width:680px}
    .panel{background:linear-gradient(145deg,rgba(17,20,32,.98),rgba(10,11,18,.99));
      border:2px solid #f43f68;border-radius:34px;padding:28px 26px;
      box-shadow:0 20px 65px #000b,0 0 38px #f43f6824}
    .top{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:24px}
    .brand{font-weight:950;font-size:clamp(17px,4vw,25px);letter-spacing:.5px;color:#fb5277}
    .tag{border:1px solid #ffffff26;background:#ffffff0b;padding:9px 14px;border-radius:99px;
      font-size:13px;font-weight:750;color:#e2e8f0}
    .status{border:1px solid #ffffff20;background:#ffffff08;border-radius:99px;text-align:center;
      padding:12px;margin-bottom:26px;color:#cbd5e1;font-weight:700}
    .gauge{width:270px;height:270px;max-width:78vw;max-height:78vw;margin:0 auto 20px;position:relative}
    .gauge svg{width:100%;height:100%;transform:rotate(-90deg)}
    .track{fill:none;stroke:#ffffff12;stroke-width:11}
    .progress{fill:none;stroke:#f43f68;stroke-width:11;stroke-linecap:round;stroke-dasharray:690;
      stroke-dashoffset:690;transition:stroke-dashoffset .18s ease}
    .gauge-center{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center}
    .number{font-size:clamp(48px,12vw,70px);font-weight:950;line-height:1}
    .unit{margin-top:9px;color:#fb5277;font-weight:900;letter-spacing:3px}
    .wave{width:100%;height:34px;margin:5px 0 22px;display:block}
    .two{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-bottom:14px}
    .metric{border:1px solid #ffffff19;background:#ffffff06;border-radius:22px;padding:18px 12px;text-align:center}
    .label{font-size:13px;color:#aab2c2;font-weight:800;margin-bottom:8px}
    .value{font-size:clamp(18px,4.6vw,24px);font-weight:950}
    .bar{height:6px;background:#ffffff12;border-radius:99px;margin-top:12px;overflow:hidden}
    .fill{height:100%;width:0;background:#f43f68;border-radius:99px;transition:width .2s}
    .three{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-bottom:22px}
    .small{border:1px solid #ffffff16;background:#070a13;border-radius:18px;padding:14px 5px;text-align:center}
    .small .value{font-size:clamp(15px,4vw,20px)}
    button{width:100%;border:0;border-radius:20px;padding:19px 16px;background:linear-gradient(110deg,#fff 0%,#f7cbd4 54%,#f3c95d 100%);
      color:#101018;font-size:19px;font-weight:950;cursor:pointer;box-shadow:0 9px 28px #f43f6833}
    button:disabled{opacity:.58;cursor:wait}
    .note{text-align:center;color:#8992a4;font-size:12px;line-height:1.55;margin:16px 8px 0}
    .error{display:none;color:#ff819a;text-align:center;font-weight:700;font-size:13px;margin:0 0 14px}
    @media(max-width:480px){.panel{padding:22px 16px;border-radius:28px}.top{margin-bottom:18px}.gauge{margin-bottom:12px}.metric{padding:14px 8px}}
  </style>
</head>
<body>
<div class="wrap">
  <main class="panel">
    <div class="top">
      <div class="brand">⚡ NETWORK SPEED TEST</div>
      <div class="tag">ARENA PRO</div>
    </div>
    <div class="status" id="status">Ready to test your connection</div>
    <div class="error" id="error"></div>
    <div class="gauge">
      <svg viewBox="0 0 240 240" aria-hidden="true">
        <circle class="track" cx="120" cy="120" r="110"></circle>
        <circle class="progress" id="ring" cx="120" cy="120" r="110"></circle>
      </svg>
      <div class="gauge-center">
        <div class="number" id="mainValue">0.0</div>
        <div class="unit">Mbps</div>
      </div>
    </div>
    <canvas class="wave" id="wave" width="600" height="34"></canvas>
    <div class="two">
      <div class="metric">
        <div class="label">⬇ DOWNLOAD</div><div class="value" id="download">-- Mbps</div>
        <div class="bar"><div class="fill" id="downloadFill"></div></div>
      </div>
      <div class="metric">
        <div class="label">⬆ UPLOAD</div><div class="value" id="upload">-- Mbps</div>
        <div class="bar"><div class="fill" id="uploadFill"></div></div>
      </div>
    </div>
    <div class="three">
      <div class="small"><div class="label">📶 PING</div><div class="value" id="ping">-- ms</div></div>
      <div class="small"><div class="label">〰 JITTER</div><div class="value" id="jitter">-- ms</div></div>
      <div class="small"><div class="label">🎯 RATING</div><div class="value" id="rating">--</div></div>
    </div>
    <button id="start" type="button">⚡ Start Speed Test</button>
    <p class="note">Measurements are between your browser and this ARENA PRO server. Results can vary with server load, distance and network conditions.</p>
  </main>
</div>
<script>
const $ = id => document.getElementById(id);
const circumference = 2 * Math.PI * 110;
$("ring").style.strokeDasharray = circumference;
$("ring").style.strokeDashoffset = circumference;

function setGauge(value){
  $("mainValue").textContent = value.toFixed(1);
  const fraction = Math.min(value / 100, 1);
  $("ring").style.strokeDashoffset = circumference * (1 - fraction);
}
function setBar(id, value){
  $(id).style.width = Math.min(value / 100 * 100, 100) + "%";
}
function randomBytes(size){
  const data = new Uint8Array(size);
  // Web Crypto limits each getRandomValues call to 65,536 bytes.
  for(let i=0;i<size;i+=65536) crypto.getRandomValues(data.subarray(i, Math.min(i+65536,size)));
  return data;
}
async function pingOnce(){
  const start = performance.now();
  const response = await fetch("/ping?t=" + Math.random(), {cache:"no-store"});
  if(!response.ok) throw new Error("Ping request failed");
  await response.arrayBuffer();
  return performance.now() - start;
}
async function measureDownload(){
  const started = performance.now();
  let total = 0;
  const jobs = [0,1].map(async () => {
    const response = await fetch("/dl?t=" + Math.random(), {cache:"no-store"});
    if(!response.ok || !response.body) throw new Error("Download test failed");
    const reader = response.body.getReader();
    while(true){
      const part = await reader.read();
      if(part.done) break;
      total += part.value.byteLength;
      const seconds = (performance.now() - started) / 1000;
      if(seconds > 0.15){
        const current = total * 8 / seconds / 1e6;
        $("download").textContent = current.toFixed(1) + " Mbps";
        setGauge(current);
        setBar("downloadFill", current);
      }
    }
  });
  await Promise.all(jobs);
  const seconds = (performance.now() - started) / 1000;
  return total * 8 / seconds / 1e6;
}
async function measureUpload(){
  const payload = randomBytes(1024 * 1024);
  const started = performance.now();
  let sent = 0;
  const jobs = [0,1].map(async () => {
    const response = await fetch("/ul?t=" + Math.random(), {
      method:"POST", body:payload, cache:"no-store",
      headers:{"Content-Type":"application/octet-stream"}
    });
    if(!response.ok) throw new Error("Upload test failed");
    await response.text();
    sent += payload.byteLength;
    const seconds = (performance.now() - started) / 1000;
    if(seconds > 0){
      const current = sent * 8 / seconds / 1e6;
      $("upload").textContent = current.toFixed(1) + " Mbps";
      setBar("uploadFill", current);
    }
  });
  await Promise.all(jobs);
  const seconds = (performance.now() - started) / 1000;
  return sent * 8 / seconds / 1e6;
}
async function runTest(){
  const button = $("start");
  button.disabled = true;
  $("error").style.display = "none";
  $("status").textContent = "Measuring ping and jitter...";
  $("rating").textContent = "Testing";
  $("download").textContent = "-- Mbps";
  $("upload").textContent = "-- Mbps";
  $("ping").textContent = "-- ms";
  $("jitter").textContent = "-- ms";
  $("downloadFill").style.width = "0%";
  $("uploadFill").style.width = "0%";
  setGauge(0);
  try{
    const samples = [];
    for(let i=0;i<7;i++) samples.push(await pingOnce());
    const ping = samples.reduce((a,b)=>a+b,0) / samples.length;
    const differences = samples.slice(1).map((v,i)=>Math.abs(v-samples[i]));
    const jitter = differences.reduce((a,b)=>a+b,0) / Math.max(differences.length,1);
    $("ping").textContent = Math.round(ping) + " ms";
    $("jitter").textContent = Math.round(jitter) + " ms";

    $("status").textContent = "Testing download speed...";
    const download = await measureDownload();
    $("download").textContent = download.toFixed(1) + " Mbps";
    setGauge(download);
    setBar("downloadFill", download);

    $("status").textContent = "Testing upload speed...";
    const upload = await measureUpload();
    $("upload").textContent = upload.toFixed(1) + " Mbps";
    setBar("uploadFill", upload);

    let rating = "Good";
    if(download < 10 || ping > 180 || jitter > 50) rating = "Weak";
    else if(download < 35 || ping > 90 || jitter > 25) rating = "Fair";
    $("rating").textContent = rating;
    $("status").textContent = "Completed • " + rating;
  }catch(error){
    $("status").textContent = "Test could not be completed";
    $("error").textContent = error.message || "Connection error. Please try again.";
    $("error").style.display = "block";
    $("rating").textContent = "Error";
  }finally{
    button.disabled = false;
    button.textContent = "⚡ Restart Speed Test";
  }
}
$("start").addEventListener("click", runTest);

// Small decorative waveform only; it does not represent measured data.
const canvas = $("wave"), ctx = canvas.getContext("2d");
let phase = 0;
function drawWave(){
  const w = canvas.width, h = canvas.height;
  ctx.clearRect(0,0,w,h);
  ctx.beginPath(); ctx.strokeStyle = "#f43f68"; ctx.lineWidth = 3;
  for(let x=0;x<w;x++){
    const y = h/2 + Math.sin(x*0.035 + phase)*2.4*Math.sin(x/w*Math.PI);
    if(x===0) ctx.moveTo(x,y); else ctx.lineTo(x,y);
  }
  ctx.stroke(); phase += 0.06; requestAnimationFrame(drawWave);
}
drawWave();
</script>
</body>
</html>
"""

@app.after_request
def security_headers(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response

@app.route("/")
def home():
    return render_template_string(HTML)

@app.route("/ping")
def ping():
    return Response("ok", mimetype="text/plain")

@app.route("/dl")
def download_test():
    def generate():
        chunk_size = 64 * 1024
        for offset in range(0, len(TEST_DATA), chunk_size):
            yield TEST_DATA[offset:offset + chunk_size]
    return Response(generate(), mimetype="application/octet-stream",
                    headers={"Content-Length": str(len(TEST_DATA)),
                             "Cache-Control": "no-store, no-cache, must-revalidate"})

@app.route("/ul", methods=["POST"])
def upload_test():
    # Flask enforces MAX_CONTENT_LENGTH; only receive and discard test data.
    _ = request.get_data(cache=False)
    return Response("ok", mimetype="text/plain")

@app.errorhandler(413)
def too_large(_error):
    return Response("Upload is too large for this test.", status=413, mimetype="text/plain")

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8080"))
    app.run(host="0.0.0.0", port=port)
