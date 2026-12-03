
from flask import Flask, request, jsonify, render_template_string
import requests
import os
import re
import base64
from urllib.parse import urlparse

app = Flask(__name__)

API_KEY = os.environ.get("VT_API_KEY", "")
VT_API = "https://www.virustotal.com/api/v3"

HTML = r"""
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#080b0d">
<title>ARENA PRO MAX | Link Scanner</title>
<link href="https://fonts.googleapis.com/css2?family=Cairo:wght@400;600;700;800;900&display=swap" rel="stylesheet">
<style>
:root {
 --bg:#080b0d;
 --panel:#101719;
 --green:#b5ff38;
 --text:#f4f7f4;
 --muted:#87948d;
}
*{box-sizing:border-box;margin:0;padding:0}
body{
 background:var(--bg);
 color:var(--text);
 font-family:'Cairo',sans-serif;
 min-height:100vh;
 overflow-x:hidden;
}
body:before{
 content:"";
 position:fixed;
 width:450px;height:450px;
 background:#aaff2410;
 filter:blur(110px);
 border-radius:50%;
 top:-200px;left:50%;
 transform:translateX(-50%);
 pointer-events:none;
}
header{
 height:76px;padding:0 7%;
 display:flex;align-items:center;
 justify-content:space-between;
 border-bottom:1px solid #ffffff12;
 position:relative;z-index:2;
}
.brand{
 display:flex;align-items:center;gap:12px;
 font-weight:900;font-size:17px;
 letter-spacing:1px;
}
.brand b{color:var(--green)}
.logo{
 width:40px;height:40px;
 display:grid;place-items:center;
 background:var(--green);color:#101710;
 border-radius:11px;font-size:23px;
 box-shadow:0 0 25px #b5ff3840;
}
.status{
 color:var(--green);font-size:10px;
 letter-spacing:1px;
 display:flex;align-items:center;gap:8px;
}
.dot{
 width:8px;height:8px;border-radius:50%;
 background:var(--green);
 box-shadow:0 0 10px var(--green);
}
main{
 width:min(900px,91%);
 margin:auto;position:relative;z-index:1;
}
.hero{text-align:center;padding:75px 0 38px}
.tag{
 display:inline-block;padding:7px 17px;
 border:1px solid #b5ff3840;
 color:var(--green);border-radius:30px;
 font-size:10px;letter-spacing:2px;
 background:#b5ff3808;margin-bottom:22px;
}
h1{
 font-size:clamp(35px,7vw,59px);
 line-height:1.5;font-weight:900;
}
h1 span{
 color:var(--green);
 text-shadow:0 0 30px #b5ff3830;
}
.hero p{
 color:var(--muted);font-size:13px;
 line-height:2;margin-top:12px;
}
.scanner{
 max-width:700px;margin:auto;
 padding:32px;
 border:1px solid #b5ff3825;
 border-radius:22px;
 background:linear-gradient(145deg,#141c1a,#0c1112);
 box-shadow:0 20px 70px #0009;
}
.top{
 display:flex;justify-content:space-between;
 align-items:center;margin-bottom:30px;
}
.small{
 color:var(--green);font-size:10px;
 letter-spacing:2px;
}
.top h2{font-size:23px;letter-spacing:2px}
.shield{
 width:53px;height:53px;
 display:grid;place-items:center;
 color:var(--green);font-size:27px;
 border:1px solid #b5ff3850;
 border-radius:15px;background:#b5ff380b;
}
label{display:block;font-size:13px;margin-bottom:12px}
.input{
 display:flex;align-items:center;
 background:#080d0e;
 border:1px solid #ffffff20;
 border-radius:12px;padding:0 15px;
 transition:.25s;
}
.input:focus-within{
 border-color:var(--green);
 box-shadow:0 0 18px #b5ff3815;
}
.input span{color:var(--green);font-size:23px}
input{
 width:100%;background:transparent;
 border:0;outline:0;color:white;
 padding:19px 12px;font-size:14px;
 font-family:Arial,sans-serif;
}
input::placeholder{color:#56615b}
button{
 width:100%;margin-top:17px;
 padding:15px;background:var(--green);
 color:#101710;border:0;border-radius:11px;
 font-family:'Cairo',sans-serif;
 font-weight:900;font-size:15px;
 cursor:pointer;transition:.25s;
}
button:hover{
 background:#d0ff79;
 box-shadow:0 0 25px #b5ff3840;
 transform:translateY(-2px);
}
button:disabled{opacity:.6;cursor:wait;transform:none}
.message{
 color:#ff7777;font-size:12px;
 text-align:center;margin-top:12px;
}
.hidden{display:none!important}
.loading{text-align:center;padding:30px 0}
.loader{
 width:40px;height:40px;
 border:3px solid #ffffff20;
 border-top-color:var(--green);
 border-radius:50%;margin:0 auto 15px;
 animation:spin .8s linear infinite;
}
@keyframes spin{to{transform:rotate(360deg)}}
.loading p{font-size:14px}
.loading small{color:var(--muted)}
.results{
 margin-top:25px;padding-top:25px;
 border-top:1px solid #ffffff18;
}
.result-heading{text-align:center;margin-bottom:22px}
.result-heading h3{font-size:23px;margin:10px 0}
.result-heading p{font-size:12px;color:var(--muted)}
.stats{
 display:grid;grid-template-columns:repeat(4,1fr);
 gap:10px;
}
.stat{
 text-align:center;padding:17px 5px;
 background:#ffffff08;border:1px solid #ffffff12;
 border-radius:12px;
}
.stat strong{display:block;font-size:27px}
.stat span{font-size:11px;color:var(--muted)}
.danger strong{color:#ff5e68}
.warning strong{color:#ffb94e}
.safe strong{color:#b5ff38}
.neutral strong{color:#a7b2b5}
.report{
 display:block;text-align:center;margin-top:22px;
 color:var(--green);font-size:13px;
 text-decoration:none;
}
.notice{
 border-top:1px solid #ffffff12;
 padding-top:18px;margin-top:25px;
 color:#89938e;font-size:11px;line-height:2;
}
.notice span{color:var(--green)}
.features{
 display:grid;grid-template-columns:repeat(3,1fr);
 gap:15px;margin:45px 0 65px;
}
.feature{
 padding:22px 15px;text-align:center;
 background:#ffffff05;
 border:1px solid #ffffff10;border-radius:15px;
}
.feature strong{color:var(--green);font-size:27px}
.feature h3{font-size:13px;margin:8px 0}
.feature p{color:var(--muted);font-size:10px;line-height:2}
footer{
 text-align:center;border-top:1px solid #ffffff12;
 padding:25px 10px;color:#aab3ad;
 font-weight:900;letter-spacing:2px;
}
footer b{color:var(--green)}
footer p{font-size:9px;color:#68736d;margin-top:7px;font-weight:400}
@media(max-width:600px){
 header{padding:0 5%;height:68px}
 .brand{font-size:13px}
 .status{font-size:8px}
 .hero{padding-top:52px}
 .hero p{font-size:12px}
 .scanner{padding:22px 17px}
 .stats{grid-template-columns:repeat(2,1fr)}
 .features{grid-template-columns:1fr}
}
</style>
</head>
<body>

<header>
 <div class="brand">
  <div class="logo">A</div>
  <div>ARENA <b>PRO MAX</b></div>
 </div>
 <div class="status"><span class="dot"></span>SYSTEM ONLINE</div>
</header>

<main>
 <section class="hero">
  <div class="tag">ADVANCED SECURITY SCANNER</div>
  <h1>افحص روابطك<br><span>بذكاء واحترافية</span></h1>
  <p>اكتشف الروابط المشبوهة وحلل مستوى خطورتها<br>
  باستخدام محرك الفحص الأمني VirusTotal</p>
 </section>

 <section class="scanner">
  <div class="top">
   <div>
    <div class="small">ARENA SECURITY ENGINE</div>
    <h2>LINK SCANNER</h2>
   </div>
   <div class="shield">◆</div>
  </div>

  <label for="url">أدخل الرابط المراد فحصه</label>
  <div class="input">
   <span>↗</span>
   <input id="url" type="url" dir="ltr"
   placeholder="https://example.com"
   autocomplete="url">
  </div>

  <button id="scan" onclick="startScan()">ابدأ الفحص　⌕</button>
  <div id="message" class="message"></div>

  <div id="loading" class="loading hidden">
   <div class="loader"></div>
   <p>جاري تحليل الرابط...</p>
   <small>يرجى الانتظار حتى اكتمال الفحص</small>
  </div>

  <div id="results" class="results hidden">
   <div class="result-heading">
    <div class="small">SCAN REPORT</div>
    <h3 id="verdict">نتيجة الفحص</h3>
    <p id="description"></p>
   </div>

   <div class="stats">
    <div class="stat danger"><strong id="malicious">0</strong><span>خطير</span></div>
    <div class="stat warning"><strong id="suspicious">0</strong><span>مشبوه</span></div>
    <div class="stat safe"><strong id="harmless">0</strong><span>سليم</span></div>
    <div class="stat neutral"><strong id="undetected">0</strong><span>غير مكتشف</span></div>
   </div>

   <a id="report" class="report" target="_blank" rel="noopener noreferrer">
    عرض التقرير الكامل في VirusTotal ↗
   </a>
  </div>

  <div class="notice">
   <span>ⓘ</span>
   لا توجد نتيجة فحص تضمن الأمان بنسبة 100%.
   لا تفحص روابط خاصة أو تحتوي على رموز دخول سرية.
  </div>
 </section>

 <section class="features">
  <div class="feature">
   <strong>⌕</strong>
   <h3>تحليل الروابط</h3>
   <p>إرسال الرابط لمحرك الفحص الأمني</p>
  </div>
  <div class="feature">
   <strong>◈</strong>
   <h3>كشف التهديدات</h3>
   <p>عرض نتائج الكشف الأمني المتاحة</p>
  </div>
  <div class="feature">
   <strong>✓</strong>
   <h3>تقرير واضح</h3>
   <p>نتائج سهلة القراءة ومباشرة</p>
  </div>
 </section>
</main>

<footer>
 ARENA <b>PRO MAX</b>
 <p>ADVANCED LINK SECURITY • © 2026</p>
</footer>

<script>
const $ = id => document.getElementById(id);
const sleep = ms => new Promise(resolve => setTimeout(resolve,ms));

function error(text){
 $("message").textContent=text;
}

function validURL(value){
 try{
  const u=new URL(value);
  return ["http:","https:"].includes(u.protocol);
 }catch(e){return false;}
}

async function startScan(){
 const url=$("url").value.trim();
 $("message").textContent="";
 $("results").classList.add("hidden");

 if(!url){error("يرجى إدخال رابط أولاً.");return;}
 if(!validURL(url)){error("أدخل رابط HTTP أو HTTPS صحيحاً.");return;}

 $("scan").disabled=true;
 $("loading").classList.remove("hidden");

 try{
  const response=await fetch("/api/scan",{
   method:"POST",
   headers:{"Content-Type":"application/json"},
   body:JSON.stringify({url})
  });

  const data=await response.json();
  if(!response.ok) throw new Error(data.error||"فشل بدء الفحص.");

  await poll(data.analysis_id,data.report_url);
 }catch(e){
  error(e.message||"حدث خطأ أثناء الفحص.");
 }finally{
  $("scan").disabled=false;
  $("loading").classList.add("hidden");
 }
}

async function poll(id,reportURL){
 for(let i=0;i<18;i++){
  if(i>0) await sleep(5000);

  const response=await fetch("/api/result/"+encodeURIComponent(id));
  const data=await response.json();

  if(!response.ok) throw new Error(data.error||"تعذر جلب النتائج.");

  if(data.status==="completed"){
   showResults(data.stats,reportURL);
   return;
  }
 }
 $("verdict").textContent="الفحص قيد المعالجة";
 $("description").textContent="يمكنك فتح التقرير لمعرفة آخر حالة.";
 $("report").href=reportURL;
 $("results").classList.remove("hidden");
 error("لم يكتمل الفحص بعد. يمكنك مراجعة التقرير لاحقاً.");
}

function showResults(s,url){
 const m=s.malicious||0;
 const w=s.suspicious||0;

 $("malicious").textContent=m;
 $("suspicious").textContent=w;
 $("harmless").textContent=s.harmless||0;
 $("undetected").textContent=s.undetected||0;

 if(m>0){
  $("verdict").textContent="تم اكتشاف تهديدات!";
  $("verdict").style.color="#ff5e68";
  $("description").textContent="اكتشفت محركات الفحص مؤشرات ضارة. تجنب فتح الرابط.";
 }else if(w>0){
  $("verdict").textContent="رابط مشبوه";
  $("verdict").style.color="#ffb94e";
  $("description").textContent="هناك مؤشرات تستدعي الحذر. لا تدخل معلوماتك الشخصية.";
 }else{
  $("verdict").textContent="لم تُكتشف تهديدات";
  $("verdict").style.color="#b5ff38";
  $("description").textContent="لم تسجل المحركات تهديدات، لكن هذا لا يضمن سلامة الرابط.";
 }

 $("report").href=url;
 $("results").classList.remove("hidden");
}

$("url").addEventListener("keydown",e=>{
 if(e.key==="Enter") startScan();
});
</script>
</body>
</html>
"""


def valid_url(url):
    try:
        parsed = urlparse(url)
        return (
            parsed.scheme in ("http", "https")
            and bool(parsed.hostname)
            and not re.search(r"\s", url)
            and len(url) <= 2048
        )
    except Exception:
        return False


@app.route("/")
def home():
    return render_template_string(HTML)


@app.route("/api/scan", methods=["POST"])
def scan():
    if not API_KEY:
        return jsonify({
            "error": "خدمة الفحص غير مهيأة. أضف VT_API_KEY في إعدادات الاستضافة."
        }), 503

    data = request.get_json(silent=True) or {}
    url = (data.get("url") or "").strip()

    if not valid_url(url):
        return jsonify({"error": "الرابط غير صحيح."}), 400

    try:
        response = requests.post(
            f"{VT_API}/urls",
            headers={"x-apikey": API_KEY},
            data={"url": url},
            timeout=20
        )

        if response.status_code == 429:
            return jsonify({"error": "تم تجاوز حد الطلبات. حاول لاحقاً."}), 429

        response.raise_for_status()
        result = response.json()
        analysis_id = result["data"]["id"]

        url_id = base64.urlsafe_b64encode(
            url.encode()
        ).decode().rstrip("=")

        return jsonify({
            "success": True,
            "analysis_id": analysis_id,
            "report_url": f"https://www.virustotal.com/gui/url/{url_id}"
        })

    except requests.RequestException:
        return jsonify({"error": "تعذر الاتصال بخدمة VirusTotal."}), 502
    except (KeyError, ValueError):
        return jsonify({"error": "تعذر قراءة نتيجة الفحص."}), 502


@app.route("/api/result/<analysis_id>")
def result(analysis_id):
    if not API_KEY:
        return jsonify({"error": "خدمة الفحص غير مهيأة."}), 503

    if not re.fullmatch(r"[A-Za-z0-9_-]{1,200}", analysis_id):
        return jsonify({"error": "معرف الفحص غير صالح."}), 400

    try:
        response = requests.get(
            f"{VT_API}/analyses/{analysis_id}",
            headers={"x-apikey": API_KEY},
            timeout=20
        )

        if response.status_code == 429:
            return jsonify({"error": "طلبات كثيرة. انتظر قليلاً."}), 429

        response.raise_for_status()
        attributes = response.json()["data"]["attributes"]

        stats = attributes.get("stats", {})

        return jsonify({
            "status": attributes.get("status", "queued"),
            "stats": {
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0)
            }
        })

    except requests.RequestException:
        return jsonify({"error": "تعذر جلب نتيجة الفحص."}), 502
    except (KeyError, ValueError):
        return jsonify({"error": "نتيجة الفحص غير متاحة."}), 502


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000)),
        debug=False
    )
