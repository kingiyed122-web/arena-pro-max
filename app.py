import os
import re
import time
import socket
import ipaddress
import base64
from urllib.parse import urlsplit

import requests
from flask import Flask, request, jsonify, render_template_string

app = Flask(__name__)

VT_KEY = os.environ.get("VT_API_KEY", "").strip()
VT = "https://www.virustotal.com/api/v3"
TIMEOUT = 20

HTML = r"""
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ARENA PRO MAX</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#070b0b;color:#eafff4;font-family:Arial,sans-serif}
header{padding:25px 15px;text-align:center;border-bottom:1px solid #123b2b}
.logo{font-size:29px;font-weight:900;color:#39ff9a;text-shadow:0 0 18px #00ff88}
.sub{color:#8ba99b;margin-top:9px;font-size:13px}
main{max-width:900px;margin:35px auto;padding:15px}
.panel{background:#0c1512;border:1px solid #174b35;border-radius:17px;padding:22px;margin-bottom:18px;box-shadow:0 0 25px #00ff8810}
h2{color:#42ffa0;font-size:18px;margin-top:0}
input{width:100%;padding:17px;border-radius:10px;border:1px solid #236044;background:#050b08;color:white;font-size:15px;outline:none}
button{width:100%;padding:16px;margin-top:12px;border:0;border-radius:10px;background:#16d978;color:#00190d;font-size:17px;font-weight:bold;cursor:pointer}
button:disabled{opacity:.5}
#status{margin-top:15px;color:#9bffca;text-align:center}
.grid{display:grid;grid-template-columns:repeat(2,1fr);gap:12px}
.stat{background:#08110d;border:1px solid #173d2d;border-radius:12px;padding:17px;text-align:center}
.stat strong{display:block;font-size:28px;margin-bottom:7px}
.danger{color:#ff5757}.susp{color:#ffbd4a}.safe{color:#42ffa0}.unknown{color:#aab8b1}
.item{padding:12px 0;border-bottom:1px solid #173126;overflow-wrap:anywhere}
.item:last-child{border:0}
.key{color:#7eaa94;display:block;font-size:12px;margin-bottom:6px}
.val{color:#effff5;font-size:14px}
.badge{display:inline-block;padding:7px 12px;border-radius:20px;background:#142c20;color:#49ffa1}
.small{font-size:12px;color:#91a99b;line-height:1.8}
.hidden{display:none}
footer{text-align:center;color:#587565;font-size:12px;padding:25px}
@media(max-width:550px){.grid{grid-template-columns:1fr 1fr}main{margin:15px auto}.panel{padding:16px}}
</style>
</head>
<body>
<header>
 <div class="logo">亗 ARENA PRO MAX 亗</div>
 <div class="sub">ADVANCED URL SECURITY SCANNER</div>
</header>
<main>
 <section class="panel">
  <h2>⌕ فحص أمان الروابط</h2>
  <input id="url" type="url" placeholder="https://example.com" autocomplete="url">
  <button id="scan" onclick="startScan()">ابدأ الفحص الحقيقي</button>
  <div id="status"></div>
  <p class="small">يتم تحليل الرابط عبر VirusTotal. قد يستغرق ظهور النتائج بعض الوقت.</p>
 </section>

 <section id="results" class="hidden">
  <div class="panel">
   <h2>نتيجة الفحص</h2>
   <div id="verdict" class="badge">بانتظار النتيجة</div>
   <div class="grid" style="margin-top:15px">
    <div class="stat"><strong id="mal" class="danger">-</strong>خطير</div>
    <div class="stat"><strong id="sus" class="susp">-</strong>مشبوه</div>
    <div class="stat"><strong id="har" class="safe">-</strong>سليم</div>
    <div class="stat"><strong id="und" class="unknown">-</strong>غير مكتشف</div>
   </div>
  </div>

  <div class="panel">
   <h2>معلومات الرابط</h2>
   <div id="urlinfo"></div>
  </div>

  <div class="panel">
   <h2>معلومات النطاق Domain</h2>
   <div id="domaininfo"></div>
  </div>

  <div class="panel">
   <h2>معلومات IP والسيرفر</h2>
   <div id="ipinfo"></div>
  </div>

  <div class="panel">
   <h2>تفاصيل محركات الفحص</h2>
   <div id="engines"></div>
  </div>
 </section>
</main>
<footer>ARENA PRO MAX — Security Intelligence</footer>

<script>
const $ = id => document.getElementById(id);

function esc(v){
 return String(v ?? "غير متوفر").replace(/[&<>"']/g,
 c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}
function rows(obj){
 return Object.entries(obj || {}).map(([k,v])=>
 `<div class="item"><span class="key">${esc(k)}</span><span class="val">${esc(Array.isArray(v)?v.join(", "):v)}</span></div>`
 ).join("");
}
async function startScan(){
 const url=$("url").value.trim();
 if(!url){$("status").textContent="أدخل رابطاً أولاً";return}
 $("scan").disabled=true;
 $("results").classList.add("hidden");
 $("status").textContent="جارٍ إرسال الرابط إلى VirusTotal...";
 try{
  const r=await fetch("/api/scan",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({url})});
  const d=await r.json();
  if(!r.ok) throw new Error(d.error || "تعذر بدء الفحص");
  $("results").classList.remove("hidden");
  $("status").textContent="تم إرسال الرابط. جارٍ انتظار نتائج المحركات...";
  await poll(d.analysis_id,url);
 }catch(e){$("status").textContent="خطأ: "+e.message}
 $("scan").disabled=false;
}
async function poll(id,url){
 for(let i=0;i<24;i++){
  await new Promise(r=>setTimeout(r,3000));
  const r=await fetch("/api/result/"+encodeURIComponent(id)+"?url="+encodeURIComponent(url));
  const d=await r.json();
  if(!r.ok) throw new Error(d.error || "خطأ أثناء جلب التقرير");
  if(d.status==="completed"){
   show(d);
   $("status").textContent="اكتمل الفحص";
   return;
  }
  $("status").textContent="الفحص جارٍ... ("+(i+1)+"/24)";
 }
 $("status").textContent="الفحص ما زال جارياً. أعد المحاولة بعد قليل.";
}
function show(d){
 const s=d.stats||{};
 $("mal").textContent=s.malicious??0;
 $("sus").textContent=s.suspicious??0;
 $("har").textContent=s.harmless??0;
 $("und").textContent=s.undetected??0;
 let verdict="لم تظهر مؤشرات خطيرة في هذا التقرير";
 if((s.malicious||0)>0) verdict="تحذير: تم اكتشاف تهديدات";
 else if((s.suspicious||0)>0) verdict="تنبيه: توجد نتائج مشبوهة";
 $("verdict").textContent=verdict;
 $("urlinfo").innerHTML=rows(d.url_info);
 $("domaininfo").innerHTML=rows(d.domain_info);
 $("ipinfo").innerHTML=rows(d.ip_info);
 const engines=d.engines||{};
 $("engines").innerHTML=Object.keys(engines).length ?
 rows(Object.fromEntries(Object.entries(engines).map(([k,v])=>[k,(v.category||"unknown")+" — "+(v.result||"لا توجد نتيجة")]))):
 "<p class='small'>لم تتوفر تفاصيل المحركات.</p>";
}
</script>
</body>
</html>
"""


def headers():
    return {"x-apikey": VT_KEY, "accept": "application/json"}


def vt_get(path):
    r = requests.get(VT + path, headers=headers(), timeout=TIMEOUT)
    if r.status_code == 429:
        raise Exception("وصلت إلى حد طلبات VirusTotal. انتظر قليلاً ثم حاول.")
    if r.status_code == 401:
        raise Exception("مفتاح VirusTotal غير صحيح أو غير صالح.")
    r.raise_for_status()
    return r.json().get("data", {})


def clean_url(value):
    value = (value or "").strip()
    if not value or len(value) > 2048:
        raise ValueError("الرابط فارغ أو طويل جداً.")
    if not re.match(r"^https?://", value, re.I):
        value = "https://" + value
    p = urlsplit(value)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("أدخل رابط HTTP أو HTTPS صحيحاً.")
    if p.username or p.password:
        raise ValueError("الروابط التي تحتوي على بيانات تسجيل دخول غير مقبولة.")
    if p.port and p.port not in (80, 443):
        raise ValueError("المنافذ المخصصة غير مدعومة.")
    return value, p.hostname.lower()


def public_ips(host):
    found = set()
    try:
        answers = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        for item in answers:
            ip = item[4][0].split("%")[0]
            obj = ipaddress.ip_address(ip)
            if obj.is_global:
                found.add(str(obj))
    except Exception:
        pass
    return sorted(found)


def attrs(obj):
    return obj.get("attributes", {}) if obj else {}


@app.get("/")
def home():
    return render_template_string(HTML)


@app.post("/api/scan")
def scan():
    if not VT_KEY:
        return jsonify(error="خدمة الفحص غير مهيأة. أضف VT_API_KEY في Environment على Render."), 503
    try:
        body = request.get_json(silent=True) or {}
        url, host = clean_url(body.get("url"))
        r = requests.post(
            VT + "/urls",
            headers=headers(),
            data={"url": url},
            timeout=TIMEOUT
        )
        if r.status_code == 429:
            return jsonify(error="تجاوزت حد طلبات VirusTotal. انتظر قليلاً."), 429
        if r.status_code == 401:
            return jsonify(error="مفتاح VirusTotal غير صحيح."), 401
        r.raise_for_status()
        data = r.json()["data"]
        return jsonify(analysis_id=data["id"], host=host)
    except ValueError as e:
        return jsonify(error=str(e)), 400
    except requests.RequestException:
        return jsonify(error="تعذر الاتصال بخدمة VirusTotal. حاول لاحقاً."), 502
    except Exception as e:
        return jsonify(error=str(e)), 500


@app.get("/api/result/<analysis_id>")
def result(analysis_id):
    if not VT_KEY:
        return jsonify(error="مفتاح الفحص غير مضبوط."), 503
    try:
        url, host = clean_url(request.args.get("url", ""))
        analysis = attrs(vt_get("/analyses/" + analysis_id))
        status = analysis.get("status")

        if status != "completed":
            return jsonify(status="running")

        stats = analysis.get("stats", {})
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        url_obj = vt_get("/urls/" + url_id)
        ua = attrs(url_obj)

        url_info = {
            "الرابط": url,
            "النطاق": host,
            "حالة الفحص": "مكتمل",
            "تاريخ آخر تحليل": ua.get("last_analysis_date", "غير متوفر"),
            "رمز استجابة HTTP المسجل": ua.get("last_http_response_code", "غير متوفر"),
            "عنوان الصفحة المسجل": ua.get("title", "غير متوفر"),
            "عدد مرات الإرسال": ua.get("times_submitted", "غير متوفر"),
            "سمعة الرابط": ua.get("reputation", "غير متوفر"),
        }

        domain_info = {"النطاق": host}
        try:
            domain_obj = vt_get("/domains/" + host)
            da = attrs(domain_obj)
            domain_info.update({
                "المسجل": da.get("registrar", "غير متوفر"),
                "تاريخ إنشاء النطاق": da.get("creation_date", "غير متوفر"),
                "آخر تحديث": da.get("last_update_date", "غير متوفر"),
                "السمعة": da.get("reputation", "غير متوفر"),
                "بلد النطاق": da.get("country", "غير متوفر"),
                "سجلات DNS": [
                    x.get("value", "") for x in da.get("last_dns_records", [])[:8]
                ],
                "إحصائيات فحص النطاق": da.get("last_analysis_stats", {}),
            })
        except Exception:
            domain_info["معلومات النطاق"] = "لم تتوفر في VirusTotal"

        ips = public_ips(host)
        ip_info = {
            "عناوين IP العامة": ips or "لم يتم العثور على IP عام",
            "ملاحظة": "معلومات عامة فقط؛ قد يستخدم الموقع CDN أو أكثر من سيرفر."
        }
        if ips:
            try:
                ip_obj = vt_get("/ip_addresses/" + ips[0])
                ia = attrs(ip_obj)
                ip_info.update({
                    "IP المستخدم للتقرير": ips[0],
                    "مزود الشبكة / الاستضافة": ia.get("as_owner", "غير متوفر"),
                    "رقم ASN": ia.get("asn", "غير متوفر"),
                    "الدولة": ia.get("country", "غير متوفر"),
                    "الشبكة": ia.get("network", "غير متوفر"),
                    "السمعة": ia.get("reputation", "غير متوفر"),
                    "إحصائيات فحص IP": ia.get("last_analysis_stats", {}),
                    "WHOIS": (ia.get("whois", "") or "")[:1200],
                })
            except Exception:
                ip_info["تقرير IP"] = "لم يتوفر تقرير لهذا العنوان."

        engines = ua.get("last_analysis_results", {})
        return jsonify(
            status="completed",
            stats={
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
            },
            url_info=url_info,
            domain_info=domain_info,
            ip_info=ip_info,
            engines=engines
        )

    except ValueError as e:
        return jsonify(error=str(e)), 400
    except Exception as e:
        return jsonify(error=str(e)), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))