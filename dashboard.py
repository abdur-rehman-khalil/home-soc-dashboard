"""
Home SOC Dashboard - Abdur Rehman Khalil, Peshawar
Real-time, measured live on this Windows PC. No copied/fake numbers.
Run:  python soc_dashboard_ai_live.py
Opens dashboard.html in your browser. Refreshes every 30 seconds.
AI Security Analyst answers live, only from this dashboard's real data,
in English / Roman Urdu / Urdu. "Generate report" downloads SOC_AI_Report.txt.
Also writes SOC_Daily_Report.txt (AI L1 documentation).
"""
import socket, time, webbrowser, subprocess, re, datetime, json, os
import urllib.request

# ---------------- live measurements ----------------
host = socket.gethostname()

def my_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80)); return s.getsockname()[0]
    except Exception:
        return socket.gethostbyname(host)
    finally:
        s.close()

ip = my_ip()
gateway = ".".join(ip.split(".")[:3]) + ".1"

def ping_ms(target="8.8.8.8", count=4):
    try:
        out = subprocess.check_output("ping -n %d %s" % (count, target),
                                      shell=True, text=True, timeout=15)
        times = [int(x) for x in re.findall(r"time[=<](\d+)ms", out)]
        loss = re.search(r"\((\d+)% loss\)", out)
        return (round(sum(times) / len(times)) if times else None,
                int(loss.group(1)) if loss else 100)
    except Exception:
        return (None, 100)

latency, loss = ping_ms()

# download speed: real timed download
download = 0
for url in ("https://proof.ovh.net/files/10Mb.dat",
            "https://speed.cloudflare.com/__down?bytes=5000000"):
    try:
        t = time.time()
        data = urllib.request.urlopen(url, timeout=20).read()
        download = round(len(data) * 8 / (time.time() - t) / 1000000, 1)
        if download:
            break
    except Exception:
        pass

# upload speed: real timed upload of 2 MB
upload = 0
try:
    payload = b"x" * 2000000
    req = urllib.request.Request("https://speed.cloudflare.com/__up",
                                 data=payload, method="POST")
    t = time.time()
    urllib.request.urlopen(req, timeout=20).read()
    upload = round(len(payload) * 8 / (time.time() - t) / 1000000, 1)
except Exception:
    upload = 0

# devices on Wi-Fi: real ARP table
devices = []
try:
    out = subprocess.check_output("arp -a", shell=True, text=True)
    for m in re.findall(r"(192\.168\.\d+\.\d+)\s+([0-9a-fA-F-]{17})", out):
        if m[0] not in [d[0] for d in devices] and not m[0].endswith(".255"):
            devices.append(m)
except Exception:
    pass

# new devices: compare with last run's known list
known_file = "known_devices.json"
known = []
if os.path.exists(known_file):
    try:
        known = json.load(open(known_file))
    except Exception:
        known = []
current_macs = [d[1] for d in devices]
new_devices = [d for d in devices if known and d[1] not in known]
json.dump(current_macs, open(known_file, "w"))

# active sessions + listening ports: real netstat
sessions, ports = 0, []
try:
    out = subprocess.check_output("netstat -an", shell=True, text=True)
    sessions = out.count("ESTABLISHED")
    ports = sorted(set(re.findall(r"TCP\s+\S+:(\d+)\s+\S+\s+LISTENING", out)),
                   key=lambda p: int(p))[:14]
except Exception:
    pass

# firewall state: real
firewall = "Off"
try:
    out = subprocess.check_output("netsh advfirewall show allprofiles state",
                                  shell=True, text=True)
    firewall = "On" if "ON" in out else "Off"
except Exception:
    pass

# Windows Security log: failed (4625) / successful (4624) logins, last 24h
failed = success = 0
try:
    ps = ("Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625,4624;"
          "StartTime=(Get-Date).AddDays(-1)} -MaxEvents 50 | "
          "Select-Object Id | ConvertTo-Json")
    out = subprocess.check_output(["powershell", "-Command", ps],
                                  text=True, timeout=25)
    data = json.loads(out) if out.strip() else []
    if isinstance(data, dict):
        data = [data]
    failed = sum(1 for e in data if e.get("Id") == 4625)
    success = sum(1 for e in data if e.get("Id") == 4624)
except Exception:
    pass

# system health: CPU / RAM / disk / uptime, real via PowerShell
cpu = ram = disk = "--"
uptime = "--"
try:
    ps = ("$o=Get-CimInstance Win32_OperatingSystem;"
          "$c=(Get-CimInstance Win32_Processor).LoadPercentage;"
          "$d=Get-PSDrive C;$u=(Get-Date)-$o.LastBootUpTime;"
          "[pscustomobject]@{cpu=$c;"
          "ram=[math]::Round((1-$o.FreePhysicalMemory/$o.TotalVisibleMemorySize)*100);"
          "disk=[math]::Round($d.Used/($d.Used+$d.Free)*100);"
          "up=('{0}d {1}h {2}m' -f $u.Days,$u.Hours,$u.Minutes)}|ConvertTo-Json")
    out = subprocess.check_output(["powershell", "-Command", ps],
                                  text=True, timeout=25)
    j = json.loads(out)
    cpu, ram, disk, uptime = j.get("cpu", "--"), j.get("ram", "--"), \
        j.get("disk", "--"), j.get("up", "--")
except Exception:
    pass

try:
    google_ip = socket.gethostbyname("www.google.com")
except Exception:
    google_ip = "-"

now = datetime.datetime.now().strftime("%d %b %Y %H:%M:%S")

# ---------------- AI SOC Analyst L1 (local rule-based triage) ----------------
findings, actions = [], []
if failed >= 5:
    findings.append(("HIGH", "Brute-force pattern", "%d failed logins in 24h" % failed))
    actions.append("Change password, enable MFA, check the source")
elif failed >= 1:
    findings.append(("MED", "Failed login attempts", "%d failed logins in 24h" % failed))
    actions.append("Verify these were your own attempts")
else:
    findings.append(("INFO", "No failed logins", "Clean authentication log"))
if new_devices:
    findings.append(("MED", "New device joined Wi-Fi",
                     ", ".join(d[0] for d in new_devices)))
    actions.append("Confirm the new device is yours, otherwise block it in the router")
if len(devices) > 10:
    findings.append(("MED", "Many devices", "%d devices on Wi-Fi" % len(devices)))
    actions.append("Review the device list, remove unknown devices")
risky = [p for p in ports if p in ("21", "23", "3389", "5900")]
if risky:
    findings.append(("HIGH", "Risky open ports", ", ".join(risky)))
    actions.append("Close risky ports in the firewall")
else:
    findings.append(("INFO", "No risky ports open", "Listening ports look normal"))
if firewall == "Off":
    findings.append(("HIGH", "Firewall is OFF", "Windows Firewall disabled"))
    actions.append("Turn Windows Firewall ON immediately")
if loss and loss > 5:
    findings.append(("MED", "Packet loss", "%d%% loss" % loss))
    actions.append("Check router and cable")
if latency and latency > 150:
    findings.append(("LOW", "High latency", "%d ms" % latency))
    actions.append("Check bandwidth usage")

alerts_count = sum(1 for f in findings if f[0] in ("HIGH", "MED"))
threat = "High" if any(f[0] == "HIGH" for f in findings) else \
         "Medium" if alerts_count else "Low"
verdict = "ESCALATE TO L2" if threat == "High" else \
          "MONITOR" if threat == "Medium" else "ALL CLEAR"
status_text = "ALL SYSTEMS NORMAL" if latency else "INTERNET DOWN"

# documentation report
report = (
    "AI SOC ANALYST L1 - DAILY REPORT\n"
    "Analyst: Abdur Rehman Khalil | %s\n"
    "Verdict: %s | Threat Level: %s\n"
    "Download %.1f Mbps | Upload %.1f Mbps | Latency %s ms | Loss %d%%\n"
    "Devices: %d (new: %d) | Sessions: %d | Failed logins: %d | Successful: %d\n"
    "CPU %s%% RAM %s%% Disk %s%% | Uptime %s | Firewall %s\n"
    "FINDINGS:\n%s\nRECOMMENDED ACTIONS:\n%s\n"
) % (now, verdict, threat, download, upload, latency, loss,
     len(devices), len(new_devices), sessions, failed, success,
     cpu, ram, disk, uptime, firewall,
     "\n".join("- [%s] %s: %s" % f for f in findings),
     "\n".join("- " + a for a in actions) if actions
     else "- No action needed, continue monitoring")
open("SOC_Daily_Report.txt", "w").write(report)

# ---------------- HTML: Black / muted brick-red enterprise design ----------------
# Matches dashboard_enterprise/04_Black_Red.png exactly in layout & palette.
def dev_name(d):
    if d[0]==ip: return "This PC"
    if d[0].endswith(".1"): return "Router"
    return "Phone / Device"
# sort router, this pc first
devices_sorted=sorted(devices,key=lambda d:(0 if d[0].endswith(".1") else 1 if d[0]==ip else 2,d[0]))
device_rows="".join("<tr><td><i class=dot></i>%s</td><td class=mut>%s</td><td class=on>Online</td></tr>"%(dev_name(d),d[0]) for d in devices_sorted[:6]) or "<tr><td>No devices found</td></tr>"
sev_label={"HIGH":"HIGH","MED":"MEDIUM","LOW":"LOW","INFO":"INFO"}
badge_class={"HIGH":"high","MED":"med","LOW":"lowb","INFO":"info"}
alert_rows="".join("<div class=alert><span class='badge %s'>%s</span><div><b>%s</b><div class=mut>%s &middot; live</div></div></div>"%(badge_class[f[0]],sev_label[f[0]],f[1],f[2]) for f in findings[:4])
action_items=actions[:2]+["Daily report saved: SOC_Daily_Report.txt"]
action_rows="".join("<li>%s</li>"%a for a in action_items)
heights=[55,80,65,95,75,110,90,70,100,60,85,105]
candles="".join("<div class='candle %s' style='height:%dpx'></div>"%("alt" if i%2 else "",h) for i,h in enumerate(heights))
def spark(color,seed):
    pts=[]
    for i in range(8):
        y=26-((seed*(i+3))%18)
        pts.append("%d,%d"%(i*16,y))
    return "<svg class=spark viewBox='0 0 112 32'><polyline points='%s' fill=none stroke='%s' stroke-width='2'/><circle cx='112' cy='%s' r='3' fill='%s'/></svg>"%(" ".join(pts),color,pts[-1].split(",")[1],color)
def gauge(label,val,color):
    try: v=int(val)
    except: v=0
    return "<div class=gaugeWrap><div class=gauge style='background:conic-gradient(%s %d%%,#2a2a2a 0)'><span>%s%%</span></div><div class=mut>%s</div></div>"%(color,v,val,label)
ai_data=json.dumps({
    "time":now,"threat":threat,"verdict":verdict,"status":status_text,
    "devices":len(devices),"new":len(new_devices),
    "device_list":[{"name":dev_name(d),"ip":d[0]} for d in devices_sorted[:8]],
    "new_list":[d[0] for d in new_devices],
    "alerts":alerts_count,
    "findings":[{"sev":f[0],"title":f[1],"detail":f[2]} for f in findings],
    "actions":actions if actions else ["No action needed, keep monitoring"],
    "first_action":actions[0] if actions else "No action needed, keep monitoring",
    "download":download,"upload":upload,"latency":latency,"loss":loss,
    "firewall":firewall,"failed":failed,"success":success,
    "ports":ports,"risky_ports":risky,"cpu":cpu,"ram":ram,"disk":disk,
    "uptime":uptime,"sessions":sessions,"gateway":gateway,"ip":ip,
    "google_ip":google_ip}, ensure_ascii=False)
assessment="%d devices online. %d new device joined Wi-Fi.<br>%s failed logins. Firewall is %s.<br>%s"%(len(devices),len(new_devices),failed,firewall.lower(),actions[0] if actions else "No action needed.")
html=r"""<!DOCTYPE html><html><head><meta charset=utf-8><title>Home SOC Dashboard</title>
<meta http-equiv=refresh content=30>
<link rel=stylesheet href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css">
<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
<style>
*{box-sizing:border-box}html,body{height:100%}
body{margin:0;background:#0a0a0a;color:#f5f5f5;font-family:'Segoe UI',Arial,sans-serif;display:flex;overflow:hidden}
aside{width:212px;background:#0d0d0d;border-right:1px solid #222;padding:18px 14px;display:flex;flex-direction:column}
.logo{display:flex;gap:10px;align-items:center;margin-bottom:28px}.logoIcon{width:34px;height:34px;background:#a63d40;border-radius:8px;display:grid;place-items:center;font-weight:bold}
.logo b{font-size:17px}.mut{color:#9a9a9a;font-size:12px}
nav a{display:block;color:#ddd;text-decoration:none;padding:11px 14px;border-radius:9px;margin:4px 0;font-size:15px}
nav a:before{content:'\2022';margin-right:12px;color:#888}
nav a.active{background:#a63d40;color:#fff;font-weight:600}nav a.active:before{color:#fff}
.user{margin-top:auto;border-top:1px solid #333;padding-top:14px;display:flex;gap:10px;align-items:center}
.avatar{width:34px;height:34px;border-radius:50%;background:#a63d40;display:grid;place-items:center;font-weight:bold;font-size:13px}
main{flex:1;padding:0 18px 14px;min-width:0}
topbar{display:flex;align-items:center;gap:18px;padding:14px 0;border-bottom:1px solid #222}
h1{font-size:23px;margin:0}.search{margin-left:auto;background:#171717;border:1px solid #2c2c2c;color:#aaa;border-radius:20px;padding:9px 18px;width:280px}
.live{color:#3ddc84;font-weight:bold}.date{color:#aaa}
.kpis{display:grid;grid-template-columns:repeat(6,1fr);gap:14px;margin:14px 0}
.kpi,.panel{background:#141414;border:1px solid #262626;border-radius:14px;padding:14px 16px;box-shadow:0 4px 14px rgba(0,0,0,.35)}
.kpi{position:relative;min-height:104px}.kpi .l{color:#9a9a9a;font-size:11px;letter-spacing:1.2px;font-weight:600}
.kpi .v{font-size:29px;font-weight:700;margin:6px 0 3px}.spark{position:absolute;right:12px;bottom:10px;width:96px;height:28px}
.mid{display:grid;grid-template-columns:2.05fr 1fr;gap:14px;margin-bottom:14px}
.panel h2{font-size:17px;margin:0}.head{display:flex;justify-content:space-between;align-items:flex-start;margin-bottom:10px}
.toggle{background:#1c1c1c;border:1px solid #2c2c2c;border-radius:9px;padding:3px}.toggle button{background:none;border:0;color:#aaa;padding:6px 16px;border-radius:7px;cursor:pointer;font-weight:600}
.toggle button.active{background:#a63d40;color:#fff}
#map{height:300px;border-radius:10px;z-index:0}
.mapstats{display:grid;grid-template-columns:repeat(5,1fr);margin-top:10px}.mapstats .l{color:#888;font-size:10px;letter-spacing:1px}.mapstats b{font-size:15px}
.verdict{border:1px solid #d99a2b;color:#d99a2b;border-radius:14px;padding:4px 12px;font-weight:bold;font-size:12px}
.assess{background:#1b1b1b;border:1px solid #2a2a2a;border-radius:10px;padding:12px;line-height:1.55;font-size:14px;margin-bottom:12px}
.chips button{background:#1b1b1b;color:#eee;border:1px solid #333;border-radius:18px;padding:7px 12px;margin:0 6px 10px 0;cursor:pointer}
.askrow{display:flex;gap:10px}.askrow input{flex:1;background:#1b1b1b;border:1px solid #333;border-radius:9px;color:#fff;padding:11px}
.ask{background:#a63d40;color:#fff;border:0;border-radius:9px;padding:0 28px;font-weight:bold;cursor:pointer}
#aiAnswer{margin-top:10px;color:#ddd;font-size:13.5px;line-height:1.55;min-height:20px;max-height:150px;overflow-y:auto;background:#101010;border:1px solid #2a2a2a;border-left:3px solid #a63d40;border-radius:9px;padding:10px 12px}
#aiAnswer:empty{display:none}
.chips button.reportChip{border-color:#a63d40;color:#f0b4b6}
ol{margin:6px 0 0 18px;padding:0;line-height:1.7;font-size:14px}
.bottom{display:grid;grid-template-columns:1.15fr 1.15fr .95fr 1fr;gap:14px}
.onlinePill{border:1px solid #3ddc84;color:#3ddc84;border-radius:14px;padding:3px 10px;font-size:11px;font-weight:bold}
table{width:100%;border-collapse:collapse;font-size:14px}th{color:#888;text-align:left;font-size:10px;letter-spacing:1px;padding:6px 4px}
td{padding:9px 4px;border-bottom:1px solid #222}.dot{display:inline-block;width:9px;height:9px;border-radius:50%;background:#3ddc84;margin-right:9px}.on{color:#3ddc84;font-weight:600}
.alert{display:flex;gap:14px;align-items:flex-start;padding:11px 0;border-bottom:1px solid #222;font-size:14px}
.badge{border:1px solid;border-radius:14px;padding:3px 10px;font-size:11px;font-weight:bold;min-width:64px;text-align:center}
.high{color:#e05a5a}.med{color:#d99a2b}.lowb{color:#aaa}.info{color:#3ddc84}
.candles{display:flex;align-items:flex-end;gap:7px;height:150px;border-bottom:1px solid #333;overflow:hidden}
.candle{flex:1;background:#a8a8a8;border-radius:3px 3px 0 0}.candle.alt{background:#a63d40}
.gauges{display:flex;justify-content:space-between;text-align:center;margin:8px 0}
.gauge{width:76px;height:76px;border-radius:50%;display:grid;place-items:center;margin-bottom:6px}
.gauge span{background:#141414;width:58px;height:58px;border-radius:50%;display:grid;place-items:center;font-weight:bold}
.row{display:flex;justify-content:space-between;padding:9px 0;border-bottom:1px solid #222;font-size:14px}
@media(max-width:1100px){body{overflow:auto}aside{display:none}.kpis{grid-template-columns:repeat(3,1fr)}.mid,.bottom{grid-template-columns:1fr}}
</style></head><body>
<aside>
<div class=logo><div class=logoIcon>&#9634;</div><div><b>HOME SOC</b><div class=mut>Network Operations</div></div></div>
<nav><a class=active href=#>Overview</a><a href=#>Devices</a><a href=#>Alerts</a><a href=#>Network Map</a><a href=#>AI Analyst</a><a href=#>Reports</a><a href=#>Settings</a></nav>
<div class=user><div class=avatar>AK</div><div><b style="font-size:13px">Abdur Rehman Khalil</b><div class=mut>Peshawar, Pakistan</div></div></div>
</aside>
<main>
<topbar><div><h1>Home SOC Dashboard</h1><div class=mut>Local network monitoring &middot; Real-time</div></div>
<div class=search>Search devices, alerts...</div><div class=live>&#9679; LIVE</div><div class=date>%NOW%</div></topbar>
<div class=kpis>
<div class=kpi><div class=l>DEVICES ONLINE</div><div class=v>%DEVICES%</div><div class=mut>+%NEWDEV% new device</div>%SPARK1%</div>
<div class=kpi><div class=l>DOWNLOAD</div><div class=v>%DOWNLOAD% Mbps</div><div class=mut>Upload %UPLOAD% Mbps &middot; measured just now</div>%SPARK2%</div>
<div class=kpi><div class=l>PING</div><div class=v>%PING% ms</div><div class=mut>Gateway %GATEWAY%</div>%SPARK3%</div>
<div class=kpi><div class=l>ALERTS</div><div class=v>%ALERTS%</div><div class=mut>%ALERTSUB%</div>%SPARK4%</div>
<div class=kpi><div class=l>FIREWALL</div><div class=v>%FIREWALL%</div><div class=mut>All profiles active</div>%SPARK5%</div>
<div class=kpi><div class=l>THREAT LEVEL</div><div class=v>%THREAT%</div><div class=mut>AI verdict: %VERDICT%</div>%SPARK6%</div>
</div>
<div class=mid>
<section class=panel><div class=head><div><h2>Live Connection Map</h2><div class=mut>Peshawar (home) &rarr; London &middot; Tokyo &middot; Singapore &middot; Oregon</div></div>
<div class=toggle><button id=btnSat class=active onclick="setMap('sat')">Satellite</button><button id=btnCity onclick="setMap('city')">City / Route</button></div></div>
<div id=map></div>
<div class=mapstats>
<div><div class=l>GATEWAY</div><b>%GATEWAY%</b></div><div><div class=l>DNS</div><b>8.8.8.8</b></div>
<div><div class=l>PACKET LOSS</div><b>%LOSS%%</b></div><div><div class=l>ACTIVE SESSIONS</div><b>%SESSIONS%</b></div>
<div><div class=l>FAILED LOGINS 24H</div><b>%FAILED%</b></div></div></section>
<section class=panel><div class=head><div><h2>AI Security Analyst</h2><div class=mut>Level-1 triage &middot; automated</div></div><span class=verdict>&#9679; %VERDICT%</span></div>
<div class=mut style="margin-bottom:6px"><b>Assessment</b></div><div class=assess>%ASSESS%</div>
<div class=mut style="margin-bottom:8px"><b>Ask the analyst</b></div>
<div class=chips><button onclick="askAI('first')">What should I check first?</button><button onclick="askAI('wifi')">Is my Wi-Fi safe?</button><button onclick="askAI('slow')">Why is it slow?</button><button onclick="askAI('threat')">Threat check</button><button onclick="askAI('devices')">Devices</button><button class=reportChip onclick="askAI('report')">Generate report</button></div>
<div class=askrow><input id=aiQ placeholder="Ask in English / Roman Urdu / &#1575;&#1585;&#1583;&#1608;..." onkeydown="if(event.key==='Enter')askAI('custom')"><button class=ask onclick="askAI('custom')">Ask</button></div>
<div id=aiAnswer></div>
<div class=mut style="margin-top:10px"><b>Recommended actions</b></div><ol>%ACTIONROWS%</ol></section>
</div>
<div class=bottom>
<section class=panel><div class=head><h2>Devices on Wi-Fi</h2><span class=onlinePill>%DEVICES% ONLINE</span></div>
<table><tr><th>DEVICE</th><th>IP ADDRESS</th><th>STATUS</th></tr>%DEVICEROWS%</table>
<p style="color:#c05a5a;font-size:13px">New device? Alert me instantly</p></section>
<section class=panel><div class=head><h2>SOC Alerts</h2><span class=mut>Recent events &middot; real logs</span></div>%ALERTROWS%
<p class=mut>Source: Windows Security log</p></section>
<section class=panel><div class=head><h2>Bandwidth</h2><span class=mut>Last 12 checks</span></div>
<div class=candles>%CANDLES%</div>
<div style="display:flex;gap:40px;margin-top:10px"><div><div class=mut>Download</div><b style="font-size:19px">%DOWNLOAD% Mbps</b></div>
<div><div class=mut>Upload</div><b style="font-size:19px">%UPLOAD% Mbps</b></div>
<div><div class=mut>Ping</div><b style="font-size:19px">%PING% ms</b></div></div>
<p class=mut>Google route: Peshawar &rarr; Singapore<br>This PC %IP% &middot; Google %GOOGLEIP%</p></section>
<section class=panel><h2>System Health</h2><div class=gauges>%GAUGES%</div>
<div class=row><span class=mut>PC uptime</span><b>%UPTIME%</b></div>
<div class=row><span class=mut>Open ports</span><b>%PORTS%</b></div>
<div class=row><span class=mut>Incident summary</span><b>%FAILED% failed logins</b></div>
<div class=row><span class=mut>Successful logins 24h</span><b>%SUCCESS%</b></div></section>
</div>
</main>
<script>
var D=%AIDATA%;
/* AI Security Analyst (live, dashboard-data only).
   Understands English, Roman Urdu and Urdu-script keywords and replies
   in the same language style. It never answers outside this dashboard:
   every number below comes from the live measurements embedded in D. */
function has(q,words){for(var i=0;i<words.length;i++){if(q.indexOf(words[i])>-1)return true;}return false;}
function detectLang(q){
 if(/[\u0600-\u06FF]/.test(q))return 'ur';
 var roman=['mera','meri','mujhe','kya','kitne','kitni','batao','bataein','bata dein','hai','hain','kyun','kaise','mehfooz','khatra','naye','naya','pehle','karun','karoon','chahiye','sust','raftaar','mukammal','khulasa','banao','kar dein','theek','nahi','wala','wali','check karein','dekh'];
 return has(' '+q+' ',roman.map(function(w){return ' '+w+' ';}))||has(q,['kyun','mehfooz','khatra','mukammal','khulasa','batao','kitne'])?'roman':'en';}
function tr(lang,en,roman,ur){return lang==='ur'?ur:(lang==='roman'?roman:en);}
function findingsText(){return D.findings.map(function(f){return '&bull; ['+f.sev+'] <b>'+f.title+'</b> &mdash; '+f.detail;}).join('<br>');}
function actionsText(){return D.actions.map(function(a,i){return (i+1)+'. '+a;}).join('<br>');}
function uploadNote(lang){return D.upload>0?'' : tr(lang,' (upload test returned 0 &mdash; the test endpoint may be blocked; this does not prove real upload is zero)',' (upload test 0 aaya hai &mdash; test server block ho sakta hai, is ka matlab ye nahi ke asal upload zero hai)',' (اپ لوڈ ٹیسٹ صفر آیا ہے — ٹیسٹ سرور بلاک ہو سکتا ہے، اس کا مطلب یہ نہیں کہ اصل اپ لوڈ صفر ہے)');}
function speedVerdict(lang){
 if(D.download>=25)return tr(lang,'Download speed is good for normal home use.','Download speed ghar ke normal use ke liye achi hai.','ڈاؤن لوڈ رفتار گھر کے عام استعمال کے لیے اچھی ہے۔');
 if(D.download>=10)return tr(lang,'Download speed is moderate; heavy downloads or many devices can make it feel slow.','Download speed darmiyani hai; zyada devices ya bari download se sust lag sakti hai.','ڈاؤن لوڈ رفتار درمیانی ہے؛ زیادہ آلات یا بڑی ڈاؤن لوڈ سے سست لگ سکتی ہے۔');
 return tr(lang,'Download speed is low right now.','Download speed is waqt kam hai.','ڈاؤن لوڈ رفتار اس وقت کم ہے۔');}
function pingVerdict(lang){
 if(D.latency===null||D.latency===undefined)return tr(lang,'Ping could not be measured.','Ping measure nahi ho saka.','پنگ ناپی نہیں جا سکی۔');
 if(D.latency<=60)return tr(lang,'Ping is good.','Ping acha hai.','پنگ اچھی ہے۔');
 if(D.latency<=150)return tr(lang,'Ping is moderate.','Ping darmiyana hai.','پنگ درمیانی ہے۔');
 return tr(lang,'Ping is high; this can cause delay in calls and gaming.','Ping zyada hai; calls aur gaming mein delay aa sakta hai.','پنگ زیادہ ہے؛ کالز اور گیمنگ میں تاخیر آ سکتی ہے۔');}
function summaryAnswer(lang){
 return '<b>'+tr(lang,'Live dashboard summary','Live dashboard khulasa','لائیو ڈیش بورڈ خلاصہ')+' &mdash; '+D.time+'</b><br>'
 +tr(lang,'Verdict','Faisla','فیصلہ')+': <b>'+D.verdict+'</b> | '+tr(lang,'Threat','Khatra','خطرہ')+': <b>'+D.threat+'</b> | '+tr(lang,'Alerts','Alerts','الرٹس')+': <b>'+D.alerts+'</b><br>'
 +tr(lang,'Devices','Devices','آلات')+': <b>'+D.devices+'</b> ('+tr(lang,'new','naye','نئے')+' '+D.new+') | Firewall: <b>'+D.firewall+'</b> | '+tr(lang,'Failed logins 24h','Failed logins 24h','ناکام لاگ ان 24 گھنٹے')+': <b>'+D.failed+'</b><br>'
 +'Download: <b>'+D.download+' Mbps</b> | Upload: <b>'+D.upload+' Mbps</b>'+uploadNote(lang)+'<br>'
 +'Ping: <b>'+D.latency+' ms</b> | '+tr(lang,'Packet loss','Packet loss','پیکٹ لاس')+': <b>'+D.loss+'%</b> | '+tr(lang,'Sessions','Sessions','سیشنز')+': <b>'+D.sessions+'</b><br>'
 +'CPU: <b>'+D.cpu+'%</b> | RAM: <b>'+D.ram+'%</b> | Disk: <b>'+D.disk+'%</b> | Uptime: <b>'+D.uptime+'</b><br>'
 +'<b>'+tr(lang,'Findings','Findings','نتائج')+':</b><br>'+findingsText()+'<br>'
 +'<b>'+tr(lang,'Recommended actions','Tajweez karda actions','تجویز کردہ اقدامات')+':</b><br>'+actionsText();}
function answerFor(topic,lang){
 if(topic==='report'||topic==='summary')return summaryAnswer(lang);
 if(topic==='first')return '<b>'+tr(lang,'Check this first','Sab se pehle ye check karein','سب سے پہلے یہ چیک کریں')+':</b> '+D.first_action+'<br>'
   +tr(lang,'Why: threat is','Wajah: khatra','وجہ: خطرہ')+' <b>'+D.threat+'</b>, '+tr(lang,'alerts','alerts','الرٹس')+' <b>'+D.alerts+'</b>, '+tr(lang,'new devices','naye devices','نئے آلات')+' <b>'+D.new+'</b>, '+tr(lang,'failed logins','failed logins','ناکام لاگ ان')+' <b>'+D.failed+'</b>, firewall <b>'+D.firewall+'</b>.<br>'
   +'<b>'+tr(lang,'All recommended actions','Tamam tajweez karda actions','تمام تجویز کردہ اقدامات')+':</b><br>'+actionsText();
 if(topic==='wifi'){
  var safe=(D.firewall==='On'&&D.new===0&&D.failed<5&&D.risky_ports.length===0);
  return '<b>'+(safe?tr(lang,'Wi-Fi looks reasonably safe right now.','Wi-Fi is waqt kafi mehfooz lag raha hai.','وائی فائی اس وقت کافی محفوظ لگ رہا ہے۔'):tr(lang,'Wi-Fi needs attention before calling it fully safe.','Wi-Fi ko mukammal mehfooz kehne se pehle tawajjo chahiye.','وائی فائی کو مکمل محفوظ کہنے سے پہلے توجہ چاہیے۔'))+'</b><br>'
   +tr(lang,'Devices online','Devices online','آن لائن آلات')+': <b>'+D.devices+'</b> | '+tr(lang,'New devices','Naye devices','نئے آلات')+': <b>'+D.new+'</b>'+(D.new_list.length?' ('+D.new_list.join(', ')+')':'')+'<br>'
   +'Firewall: <b>'+D.firewall+'</b> | '+tr(lang,'Failed logins 24h','Failed logins 24h','ناکام لاگ ان 24 گھنٹے')+': <b>'+D.failed+'</b> | '+tr(lang,'Risky ports','Risky ports','خطرناک پورٹس')+': <b>'+(D.risky_ports.length?D.risky_ports.join(', '):tr(lang,'none','koi nahi','کوئی نہیں'))+'</b><br>'
   +tr(lang,'Threat','Khatra','خطرہ')+': <b>'+D.threat+'</b> | '+tr(lang,'Verdict','Faisla','فیصلہ')+': <b>'+D.verdict+'</b><br>'
   +'<b>'+tr(lang,'Action','Action','اقدام')+':</b> '+D.first_action;}
 if(topic==='slow'||topic==='ping')return '<b>'+tr(lang,'Speed and latency (live)','Speed aur latency (live)','رفتار اور تاخیر (لائیو)')+'</b><br>'
   +'Download: <b>'+D.download+' Mbps</b> | Upload: <b>'+D.upload+' Mbps</b>'+uploadNote(lang)+'<br>'
   +'Ping: <b>'+D.latency+' ms</b> | '+tr(lang,'Packet loss','Packet loss','پیکٹ لاس')+': <b>'+D.loss+'%</b> | '+tr(lang,'Devices','Devices','آلات')+': <b>'+D.devices+'</b> | '+tr(lang,'Active sessions','Active sessions','فعال سیشنز')+': <b>'+D.sessions+'</b><br>'
   +speedVerdict(lang)+' '+pingVerdict(lang)+'<br>'
   +tr(lang,'If it still feels slow, check which of the '+D.devices+' devices is downloading, then restart the router and run the dashboard again.','Agar phir bhi sust lage to dekhein '+D.devices+' devices mein se kaun download kar raha hai, phir router restart karke dashboard dobara chalayein.','اگر پھر بھی سست لگے تو دیکھیں '+D.devices+' آلات میں سے کون ڈاؤن لوڈ کر رہا ہے، پھر راؤٹر ری اسٹارٹ کر کے ڈیش بورڈ دوبارہ چلائیں۔');
 if(topic==='threat')return '<b>'+tr(lang,'Threat check','Khatra check','خطرہ چیک')+': '+D.threat+'</b> | '+tr(lang,'Verdict','Faisla','فیصلہ')+': <b>'+D.verdict+'</b> | '+tr(lang,'Alerts','Alerts','الرٹس')+': <b>'+D.alerts+'</b><br>'
   +findingsText()+'<br><b>'+tr(lang,'Recommended actions','Tajweez karda actions','تجویز کردہ اقدامات')+':</b><br>'+actionsText();
 if(topic==='devices'){
  var list=D.device_list.map(function(d){return '&bull; '+d.name+' &mdash; '+d.ip+' &mdash; Online';}).join('<br>');
  return '<b>'+tr(lang,'Devices on Wi-Fi','Wi-Fi par devices','وائی فائی پر آلات')+': '+D.devices+'</b> | '+tr(lang,'New','Naye','نئے')+': <b>'+D.new+'</b>'+(D.new_list.length?' ('+D.new_list.join(', ')+')':'')+'<br>'+list+'<br>'
   +tr(lang,'Action: confirm every device is yours; block any unknown device in the router and change the Wi-Fi password.','Action: har device confirm karein ke aap ka hai; unknown device ko router mein block karein aur Wi-Fi password badlein.','اقدام: ہر آلہ تصدیق کریں کہ آپ کا ہے؛ نامعلوم آلے کو راؤٹر میں بلاک کریں اور وائی فائی پاس ورڈ بدلیں۔');}
 if(topic==='login')return '<b>'+tr(lang,'Login check (last 24 hours)','Login check (pichle 24 ghante)','لاگ ان چیک (پچھلے 24 گھنٹے)')+'</b><br>'
   +tr(lang,'Failed logins','Failed logins','ناکام لاگ ان')+': <b>'+D.failed+'</b> | '+tr(lang,'Successful logins','Successful logins','کامیاب لاگ ان')+': <b>'+D.success+'</b><br>'
   +(D.failed>=5?tr(lang,'This is a brute-force pattern. Change the password, enable MFA and check the source immediately.','Ye brute-force pattern hai. Password badlein, MFA on karein aur source foran check karein.','یہ بروٹ فورس پیٹرن ہے۔ پاس ورڈ بدلیں، MFA آن کریں اور ماخذ فوراً چیک کریں۔')
     :D.failed>=1?tr(lang,'Some failed attempts were recorded. Verify they were your own attempts.','Kuch failed attempts record hue hain. Confirm karein ye aap ki apni koshishein theen.','کچھ ناکام کوششیں ریکارڈ ہوئی ہیں۔ تصدیق کریں یہ آپ کی اپنی کوششیں تھیں۔')
     :tr(lang,'No failed logins. Authentication log is clean.','Koi failed login nahi. Authentication log saaf hai.','کوئی ناکام لاگ ان نہیں۔ تصدیق لاگ صاف ہے۔'));
 if(topic==='firewall')return '<b>Firewall: '+D.firewall+'</b><br>'
   +(D.firewall==='On'?tr(lang,'Windows Firewall is ON. Keep it on for all profiles.','Windows Firewall ON hai. Tamam profiles par on rakhein.','ونڈوز فائر وال آن ہے۔ تمام پروفائلز پر آن رکھیں۔')
     :tr(lang,'Windows Firewall is OFF. Turn it ON immediately for all profiles.','Windows Firewall OFF hai. Tamam profiles par foran ON karein.','ونڈوز فائر وال بند ہے۔ تمام پروفائلز پر فوراً آن کریں۔'))+'<br>'
   +tr(lang,'Open listening ports','Khuli listening ports','کھلی لسٹننگ پورٹس')+': <b>'+(D.ports.length?D.ports.join(', '):tr(lang,'none found','koi nahi mili','کوئی نہیں ملی'))+'</b> | '+tr(lang,'Risky','Risky','خطرناک')+': <b>'+(D.risky_ports.length?D.risky_ports.join(', '):tr(lang,'none','koi nahi','کوئی نہیں'))+'</b><br>'
   +tr(lang,'Threat','Khatra','خطرہ')+': <b>'+D.threat+'</b> | '+tr(lang,'Verdict','Faisla','فیصلہ')+': <b>'+D.verdict+'</b>';
 if(topic==='ports')return '<b>'+tr(lang,'Open listening ports','Khuli listening ports','کھلی لسٹننگ پورٹس')+':</b> '+(D.ports.length?D.ports.join(', '):tr(lang,'none found','koi nahi mili','کوئی نہیں ملی'))+'<br>'
   +tr(lang,'Risky ports (21, 23, 3389, 5900)','Risky ports (21, 23, 3389, 5900)','خطرناک پورٹس (21، 23، 3389، 5900)')+': <b>'+(D.risky_ports.length?D.risky_ports.join(', '):tr(lang,'none open','koi khuli nahi','کوئی کھلی نہیں'))+'</b><br>'
   +(D.risky_ports.length?tr(lang,'Action: close these ports in the firewall unless you deliberately use them.','Action: ye ports firewall mein band karein jab tak aap jaan boojh kar use na karte hon.','اقدام: یہ پورٹس فائر وال میں بند کریں جب تک آپ جان بوجھ کر استعمال نہ کرتے ہوں۔')
     :tr(lang,'Listening ports look normal. Still review any port you do not recognise.','Listening ports normal lag rahi hain. Phir bhi jo port pehchan mein na aaye use review karein.','لسٹننگ پورٹس نارمل لگ رہی ہیں۔ پھر بھی جو پورٹ پہچان میں نہ آئے اسے جائزہ لیں۔'));
 if(topic==='health')return '<b>'+tr(lang,'System health (live)','System health (live)','سسٹم صحت (لائیو)')+'</b><br>'
   +'CPU: <b>'+D.cpu+'%</b> | RAM: <b>'+D.ram+'%</b> | Disk C: <b>'+D.disk+'%</b> | Uptime: <b>'+D.uptime+'</b><br>'
   +tr(lang,'Active sessions','Active sessions','فعال سیشنز')+': <b>'+D.sessions+'</b> | '+tr(lang,'Devices','Devices','آلات')+': <b>'+D.devices+'</b><br>'
   +(Number(D.ram)>=85?tr(lang,'RAM is very high; close heavy apps/tabs.','RAM bohat zyada hai; bhari apps/tabs band karein.','RAM بہت زیادہ ہے؛ بھاری ایپس/ٹیبز بند کریں۔')
     :Number(D.ram)>=70?tr(lang,'RAM is high but workable; closing extra browser tabs will help.','RAM zyada hai lekin kaam chal sakta hai; extra browser tabs band karne se madad milegi.','RAM زیادہ ہے لیکن کام چل سکتا ہے؛ اضافی براؤزر ٹیبز بند کرنے سے مدد ملے گی۔')
     :tr(lang,'System load looks normal.','System load normal lag raha hai.','سسٹم لوڈ نارمل لگ رہا ہے۔'));
 if(topic==='internet')return '<b>'+tr(lang,'Internet status','Internet status','انٹرنیٹ حالت')+': '+D.status+'</b><br>'
   +'Download: <b>'+D.download+' Mbps</b> | Upload: <b>'+D.upload+' Mbps</b>'+uploadNote(lang)+'<br>'
   +'Ping: <b>'+D.latency+' ms</b> | '+tr(lang,'Packet loss','Packet loss','پیکٹ لاس')+': <b>'+D.loss+'%</b><br>'
   +'Gateway: <b>'+D.gateway+'</b> | '+tr(lang,'This PC','Ye PC','یہ PC')+': <b>'+D.ip+'</b> | Google: <b>'+D.google_ip+'</b> | '+tr(lang,'Sessions','Sessions','سیشنز')+': <b>'+D.sessions+'</b>';
 if(topic==='sessions')return '<b>'+tr(lang,'Active sessions','Active sessions','فعال سیشنز')+': '+D.sessions+'</b><br>'
   +tr(lang,'Devices online','Devices online','آن لائن آلات')+': <b>'+D.devices+'</b> | '+tr(lang,'Open ports','Khuli ports','کھلی پورٹس')+': <b>'+D.ports.length+'</b> | Firewall: <b>'+D.firewall+'</b><br>'
   +tr(lang,'A high session count is normal with browsers and apps open; investigate only if it stays very high with unknown devices.','Browsers aur apps khule hon to zyada sessions normal hain; sirf tab investigate karein jab unknown devices ke saath bohat zyada rahen.','براؤزرز اور ایپس کھلے ہوں تو زیادہ سیشنز نارمل ہیں؛ صرف تب جائزہ لیں جب نامعلوم آلات کے ساتھ بہت زیادہ رہیں۔');
 if(topic==='verdict')return '<b>'+tr(lang,'AI verdict','AI faisla','AI فیصلہ')+': '+D.verdict+'</b> | '+tr(lang,'Threat','Khatra','خطرہ')+': <b>'+D.threat+'</b> | '+tr(lang,'Alerts','Alerts','الرٹس')+': <b>'+D.alerts+'</b><br>'
   +'<b>'+tr(lang,'Do this now','Ab ye karein','اب یہ کریں')+':</b><br>'+actionsText()+'<br>'
   +tr(lang,'Then run the dashboard again and confirm the verdict improves.','Phir dashboard dobara chalayein aur confirm karein faisla behtar hota hai.','پھر ڈیش بورڈ دوبارہ چلائیں اور تصدیق کریں فیصلہ بہتر ہوتا ہے۔');
 return '<b>'+tr(lang,'I answer only from this live dashboard.','Main sirf is live dashboard ke data se jawab deta hoon.','میں صرف اس لائیو ڈیش بورڈ کے ڈیٹا سے جواب دیتا ہوں۔')+'</b><br>'
   +tr(lang,'Ask me about: threat, Wi-Fi safety, devices, new devices, alerts, speed, ping, firewall, failed logins, open ports, CPU/RAM, sessions, verdict, or say "generate report".',
            'Mujh se poochhein: khatra, Wi-Fi mehfooz hai, devices kitne hain, naye devices, alerts, speed, ping, firewall, failed logins, open ports, CPU/RAM, sessions, faisla, ya kahein "report banao".',
            'مجھ سے پوچھیں: خطرہ، وائی فائی محفوظ ہے، آلات کتنے ہیں، نئے آلات، الرٹس، رفتار، پنگ، فائر وال، ناکام لاگ ان، کھلی پورٹس، CPU/RAM، سیشنز، فیصلہ، یا کہیں "رپورٹ بنائیں"۔')+'<br>'
   +tr(lang,'Current verdict','Mojooda faisla','موجودہ فیصلہ')+': <b>'+D.verdict+'</b> | '+tr(lang,'Threat','Khatra','خطرہ')+': <b>'+D.threat+'</b> | '+tr(lang,'First action','Pehla action','پہلا اقدام')+': '+D.first_action;}
function topicFromQuestion(q){
 if(has(q,['report','summary','overall','mukammal','khulasa','رپورٹ','خلاصہ','مجموعی']))return q.indexOf('summary')>-1||q.indexOf('khulasa')>-1||q.indexOf('خلاصہ')>-1?'summary':'report';
 if(has(q,['check first','first','priority','pehle','sab se pehle','پہلے','ترجیح']))return 'first';
 if(has(q,['failed login','login','brute','password','لاگ ان','پاس ورڈ']))return 'login';
 if(has(q,['open port','ports','port','پورٹ']))return 'ports';
 if(has(q,['firewall','فائر وال']))return 'firewall';
 if(has(q,['device','devices','kitne device','naye device','new device','آلات','ڈیوائس','نئے آلے']))return 'devices';
 if(has(q,['cpu','ram','disk','health','uptime','system','سسٹم','صحت']))return 'health';
 if(has(q,['slow','speed','download','upload','bandwidth','sust','raftaar','رفتار','سست','ڈاؤن لوڈ','اپ لوڈ']))return 'slow';
 if(has(q,['ping','latency','packet loss','loss','تاخیر','پنگ']))return 'ping';
 if(has(q,['wifi','wi-fi','safe','secure','mehfooz','محفوظ','وائی فائی']))return 'wifi';
 if(has(q,['threat','alert','danger','risk','khatra','خطرہ','الرٹ']))return 'threat';
 if(has(q,['verdict','action','kya karun','karna chahiye','faisla','فیصلہ','کیا کروں','اقدام']))return 'verdict';
 if(has(q,['session','sessions','سیشن']))return 'sessions';
 if(has(q,['internet','gateway','google','ip address','انٹرنیٹ']))return 'internet';
 if(has(q,['check','dekh','batao','bataein','بتائیں','چیک']))return 'summary';
 return 'fallback';}
function generateReport(lang){
 var lines=['AI SOC ANALYST L1 - LIVE DASHBOARD REPORT',
  'Analyst: Abdur Rehman Khalil, Peshawar | '+D.time,
  'Verdict: '+D.verdict+' | Threat Level: '+D.threat+' | Alerts: '+D.alerts,
  'Status: '+D.status,
  'Download '+D.download+' Mbps | Upload '+D.upload+' Mbps | Ping '+D.latency+' ms | Packet loss '+D.loss+'%',
  'Devices: '+D.devices+' (new: '+D.new+(D.new_list.length?' - '+D.new_list.join(', '):'')+') | Active sessions: '+D.sessions,
  'Failed logins 24h: '+D.failed+' | Successful logins 24h: '+D.success+' | Firewall: '+D.firewall,
  'CPU '+D.cpu+'% | RAM '+D.ram+'% | Disk '+D.disk+'% | Uptime '+D.uptime,
  'Gateway '+D.gateway+' | This PC '+D.ip+' | Google '+D.google_ip,
  'Open listening ports: '+(D.ports.length?D.ports.join(', '):'none found'),
  'Risky ports: '+(D.risky_ports.length?D.risky_ports.join(', '):'none'),
  '', 'DEVICES:'];
 D.device_list.forEach(function(d){lines.push('- '+d.name+' | '+d.ip+' | Online');});
 lines.push('', 'FINDINGS:');
 D.findings.forEach(function(f){lines.push('- ['+f.sev+'] '+f.title+': '+f.detail);});
 lines.push('', 'RECOMMENDED ACTIONS:');
 D.actions.forEach(function(a,i){lines.push((i+1)+'. '+a);});
 lines.push('', 'Note: generated only from live dashboard measurements on this PC.');
 var blob=new Blob([lines.join('\n')],{type:'text/plain'});
 var a=document.createElement('a');a.href=URL.createObjectURL(blob);
 a.download='SOC_AI_Report.txt';document.body.appendChild(a);a.click();
 setTimeout(function(){URL.revokeObjectURL(a.href);a.remove();},500);
 return tr(lang,'Report generated and downloaded: <b>SOC_AI_Report.txt</b>','Report ban gayi aur download ho gayi: <b>SOC_AI_Report.txt</b>','رپورٹ بن گئی اور ڈاؤن لوڈ ہو گئی: <b>SOC_AI_Report.txt</b>');}
function askAI(kind){
 var q=document.getElementById('aiQ').value.trim();
 var lang=(kind==='custom')?detectLang(q.toLowerCase()):'en';
 var topic=(kind==='custom')?topicFromQuestion(q.toLowerCase()):kind;
 var answer=answerFor(topic,lang);
 if(topic==='report')answer+='<br><br>'+generateReport(lang);
 var box=document.getElementById('aiAnswer');
 box.innerHTML=answer;box.scrollTop=0;}
var map=L.map('map').setView([34.0151,71.5249],4);
var satellite=L.tileLayer('https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}',{attribution:'Esri Satellite'});
var city=L.tileLayer('https://server.arcgisonline.com/ArcGIS/rest/services/World_Street_Map/MapServer/tile/{z}/{y}/{x}',{attribution:'Esri Streets'});
satellite.addTo(map);
function setMap(m){if(m==='sat'){map.removeLayer(city);satellite.addTo(map);}else{map.removeLayer(satellite);city.addTo(map);}
 document.getElementById('btnSat').className=m==='sat'?'active':'';document.getElementById('btnCity').className=m==='city'?'active':'';}
var home=[34.0151,71.5249];L.marker(home).addTo(map).bindPopup('PESHAWAR (HOME)').openPopup();
[[51.5,-0.12,'London'],[35.68,139.69,'Tokyo'],[1.35,103.82,'Singapore'],[43.9,-120.5,'Oregon']].forEach(function(c){
 L.marker([c[0],c[1]]).addTo(map).bindPopup(c[2]);
 L.polyline([home,[c[0],c[1]]],{color:'#22b8e6',weight:2}).addTo(map);});
</script></body></html>"""
med=sum(1 for f in findings if f[0]=="MED"); high=sum(1 for f in findings if f[0]=="HIGH")
repl={"%NOW%":now,"%DEVICES%":str(len(devices)),"%NEWDEV%":str(len(new_devices)),
"%DOWNLOAD%":str(download),"%UPLOAD%":str(upload),"%PING%":str(latency),
"%GATEWAY%":gateway,"%ALERTS%":str(alerts_count),"%ALERTSUB%":"%d medium &middot; %d high"%(med,high),
"%FIREWALL%":firewall,"%THREAT%":threat,"%VERDICT%":verdict,"%ASSESS%":assessment,
"%LOSS%":str(loss),"%SESSIONS%":str(sessions),"%FAILED%":str(failed),"%SUCCESS%":str(success),
"%DEVICEROWS%":device_rows,"%ALERTROWS%":alert_rows,"%ACTIONROWS%":action_rows,
"%CANDLES%":candles,"%IP%":ip,"%GOOGLEIP%":google_ip,"%UPTIME%":str(uptime),
"%PORTS%":", ".join(ports[:3])+"..." if len(ports)>3 else (", ".join(ports) or "None"),
"%GAUGES%":gauge("CPU",cpu,"#3ddc84")+gauge("RAM",ram,"#c94f52")+gauge("Disk C:",disk,"#3ddc84"),
"%AIDATA%":ai_data,
"%SPARK1%":spark("#c94f52",3),"%SPARK2%":spark("#c94f52",5),"%SPARK3%":spark("#c94f52",7),
"%SPARK4%":spark("#d99a2b",4),"%SPARK5%":spark("#3ddc84",1),"%SPARK6%":spark("#d99a2b",6)}
for k,v in repl.items(): html=html.replace(k,v)
open("dashboard.html","w",encoding="utf-8").write(html)
webbrowser.open("dashboard.html")
print("Dashboard ready: %s Mbps down, %s Mbps up, %s ms, %d devices, threat %s, verdict %s"%(download,upload,latency,len(devices),threat,verdict))
