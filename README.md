# Home SOC Dashboard

**Abdur Rehman Khalil · Peshawar, Pakistan**

My first SOC project — a Security Operations Center dashboard that monitors my home network in real time with Python, with an AI Security Analyst panel for Level-1 triage and professional SOC report generation.

**Live website:** https://abdur-rehman-khalil.github.io/home-soc-dashboard/  
**GitHub:** https://github.com/abdur-rehman-khalil/home-soc-dashboard  
**Portfolio:** https://abdur-rehman-khalil.github.io/

![Overview](screenshots/01_Overview.png)

## Features

- **Overview** — devices online, new devices, alerts, download/upload speed, ping, firewall status, threat level, live connection map, AI Security Analyst, bandwidth, system health
- **Devices** — Wi-Fi device list with IP addresses, search and filter
- **Alerts** — security alerts with severity filter
- **Network Map** — live satellite and city/route map views (Esri, no API key), Peshawar to London / Tokyo / Singapore / Oregon routes
- **AI Analyst** — step-by-step questions (What should I check first? Is my Wi-Fi safe? Why is it slow? Threat check, Devices, Generate report), answers only from live dashboard data, in English / Roman Urdu / Urdu
- **Reports** — professional AI SOC Analyst L1 report generated in one click (`SOC_AI_Report.txt`): verdict, threat level, findings with evidence, devices, open ports, recommended actions
- **Settings** — solid colour accent dropdown (Solid Maroon default), default map choice, layout and notification options
- **Search bar** — filters devices and alerts, jumps to the right page
- Real-time measurements on my own Windows PC: download/upload speed, ping, packet loss, ARP devices, active sessions, open listening ports, firewall state, failed/successful logins (Windows Security log 4625/4624), CPU / RAM / disk / uptime — no fake numbers

## Screenshots

### 1. Overview
![Overview](screenshots/01_Overview.png)

### 2. Devices
![Devices](screenshots/02_Devices.png)

### 3. Alerts
![Alerts](screenshots/03_Alerts.png)

### 4. Network Map
![Network Map](screenshots/04_Network_Map.png)

### 5. AI Analyst
![AI Analyst](screenshots/05_AI_Analyst.png)

### 6. Reports
![Reports](screenshots/06_Reports.png)

### 7. Settings
![Settings](screenshots/07_Settings.png)

## How I built it — step by step

1. **Planned the dashboard** — SOC monitoring for my home network: devices, speed, ping, firewall, alerts, threat level, map, and AI triage.
2. **Installed Python on Windows** and created the project folder and `dashboard.py`.
3. **Live measurements in Python** — hostname/IP, gateway, ping latency and packet loss, real timed download/upload speed tests, ARP device discovery, `netstat` active sessions and open ports, firewall state, Windows Security failed/successful logins, CPU/RAM/disk/uptime.
4. **Built the dashboard page** — Python generates `dashboard.html` and opens it in the browser; it refreshes with fresh measurements.
5. **Added the live map** — Leaflet with Esri satellite imagery and Esri street/city map, switchable, centred on Peshawar with route lines.
6. **Added the AI Security Analyst** — local rule-based L1 triage from the live data only: verdict (ALL CLEAR / MONITOR / ESCALATE TO L2), findings with evidence, recommended actions, and question answering in English / Roman Urdu / Urdu.
7. **Added report generation** — one click downloads a professional `SOC_AI_Report.txt` (see the sample report in this repo).
8. **Designed the final website** — professional black / Solid Maroon enterprise theme, sidebar pages (Overview, Devices, Alerts, Network Map, AI Analyst, Reports, Settings), search bar, solid colour accent dropdown.
9. **Launched it live** on GitHub Pages: https://abdur-rehman-khalil.github.io/home-soc-dashboard/
10. **Checked it properly** — every page, map, AI answers, report download, colours and layout verified before publishing.

## Run it yourself

```bash
python dashboard.py
```

It measures your own PC/network live and opens `dashboard.html` in your browser. Refreshes every 30 seconds. "Generate report" downloads `SOC_AI_Report.txt`.

## Sample SOC report

See [`SOC_AI_Report.txt`](SOC_AI_Report.txt) — a real report generated from live measurements on my PC on 30 Dec 2026: verdict MONITOR, threat Medium, 12 devices, firewall On, no failed logins, no risky ports.

## What I learned

How SOC monitoring, alert triage and incident documentation work in practice: collecting live evidence, judging severity, deciding ALL CLEAR / MONITOR / ESCALATE TO L2, and writing a professional report with findings and recommended actions.

---

Abdur Rehman Khalil · Aspiring SOC Analyst · Peshawar, Pakistan  
Portfolio: https://abdur-rehman-khalil.github.io/
