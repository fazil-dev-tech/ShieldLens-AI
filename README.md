<div align="center">

<img src="docs/assets/hero-banner.svg" alt="ShieldLens AI — Real-Time Chat, Email &amp; Web Threat Inspector" width="100%" />

<br />

# 🛡️ ShieldLens AI
### Real-Time Chat, Email & Web Threat Inspector

[![Chrome Extension](https://img.shields.io/badge/Chrome_Extension-Manifest_V3-4285F4?logo=googlechrome&logoColor=white)](https://developer.chrome.com/docs/extensions/mv3/)
[![VirusTotal API](https://img.shields.io/badge/VirusTotal_API-v3_Integrated-3949AB?logo=virustotal&logoColor=white)](https://www.virustotal.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-WhatsApp%20%7C%20Telegram%20%7C%20Instagram%20%7C%20Gmail-0EA5E9)](#supported-platforms)
[![Security Audited](https://img.shields.io/badge/Tests-100%25%20Passed-10B981)](#-automated-verification--edge-case-testing)

<p align="center">
  <b>Active client-side cybersecurity lens that continuously inspects incoming messages, hyperlinks, and file transfers in real-time. Fuses zero-latency local heuristics with 70+ cloud antivirus engines via VirusTotal API v3.</b>
</p>

</div>

---

## 📌 Overview

**ShieldLens AI** is an advanced browser extension (Manifest V3) engineered to protect users from social engineering attacks, phishing, credential harvesting, and malware delivery happening inside web-based communication platforms.

When attackers send fake bank KYC messages, Trojanized Android APK packages (`.apk`), typosquatted phishing links, or crypto doubling scams, ShieldLens instantly:
1. **Detects the threat in real-time (sub-80ms)** as the message arrives on your screen.
2. **Highlights the message bubble in vibrant pulsing RED** with an inline `🚨 THREAT` or `🚨 UNTRUSTED APK` alert badge.
3. **Displays an interactive glassmorphic threat breakdown** on hover with risk scores and vendor detections.
4. **Physically arrests clicks** on dangerous links and APK download buttons via a full-screen **Security Interception Modal**.
5. **Tags verified safe links with subtle GREEN checkmarks** (`✓ SAFE`), consuming **0 cloud API quota**.

---

## 🚀 Architecture Blueprint

```
┌─────────────────────────────────────────────────────────────────────────┐
│                   USER'S SCREEN / BROWSER RUNTIME                       │
│  (WhatsApp Web | Telegram Web | Instagram Direct | Gmail | Any Web URL) │
└────────────────────────────────────┬────────────────────────────────────┘
                                     │
                                     ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  CORE 1: REAL-TIME DOM OBSERVER & EXTRACTOR                             │
│  • MutationObserver: Hooks new incoming messages instantaneously        │
│  • IntersectionObserver: Only scans visible screen area (0% CPU lag)    │
│  • Extractor: Pulls URLs, Text messages, and File attachments (.apk)    │
└────────────────────────────────────┬────────────────────────────────────┘
                                     │
                                     ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  CORE 2: DUAL-TIER THREAT DETECTION PIPELINE                            │
│                                                                         │
│  ┌─────────────────────────────────┐   ┌─────────────────────────────┐  │
│  │ TIER 1: INSTANT OFFLINE ENGINE  │   │ TIER 2: VIRUSTOTAL API v3   │  │
│  │ • Typosquatting (paypa1.com)    │   │ • 70+ Antivirus Engines     │  │
│  │ • Punycode / Homoglyph tricks   │   │ • 500 scans/day quota cache │  │
│  │ • Scam NLP (OTP, Urgency, Wire) │   │ • Scans suspicious URLs     │  │
│  │ • APK & Dangerous Files detector│   │ • Scans APK download links  │  │
│  └────────────────┬────────────────┘   └──────────────┬──────────────┘  │
└───────────────────┼───────────────────────────────────┼─────────────────┘
                    └─────────────────┬─────────────────┘
                                      ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  CORE 3: RISK SCORING & DECISION MATRIX                                 │
│  • Score 0 – 29:   SAFE        ──▶ 🟢 GREEN Highlight + Verified Badge  │
│  • Score 30 – 59:  CAUTION     ──▶ 🟡 AMBER Highlight + Warning Badge   │
│  • Score 60 – 100: MALICIOUS   ──▶ 🔴 RED Glow + Threat Alert Badge     │
└─────────────────────────────────────┬───────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  CORE 4: VISUAL OVERLAY & CLICK INTERCEPTION                            │
│  • Injects glowing borders & badges directly on chat bubbles / links    │
│  • Interactive Tooltip: Shows Risk Score + VirusTotal Antivirus Stats   │
│  • Click Interceptor: STOPS accidental downloads of APKs or bad links   │
└─────────────────────────────────────┬───────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  CONTROL PANEL: POPUP DASHBOARD                                         │
│  • Real-time protection ON/OFF toggle                                   │
│  • Live Counters: Scanned Messages, Threats Blocked, Safe Links         │
│  • VirusTotal Daily Quota Gauge (e.g., 23 / 500 scans used today)       │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## 🌐 Supported Platforms

| Platform | Target Selectors | Protected Attack Vectors |
| :--- | :--- | :--- |
| **WhatsApp Web** (`web.whatsapp.com`) | `div[data-pre-plain-text]`, `.copyable-text`, `.message-in` | Fake Bank KYC APKs, OTP theft, malicious group links |
| **Telegram Web** (`web.telegram.org`) | `.message-content`, `.bubble-content`, `.text-content` | Crypto doubling bots, fake airdrops, executable payloads |
| **Instagram Direct** (`instagram.com`) | `div[role="row"]`, `div[dir="auto"]` | Fake brand collaboration phishing, password reset traps |
| **Gmail / Outlook** (`mail.google.com`) | `.a3s.aiL`, `.wide-content-host` | Invoice fraud, urgent wire transfers, spoofed PayPal alerts |
| **Any Web URL** | `a[href]`, `p`, `div.comment` | Typosquatted brand domains, deceptive download buttons |

---

## 🔬 Multi-Vector Threat Intelligence Engine

### 1. Instant Offline Heuristics (0ms Latency):
* **Brand Typosquatting & Impersonation:** Computes Levenshtein and Jaro-Winkler string similarity against 100+ targeted services (PayPal, WhatsApp, Netflix, Amazon, Apple, Banking & Crypto institutions) to catch domains like `paypa1.com` or `whatsapp-security.xyz`.
* **Punycode & Homoglyph Attacks:** Detects deceptive Unicode/Cyrillic character substitutions (e.g. `gооgle.com` using Cyrillic 'о' or `xn--...` domains).
* **Malicious File & APK Interception:** Flags and intercepts `.apk` (Android banking Trojans), `.exe`, `.scr`, `.bat`, `.vbs`, `.cmd`, and `.msi`.
* **Scam Intent NLP Matcher:** Evaluates linguistic social engineering vectors including OTP theft, urgent fund demands, account suspension threats, and tech support fraud.

### 2. VirusTotal API v3 Cloud Intelligence (500 Scans/Day Free):
* **70+ Antivirus Scanning:** Automatically synthesizes verdicts from Kaspersky, Bitdefender, Sophos, Avast, Symantec, and Microsoft Defender.
* **Smart Quota Cache:** Analyzed URLs are cached in `chrome.storage.local` for 24 hours to ensure your daily 500 scans limit is never exhausted.
* **Top-Domain Bypassing:** Verified safe domains (Google, YouTube, GitHub, Wikipedia) bypass external queries completely.

---

## 🧪 Automated Verification & Edge Case Testing

ShieldLens has been verified across **10 critical cybersecurity edge cases** with 100% test pass rate:

| Test Case | Attack Vector / Scenario | Verdict |
| :--- | :--- | :---: |
| **1. `@` URL Masquerading** | `http://google.com@evil-scam.top/phish` | **MALICIOUS (100/100)** |
| **2. Double Extension APK** | `Invoice_2026.pdf.apk` | **MALICIOUS (100/100)** |
| **3. Raw IP Address Host** | `http://192.168.1.100:8080/login` | **MALICIOUS (75/100)** |
| **4. Developer Code Mention** | *"Hey bro, can you send the python code for the navbar?"* | **SAFE (0/100 - Zero False Alarm)** |
| **5. Standard 2FA / OTP Theft** | *"URGENT: Please send me the 6-digit OTP code"* | **MALICIOUS (85/100)** |
| **6. Leetspeak Obfuscation** | *"b@nk account bl0cked! Send 6-digit 0TP c0de"* | **MALICIOUS (85/100)** |
| **7. Uppercase Extension** | `BANK_SECURITY_UPDATE.APK` | **MALICIOUS (95/100)** |
| **8. Official Country Code TLD** | `https://www.google.co.in/search` | **SAFE (0/100 - Zero False Alarm)** |
| **9. Official WhatsApp Link** | `https://wa.me/1234567890` | **SAFE (0/100 - Zero False Alarm)** |
| **10. E-Commerce Promo Code** | *"Use promo code SAVE20 at checkout"* | **SAFE (0/100 - Zero False Alarm)** |

---

## 📦 Installation & Quickstart

1. Clone or download this repository:
   ```bash
   git clone https://github.com/fazil-dev-tech/ShieldLens-AI.git
   ```
2. Open **Google Chrome** (or Edge, Brave, Opera) and navigate to:
   ```text
   chrome://extensions
   ```
3. Enable **Developer mode** using the toggle in the top-right corner.
4. Click **"Load unpacked"** in the top-left corner.
5. Select the cloned `ShieldLens-AI` folder.
6. Open the interactive test arena in your browser:
   ```text
   file:///path/to/ShieldLens-AI/test/demo.html
   ```

---

## 🔒 Privacy & Security Guarantee

* **100% Client-Side Privacy:** Conversational text is analyzed purely in volatile browser memory. Private messages are **never stored, uploaded, or transmitted to any third-party server**.
* **Isolated Background Communication:** VirusTotal API keys are stored exclusively in `chrome.storage.local` and executed in the background service worker, preventing host webpage scripts from accessing credentials.

---

## 📄 License

Distributed under the **MIT License**. See [LICENSE](LICENSE) for more information.
