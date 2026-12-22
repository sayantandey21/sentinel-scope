<div align="center">

# 🛡️ SentinelScope

### Client-Side SOC Log Triage & DNS Tunneling Entropy Analyzer

[![React](https://img.shields.io/badge/React-18+-61DAFB?style=for-the-badge&logo=react&logoColor=black)](https://react.dev/)
[![Vite](https://img.shields.io/badge/Vite-5+-646CFF?style=for-the-badge&logo=vite&logoColor=white)](https://vitejs.dev/)
[![JavaScript](https://img.shields.io/badge/JavaScript-ES6+-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black)](https://developer.mozilla.org/en-US/docs/Web/JavaScript)
[![Vercel](https://img.shields.io/badge/Deployed_on-Vercel-000000?style=for-the-badge&logo=vercel&logoColor=white)](https://vercel.com/)
[![Architecture](https://img.shields.io/badge/Architecture-100%25_Client--Side-10B981?style=for-the-badge)](#%EF%B8%8F-architecture--privacy)

**[🚀 Live Demo](https://sentinel-scope-vert.vercel.app)** • **[💻 Repository](https://github.com/sayantandey21/sentinel-scope)** • **[🐛 Report Bug](https://github.com/sayantandey21/sentinel-scope/issues)**

</div>

---

## 📌 Overview

**SentinelScope** is a browser-based cybersecurity dashboard designed for **Security Operations Center (SOC) analysts**, blue teamers, and threat hunters. Built with a **zero-backend, 100% client-side architecture**, all log parsing, IOC extraction, and entropy calculations happen strictly inside the browser—ensuring sensitive security logs never leave the analyst's machine.

---

## ✨ Core Modules

| Module | Capability | Output |
| :--- | :--- | :--- |
| **Tab 1: SOC Log Triage** | Regex-based parsing across SSH, Apache, Sysmon, & firewall logs | Threat alerts, **0–100 risk score**, severity level, IP/domain IOCs, & remediation steps |
| **Tab 2: DNS Tunneling Analyzer** | Shannon entropy scoring & subdomain length heuristics | Per-query entropy bar, length check, status (`Safe` / `Suspicious` / `Critical`), & detection reasoning |

---

### 🔍 Tab 1: SOC Log Triage Engine
* **Rule-Based Threat Detection:** Automatically identifies:
  * SSH Brute Force / Failed Authentication
  * SQL Injection (SQLi) Attempts
  * Encoded PowerShell / LOLBin Execution
  * Suspicious Outbound C2 & High-Risk Ports
  * Host Reconnaissance Commands
  * HTTP / System Error Anomalies
* **Dynamic Risk Scoring (0–100):** Weighted severity classification (`Low`, `Medium`, `High`, `Critical`).
* **Automated IOC Extraction:** Pulls unique **IPv4 addresses** and **domain names** directly from raw payloads.
* **Built-In Attack Presets:** One-click sample logs (SSH Brute Force, SQLi, PowerShell C2) for rapid testing and demos.

### 📡 Tab 2: DNS Tunneling & Shannon Entropy Analyzer
Flags potential Base64/hex-encoded data exfiltration over DNS by calculating the **Shannon Entropy** of subdomain labels:

$$H(X) = -\sum_{i=1}^{n} p(x_i) \cdot \log_2 p(x_i)$$

| Indicator | Threshold | Threat Signal |
| :--- | :--- | :--- |
| **High Entropy** | $H \ge 4.0$ bits/char | Randomized / encoded payload indicative of tunneling |
| **Long Subdomain** | $\ge 32$ characters | Excessive label length typical of chunked exfiltration |

---

## 🛡️ Architecture & Privacy

```text
Raw Logs / DNS Queries
        │
        ▼
┌───────────────────────────────────────────┐
│   Browser Runtime (100% Client-Side)      │
│  ┌─────────────────┐  ┌────────────────┐  │
│  │  Regex Triage   │  │    Shannon     │  │
│  │  & IOC Engine   │  │  Entropy Calc  │  │
│  └────────┬────────┘  └───────┬────────┘  │
└───────────┼───────────────────┼───────────┘
            ▼                   ▼
   Risk Score & Alerts   Tunneling Verdicts
   (Zero Data Sent to Any External Server)
