<div align="center">

# 🛡️ SentinelScope

### Client-Side SOC Log Triage & DNS Tunneling Entropy Analyzer

[![React](https://img.shields.io/badge/React-18+-61DAFB?style=for-the-badge&logo=react&logoColor=black)](https://react.dev/)
[![Vite](https://img.shields.io/badge/Vite-5+-646CFF?style=for-the-badge&logo=vite&logoColor=white)](https://vitejs.dev/)
[![JavaScript](https://img.shields.io/badge/JavaScript-ES6+-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black)](https://developer.mozilla.org/en-US/docs/Web/JavaScript)
[![Vercel](https://img.shields.io/badge/Deployed_on-Vercel-000000?style=for-the-badge&logo=vercel&logoColor=white)](https://vercel.com/)
[![MITRE ATT&CK](https://img.shields.io/badge/Aligned_With-MITRE_ATT%26CK-C61C24?style=for-the-badge)](https://attack.mitre.org/)
[![Privacy](https://img.shields.io/badge/Architecture-100%25_Client--Side-10B981?style=for-the-badge)](#%EF%B8%8F-architecture--privacy)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=for-the-badge)](https://github.com/sayantandey21/sentinel-scope/blob/main/LICENSE)

**[🚀 Live Demo](https://YOUR_VERCEL_URL.vercel.app)** • **[💻 Repository](https://github.com/sayantandey21/sentinel-scope)** • **[🐛 Report Bug](https://github.com/sayantandey21/sentinel-scope/issues)**

</div>

---

## 📌 Executive Summary

**SentinelScope** is a browser-based, zero-backend security operations dashboard built for **SOC Tier 1/Tier 2 Analysts**, Blue Teamers, and Threat Hunters. It transforms raw, noisy security logs and suspicious DNS queries into prioritized risk scores, extracted Indicators of Compromise (IOCs), and actionable remediation playbooks—**with zero data ever leaving the analyst's browser**.

### Why It Matters
* **Privacy-First Triage:** Sensitive production logs, internal IPs, and hostnames are never transmitted to an external server or API.
* **Sub-Second Analysis:** Replaces manual `grep`/regex hunting with instant, repeatable scoring and IOC extraction.
* **Interview & Demo Ready:** Ships with one-click attack scenario presets so reviewers can test real-world detections immediately.

---

## 🎯 Detection Matrix & MITRE ATT&CK® Mapping

| Threat Category | Example Log / Query Signal | MITRE ATT&CK Technique | Severity Impact |
| :--- | :--- | :--- | :--- |
| **SSH Brute Force** | Repeated `Failed password` / auth failures | `T1110` — Brute Force | High |
| **SQL Injection (SQLi)** | `UNION SELECT`, `' OR '1'='1`, `sqlmap` | `T1190` — Exploit Public-Facing App | Critical |
| **Encoded PowerShell** | `powershell -enc`, LOLBin execution | `T1059.001` — PowerShell | Critical |
| **Suspicious Outbound C2** | Connections to high-risk/uncommon ports | `T1071` — Application Layer Protocol | High |
| **Host Reconnaissance** | `whoami`, `net user`, `ipconfig /all` | `T1082` — System Information Discovery | Medium |
| **DNS Tunneling / Exfil** | Subdomain entropy $H \ge 4.0$ or length $\ge 32$ | `T1048` — Exfiltration Over Alt. Protocol | Critical |

---

## ✨ Core Modules

### 1. SOC Log Triage Engine
* **Multi-Source Parsing:** Supports raw SSH, Apache/Nginx, Sysmon, and firewall log snippets.
* **Weighted Risk Scoring (0–100):** Aggregates matched rule weights into clear triage tiers (`Low`, `Medium`, `High`, `Critical`).
* **Automated IOC Extraction:** Isolates unique **IPv4 addresses** and **domain names** for rapid blocklist enrichment.
* **Guided Remediation:** Surfaces concise containment and investigation steps mapped to each triggered alert.
* **One-Click Presets:** Built-in realistic attack logs (SSH Brute Force, SQL Injection, PowerShell C2) for instant demonstration.

### 2. DNS Tunneling & Shannon Entropy Analyzer
Detects Base64/hex-encoded data exfiltration hidden inside DNS subdomains using **Shannon Entropy**:

$$H(X) = -\sum_{i=1}^{n} p(x_i) \cdot \log_2 p(x_i)$$

| Heuristic | Threshold | Detection Verdict |
| :--- | :--- | :--- |
| **High Entropy** | $H \ge 4.0$ bits/char | Likely randomized or encoded payload indicative of tunneling |
| **Excessive Length** | $\ge 32$ characters | Abnormal subdomain size typical of chunked exfiltration |

Displays per-query entropy visualizations, label length, status (`Safe` / `Suspicious` / `Critical`), and human-readable reasoning.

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
