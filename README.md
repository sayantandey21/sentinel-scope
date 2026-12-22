# 🛡️ SentinelScope

**Client-Side SOC Log Triage & DNS Tunneling Entropy Analyzer**

SentinelScope is a lightweight, browser-based cybersecurity dashboard built for Security Operations Center (SOC) analysts and threat hunters. It runs **100% client-side** with zero backend dependencies, enabling instant log triage, IOC extraction, and DNS exfiltration analysis with zero data leaving the browser.

**Live Demo:** Add your Vercel URL from the About section here  
**GitHub Repository:** [github.com/sayantandey21/sentinel-scope](https://github.com/sayantandey21/sentinel-scope)

---

## ✨ Key Features

### Tab 1: SOC Log Triage Engine
* **Regex-Based Threat Detection:** Automatically parses raw SSH, Apache, Sysmon, and firewall logs to detect:
  * **SSH Brute Force / Failed Authentication**
  * **SQL Injection (SQLi) Attempts**
  * **Encoded PowerShell / LOLBin Execution**
  * **Suspicious Outbound C2 / High-Risk Ports**
  * **Host Reconnaissance Commands**
  * **HTTP / System Error Anomalies**
* **Dynamic Risk Scoring (0–100):** Calculates an overall severity rating (`Low`, `Medium`, `High`, `Critical`) based on matched rule weights.
* **Automated IOC Extraction:** Extracts unique **IPv4 addresses** and **domain names** directly from log payloads.
* **Actionable Remediation:** Surfaces incident response steps tailored to each detected alert type.
* **One-Click Sample Presets:** Built-in attack log scenarios (SSH Brute Force, SQL Injection, PowerShell C2) for instant testing.

### Tab 2: DNS Tunneling & Shannon Entropy Analyzer
* **Shannon Entropy Calculation:** Evaluates subdomain labels using:
  $$H = -\sum p(x) \cdot \log_2(p(x))$$
* **Exfiltration Signal Detection:** Flags high-entropy (`≥ 4.0 bits/char`) or unusually long (`≥ 32 chars`) subdomains indicative of Base64/hex-encoded DNS tunneling.
* **Visual Severity Breakdown:** Displays per-query entropy bars, subdomain length, risk status (`Safe`, `Suspicious`, `Critical`), and detection reasoning.

---

## 🛠️ Tech Stack
* **Frontend:** React, Vite, JavaScript (ES6+)
* **Styling:** Custom CSS (Dark SOC Theme)
* **Deployment:** Vercel
* **Architecture:** 100% Client-Side (No Backend / Zero Data Retention)

---

## 🚀 Run Locally

```bash
git clone [https://github.com/sayantandey21/sentinel-scope.git](https://github.com/sayantandey21/sentinel-scope.git)
cd sentinel-scope
npm install
npm run dev
