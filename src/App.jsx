// src/App.jsx
import { useState, useMemo } from "react";
import {
  SAMPLE_LOGS,
  SAMPLE_DNS,
  analyzeLogs,
  analyzeDnsQueries,
} from "./analyzer";

export default function App() {
  const [activeTab, setActiveTab] = useState("triage");
  const [logInput, setLogInput] = useState(SAMPLE_LOGS.sshBruteForce);
  const [dnsInput, setDnsInput] = useState(SAMPLE_DNS);

  const logReport = useMemo(() => analyzeLogs(logInput), [logInput]);
  const dnsReport = useMemo(() => analyzeDnsQueries(dnsInput), [dnsInput]);

  const criticalDnsCount = dnsReport.filter((d) => d.status === "Critical").length;

  return (
    <div className="app-shell">
      <header className="topbar">
        <div>
          <h1>🛡️ SentinelScope</h1>
          <p className="subtitle">
            Client-Side SOC Log Triage &amp; DNS Tunneling Entropy Analyzer
          </p>
        </div>
        <div className="tabs">
          <button
            className={`tab-btn ${activeTab === "triage" ? "active" : ""}`}
            onClick={() => setActiveTab("triage")}
          >
            Tab 1: SOC Log Triage
          </button>
          <button
            className={`tab-btn ${activeTab === "dns" ? "active" : ""}`}
            onClick={() => setActiveTab("dns")}
          >
            Tab 2: DNS Tunneling &amp; Entropy
          </button>
        </div>
      </header>

      {activeTab === "triage" ? (
        <main className="content-grid">
          <section className="panel">
            <div className="panel-header">
              <h2>Raw Server / Auth Logs</h2>
              <div className="btn-row">
                <button
                  className="chip-btn"
                  onClick={() => setLogInput(SAMPLE_LOGS.sshBruteForce)}
                >
                  SSH Brute Force
                </button>
                <button
                  className="chip-btn"
                  onClick={() => setLogInput(SAMPLE_LOGS.sqlInjection)}
                >
                  SQL Injection
                </button>
                <button
                  className="chip-btn"
                  onClick={() => setLogInput(SAMPLE_LOGS.powershellExec)}
                >
                  PowerShell C2
                </button>
                <button className="chip-btn ghost" onClick={() => setLogInput("")}>
                  Clear
                </button>
              </div>
            </div>
            <textarea
              className="code-input"
              rows={9}
              placeholder="Paste raw SSH, Apache, Sysmon, or firewall logs here..."
              value={logInput}
              onChange={(e) => setLogInput(e.target.value)}
            />
          </section>

          <section className="kpi-row">
            <div className="kpi-card">
              <span className="kpi-label">Overall Risk Score</span>
              <div className="kpi-value">
                {logReport.riskScore}
                <span className="kpi-sub">/100</span>
              </div>
              <div className="progress-track">
                <div
                  className={`progress-fill sev-${logReport.overallSeverity.toLowerCase()}`}
                  style={{ width: `${logReport.riskScore}%` }}
                />
              </div>
            </div>
            <div className="kpi-card">
              <span className="kpi-label">Triage Severity</span>
              <div className="kpi-value">
                <span className={`badge sev-${logReport.overallSeverity.toLowerCase()}`}>
                  {logReport.overallSeverity}
                </span>
              </div>
              <span className="kpi-hint">
                {logReport.findings.length} alerts from {logReport.totalLines} lines
              </span>
            </div>
            <div className="kpi-card">
              <span className="kpi-label">Extracted IOCs</span>
              <div className="kpi-value">{logReport.iocs.ips.length + logReport.iocs.domains.length}</div>
              <span className="kpi-hint">
                {logReport.iocs.ips.length} IPs • {logReport.iocs.domains.length} domains
              </span>
            </div>
          </section>

          <div className="two-col">
            <section className="panel">
              <h2>Detected Alerts ({logReport.findings.length})</h2>
              {logReport.findings.length === 0 ? (
                <p className="empty-state">No threats detected. Paste attack logs or click a sample preset above.</p>
              ) : (
                <div className="alert-list">
                  {logReport.findings.map((item) => (
                    <div key={item.id} className="alert-card">
                      <div className="alert-top">
                        <strong>
                          Line {item.lineNum}: {item.ruleName}
                        </strong>
                        <span className={`badge sev-${item.severity.toLowerCase()}`}>
                          {item.severity}
                        </span>
                      </div>
                      <code className="alert-raw">{item.raw}</code>
                    </div>
                  ))}
                </div>
              )}
            </section>

            <section className="panel">
              <h2>Extracted IOCs &amp; Remediation</h2>
              <div className="ioc-section">
                <h3>IP Addresses</h3>
                <div className="tag-wrap">
                  {logReport.iocs.ips.length === 0 ? (
                    <span className="muted">None found</span>
                  ) : (
                    logReport.iocs.ips.map((ip) => (
                      <span key={ip} className="ioc-tag">
                        {ip}
                      </span>
                    ))
                  )}
                </div>
              </div>

              <div className="ioc-section">
                <h3>Domains</h3>
                <div className="tag-wrap">
                  {logReport.iocs.domains.length === 0 ? (
                    <span className="muted">None found</span>
                  ) : (
                    logReport.iocs.domains.map((d) => (
                      <span key={d} className="ioc-tag">
                        {d}
                      </span>
                    ))
                  )}
                </div>
              </div>

              <div className="ioc-section">
                <h3>Recommended Remediation</h3>
                {logReport.remediations.length === 0 ? (
                  <p className="muted">No actions required.</p>
                ) : (
                  <ul className="remediation-list">
                    {logReport.remediations.map((step, i) => (
                      <li key={i}>{step}</li>
                    ))}
                  </ul>
                )}
              </div>
            </section>
          </div>
        </main>
      ) : (
        <main className="content-grid">
          <section className="panel">
            <div className="panel-header">
              <h2>DNS Query Inspector (one domain per line)</h2>
              <div className="btn-row">
                <button className="chip-btn" onClick={() => setDnsInput(SAMPLE_DNS)}>
                  Load Sample Batch
                </button>
                <button className="chip-btn ghost" onClick={() => setDnsInput("")}>
                  Clear
                </button>
              </div>
            </div>
            <textarea
              className="code-input"
              rows={6}
              placeholder="Enter domains like google.com or x9k2m8p4q7r1s5t3.tunnel.xyz..."
              value={dnsInput}
              onChange={(e) => setDnsInput(e.target.value)}
            />
            <p className="formula-note">
              Shannon Entropy formula: <code>H = -∑ p(x) · log₂(p(x))</code> — values
              above <strong>4.0 bits/char</strong> or subdomains longer than{" "}
              <strong>32 chars</strong> strongly indicate encoded DNS tunneling.
            </p>
          </section>

          <section className="kpi-row">
            <div className="kpi-card">
              <span className="kpi-label">Queries Analyzed</span>
              <div className="kpi-value">{dnsReport.length}</div>
            </div>
            <div className="kpi-card">
              <span className="kpi-label">High-Risk Tunneling Flags</span>
              <div className="kpi-value danger-text">{criticalDnsCount}</div>
            </div>
            <div className="kpi-card">
              <span className="kpi-label">Detection Threshold</span>
              <div className="kpi-value">
                4.0<span className="kpi-sub"> bits/char</span>
              </div>
            </div>
          </section>

          <section className="panel">
            <h2>Entropy Analysis Results</h2>
            {dnsReport.length === 0 ? (
              <p className="empty-state">Enter one or more domains above to compute entropy.</p>
            ) : (
              <div className="dns-list">
                {dnsReport.map((item) => {
                  const pct = Math.min(100, Math.round((item.entropy / 5.0) * 100));
                  return (
                    <div key={item.id} className="dns-card">
                      <div className="alert-top">
                        <code className="dns-domain">{item.domain}</code>
                        <span className={`badge sev-${item.status.toLowerCase()}`}>
                          {item.status}
                        </span>
                      </div>
                      <div className="dns-metrics">
                        <span>
                          Entropy: <strong>{item.entropy}</strong> bits/char
                        </span>
                        <span>
                          Subdomain length: <strong>{item.length}</strong> chars
                        </span>
                      </div>
                      <div className="progress-track">
                        <div
                          className={`progress-fill sev-${item.status.toLowerCase()}`}
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                      <p className="dns-reason">{item.reason}</p>
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        </main>
      )}
    </div>
  );
}