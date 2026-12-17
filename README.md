# Yousecop-Security-Center-Helper

[![Version](https://img.shields.io/badge/version-v1.0.0-38bdf8?style=for-the-badge)](MODE_OPERATOIRE.md)
[![Live Sync](https://img.shields.io/badge/Auto--Sync-1s_Real--Time-10b981?style=for-the-badge)](MODE_OPERATOIRE.md)
[![UI Theme](https://img.shields.io/badge/Theme-ELIUS_Dark--Neon-22d3ee?style=for-the-badge)](index.html)
[![License: MIT](https://img.shields.io/badge/License-MIT-6366f1?style=for-the-badge)](LICENSE)
[![Live Demo](https://img.shields.io/badge/Live_Demo-GitHub_Pages-0ea5e9?style=for-the-badge)](https://y0c3f.github.io/Yousecop-Security-Center-Helper/)

**Yousecop-Security-Center-Helper** is a standalone, zero-backend cybersecurity operations web application extracted from **YouSecOps**, uniting the **🚨 Incident Response Center** and **☁️ Cloud Security Center** inside an **ELIUS-inspired dark-neon obsidian interface** (`#04060a` canvas, `#070b11` glowing cyan-bordered panels) with **1-second automatic real-time synchronization** and **Clear Filters** across all views.

📖 **Mode Opératoire (FR)**: [MODE_OPERATOIRE.md](MODE_OPERATOIRE.md)

---

## Project Context & Why It Exists

During active security incidents and cloud security assessments, responders and architects need immediate access to **playbooks**, **MTTD/MTTR timeline tracking**, **DFIR commands**, **IOC extraction**, **stakeholder communication templates**, and **AWS/Azure/GCP hardening baselines** without waiting on heavy SOAR platforms.

**Yousecop-Security-Center-Helper** unifies Incident Response and Multi-Cloud Security into a single offline-capable command center:
- **1-Second Auto-Sync (`LIVE SYNC 1s`)**: Continuously rotates live advisory (`CISA`, `HivePro`, `Ermes`, `Cofense`), Cloud Posture (`AWS`, `Azure`, `GCP`, `Hybrid`), and SOC-IR radar telemetry every second.
- **End-to-End IR Lifecycle**: Move seamlessly from alert triage to 22 step-by-step playbooks, MTTD/MTTR timeline reconstruction, 7-domain DFIR commands, 5×5 risk scoring, IOC parsing, and 20 ready-to-send IR templates.
- **Multi-Cloud Hardening & Mapping**: Compare security, compute, and storage controls side-by-side across AWS, Azure, and GCP with actionable CLI quick wins.

---

## Screenshots

### 1. Overview — ELIUS Dark-Neon Radar, Risk Score & 1s Live Sync
![Yousecop-Security-Center-Helper Overview](docs/screenshots/security-center-overview.png)

### 2. Playbook Severity Score, Cloud Quick Wins & At-Risk Sources
![Yousecop-Security-Center-Helper Analytics](docs/screenshots/security-center-analytics.png)

### 3. Multi-Cloud Hardening Center (AWS · Azure · GCP · Hybrid)
![Yousecop-Security-Center-Helper Cloud Hardening](docs/screenshots/security-center-cloud.png)

---

## Core Modules (9 Views)

1. **Overview — Security Operations Intelligence Layer** — 6-axis hexagonal Playbook Coverage Radar, 30-day Incident Risk Score + sparkline, Alerts Over Time line chart, Key Insights, Playbook Severity donut, Cloud Quick Wins, At-Risk Sources, and Playbook Complexity Correlation (Pearson `r`).
2. **Alerts & Advisories** — Multi-source advisories (`CISA`, `HivePro`, `Ermes`, `Cofense`), time-window & severity filters, search, **Clear Filters**, and **CSV export**.
3. **Playbooks (22 IR Playbooks)** — Step-by-step containment-to-recovery playbooks across `Critical`, `High`, `Medium`, and `Low` severities.
4. **Timeline Builder** — Chronological incident events with automatic **MTTD** (*Mean Time To Detect*) and **MTTR** (*Mean Time To Respond*) calculation and **JSON export**.
5. **Forensics Command Center** — 7 DFIR domains (`Windows`, `Linux`, `macOS`, `Cloud`, `Network`, `Memory`, `Malware`) with ready-to-run CLI commands.
6. **Risk & IOC** — Interactive **5×5 Likelihood × Impact Risk Matrix** + client-side **IOC Extractor** (IPv4, domains, URLs, emails, MD5, SHA-1, SHA-256, CVEs).
7. **IR Templates (20 Templates)** — Dynamic executive, legal, regulatory, and SOC communication templates with live field binding.
8. **Cloud Hardening** — **AWS**, **Azure**, **GCP**, and **Hybrid** Architecture Security Lenses, step-by-step Quick Wins with CLI commands, and Deep Security Checks audit tables.
9. **Compare Clouds** — Cross-cloud matrices for **Service Mapping** (18 services), **Security & Governance**, **Compute Security**, and **Storage Security** with **Clear Filters**.

---

## Quick Start

```powershell
git clone https://github.com/Y0C3F/Yousecop-Security-Center-Helper.git
cd Yousecop-Security-Center-Helper
python -m http.server 8767 --bind 127.0.0.1
```

Open **http://127.0.0.1:8767** in your browser.

---

## Contributing & Governance

- [Mode Opératoire (FR)](MODE_OPERATOIRE.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Security Policy](SECURITY.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [MIT License](LICENSE)
