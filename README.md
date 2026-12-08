# Yousecop-Security-Center-Helper

[![Version](https://img.shields.io/badge/version-v1.0.0-38bdf8?style=for-the-badge)](MODE_OPERATOIRE.md)
[![Live Sync](https://img.shields.io/badge/Auto--Sync-1s_Real--Time-10b981?style=for-the-badge)](MODE_OPERATOIRE.md)
[![UI Theme](https://img.shields.io/badge/Theme-ELIUS_Dark--Neon-22d3ee?style=for-the-badge)](index.html)
[![License: MIT](https://img.shields.io/badge/License-MIT-6366f1?style=for-the-badge)](LICENSE)

**Yousecop-Security-Center-Helper** is a standalone, zero-backend cybersecurity operations web application extracted from **YouSecOps**, uniting the **🚨 Incident Response Center** and **☁️ Cloud Security Center** inside an **ELIUS-inspired dark-neon obsidian interface** (`#04060a` canvas, `#070b11` glowing cyan-bordered panels) with **1-second automatic real-time synchronization** and **Clear Filters** across all views.

📖 **Mode Opératoire (FR)**: [MODE_OPERATOIRE.md](MODE_OPERATOIRE.md)

---

## Core Modules (9 Views)

1. **Overview — Security Operations Intelligence Layer**
   - 6-axis hexagonal **Playbook Coverage Radar** (`Endpoint & Malware`, `Identity & Access`, `Email & Phishing`, `Network & Perimeter`, `Cloud & Containers`, `Application & API`)
   - 30-day **Incident Risk Score** & live sparkline
   - **Alerts Over Time** line chart with glowing cyan endpoint badge
   - **Key Insights** & **At-Risk Sources**
   - **Playbook Severity Score** donut & **Cloud Quick Wins** distribution
   - **Playbook Complexity Correlation** scatter plot with Pearson `r`
2. **Alerts & Advisories** — Multi-source advisories (`CISA`, `HivePro`, `Ermes`, `Cofense`), time-window & severity filters, instant search, **Clear Filters**, and **CSV export**.
3. **Playbooks (22 IR Playbooks)** — Step-by-step containment-to-recovery playbooks across `Critical`, `High`, `Medium`, and `Low` severities.
4. **Timeline Builder** — Chronological incident events with automatic **MTTD** (*Mean Time To Detect*) and **MTTR** (*Mean Time To Respond*) calculation and **JSON export**.
5. **Forensics Command Center** — 7 DFIR domains (`Windows`, `Linux`, `macOS`, `Cloud`, `Network`, `Memory`, `Malware`) with ready-to-run CLI commands.
6. **Risk & IOC** — Interactive **5×5 Likelihood × Impact Risk Matrix** + client-side **IOC Extractor** (IPv4, domains, URLs, emails, MD5, SHA-1, SHA-256, CVEs).
7. **IR Templates (20 Templates)** — Dynamic executive, legal, regulatory, and SOC communication templates with live field binding.
8. **Cloud Hardening** — **AWS**, **Azure**, **GCP**, and **Hybrid** Architecture Security Lenses, step-by-step Quick Wins with CLI commands, and Deep Security Checks audit tables.
9. **Compare Clouds** — Cross-cloud matrices for **Service Mapping** (18 services), **Security & Governance**, **Compute Security**, and **Storage Security** with **Clear Filters**.

---

## 1-Second Auto-Sync & Clear Filters

- **LIVE SYNC (1s)** runs automatically every `1000ms` without any user interaction, rotating across **Incident Advisory** (`CISA`, `HivePro`, `Ermes`, `Cofense`), **Cloud Posture** (`AWS`, `Azure`, `GCP`, `Hybrid`), and **SOC-IR Telemetry Heartbeat** pulses while updating the Overview, Alerts table, and Live Feed Console in real time.
- **Clear Filters** buttons reset global source filters, Alerts, Playbooks, and Compare Clouds in one click.

---

## Run Locally

```powershell
git clone https://github.com/Y0C3F/Yousecop-Security-Center-Helper.git
cd Yousecop-Security-Center-Helper
python -m http.server 8767 --bind 127.0.0.1
```

Then open **http://127.0.0.1:8767** in your browser.
