# STIG Audit Automator

A lightweight, open-source toolkit for automating baseline security compliance checks, parsing vulnerability scan outputs, and generating structured remediation summaries.

## Features
- **Automated Baseline Checks:** Scripts to validate common Windows/Linux hardening settings.
- **Scan Parsing:** Normalize raw vulnerability findings (CSV/XML) into clean, actionable reports.
- **Remediation Tracking:** Export prioritized findings ready for POA&M or ticket tracking.

## Prerequisites
- PowerShell 7+ or Python 3.10+
- Standard read/audit permissions on target systems (non-destructive by default)

## Quick Start
```bash
git clone https://github.com/abista05/stig-audit-automator.git
cd stig-audit-automator
```

## Roadmap
- [x] Add initial PowerShell Windows hardening check module
- [x] Add Python parser for Nessus/ACAS `.nessus` XML exports
- [x] Add GitHub Actions CI for linting (`PSScriptAnalyzer` & `ruff`)
- [x] Tag `v0.1.0` initial release
