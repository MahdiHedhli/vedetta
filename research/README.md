# Vedetta Research Directory

> Last updated: 2026-12-12

This directory contains research findings to guide Vedetta's next phase of development. Each document covers a key capability area with competitive analysis, implementation recommendations, and integration notes specific to Vedetta's architecture (Go backend, SQLite/ClickHouse storage, Fluent Bit collector, Raspberry Pi 4 target hardware).

## Documents

| File | Topic | Priority |
|------|-------|----------|
| `01-passive-discovery-fingerprinting.md` | Non-intrusive network discovery and device fingerprinting | P0 |
| `02-log-aggregation.md` | Log aggregation pipeline and normalization | P0 |
| `03-network-scanning-threat-hunting.md` | Scanning techniques and threat hunting methods | P1 |
| `04-dns-intelligence.md` | DNS query capture, analysis, and threat detection | P0 |
| `05-threat-intelligence-feeds.md` | Public threat intelligence sources for SIEM functions | P0 |
| `06-event-aggregation-telemetry.md` | Event aggregation and telemetry for the Vedetta threat network | P1 |
| `07-competitor-analysis.md` | Competitor and comparable tool analysis | — |
| `08-device-fingerprint-database.md` | Building a local device fingerprint database | P1 |
| `09-implementation-roadmap.md` | Prioritized implementation plan | — |
| [deep-dive-ebpf-jev.md](deep-dive-ebpf-jev.md) | Evaluating local Linux process history alongside network alerts | Deferred research |

## How to Use

Each document follows a consistent structure: current state in Vedetta, research findings, recommended approach, implementation notes, and references. The implementation roadmap (`09`) synthesizes all findings into a phased execution plan.
