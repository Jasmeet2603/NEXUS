# NEXUS

AI-powered digital ecosystem cyber defence and resilience platform.

NEXUS collects security events from identity, application and network sources, connects related events into a single attack incident, explains it, proposes a safe response, and executes that response only after human approval.

**Status:** In development (started December 2026)

## Architecture

```mermaid
flowchart TD
    A[Digital ecosystem: network, cloud, identity, apps] --> B[Data collection]
    B --> C[Normalization]
    C --> D[AI threat engine]
    D --> E[Correlation and attack graph]
    E --> F[AI investigation]
    E --> G[Response engine]
    F --> H[Controlled defence: approve, contain, verify, recover]
    G --> H
    H --> I[Security dashboard]
```

## Research question

Does correlating events across identity, application and network sources into attack graphs reduce false-positive alerts compared with detecting each source separately?

## Progress

- [x] Project structure and common `Event` model
- [x] Baseline rule-based detector
- [x] SSH log parser with per-IP failure counting
- [ ] Lab setup (Wazuh, Kali, victim VM)
- [ ] ML anomaly detection
- [ ] Correlation and attack graph engine
- [ ] Response playbooks with approval flow
- [ ] Dashboard with RBAC

## Project layout

| Folder | Purpose |
|---|---|
| `collectors/` | Log collection from each source |
| `normalizer/` | Parsers and the common `Event` format |
| `detection/` | Rule-based and ML detection |
| `graph/` | Correlation and attack graph |
| `response/` | Policy checks and playbooks |
| `dashboard/` | Security dashboard |
| `tests/` | Test scripts |

## Setup

```powershell
python -m venv .venv
.venv\Scripts\activate
python -m tests.try_parser
```