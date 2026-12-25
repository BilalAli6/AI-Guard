<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-light.svg">
    <img src="docs/brand/logo.svg" alt="AIGuard" width="260">
  </picture>
</p>

<p align="center"><b>Evidence-driven AI governance for banks, with red-teaming built in.</b></p>

<p align="center">
  <img alt="FYP-1 complete" src="https://img.shields.io/badge/FYP--1-complete-14804a">
  <img alt="FYP-2 in progress" src="https://img.shields.io/badge/FYP--2-in%20progress-6366F1">
  <img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-14161C">
</p>

<p align="center">
  <a href="#try-the-core">Try the core</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#results">Results</a> ·
  <a href="#roadmap">Roadmap</a> ·
  <a href="#request-the-full-project">Request the full project</a>
</p>

![AI Guard walkthrough](docs/demo.gif)

A policy says customer data is masked before it reaches the chatbot. Is it? AI Guard keeps that question open until someone answers it with evidence. It registers a bank's AI systems, works out which controls apply to each one, and tracks whether each control is only **declared**, **verified in configuration**, or **tested**.

> [!NOTE]
> This repository is a public sample: screenshots, design notes and a runnable core. The complete platform is [available on request](#request-the-full-project).

## How it works

```mermaid
flowchart LR
  F[AI and security frameworks] --> C[Candidate controls]
  C -->|analyst accepts| K[Control catalogue]
  A[AI asset questionnaire] --> M[Minimum control set]
  K --> M
  M --> S{Control status}
  L1[L1: policy clause] --> S
  L2[L2: verified config] --> S
  L3[L3: live test] --> S
  S --> R[Residual risk]
  RT[Red-team findings] -->|analyst reviews| R
  R --> G[Dashboard, audit trail, gap report]
```

| Level | What it means | Who confirms it |
|---|---|---|
| **L1** Declared | A policy clause says the control exists | An analyst |
| **L2** Config-verified | An exported configuration passes fixed rules | Two people: one submits, another signs off |
| **L3** Tested | A test was run against the control | The test result |

A failed test outranks everything else. If the policy says yes and the test says no, the control is failed.

## What it does

- **Turns frameworks into controls.** Imports the EU AI Act, NIST AI RMF, NIST AI 600-1, OWASP Top 10 for LLMs, SBP ETG&RMF and PISF, then groups overlapping requirements so one control can satisfy several.
- **Finds the smallest control set.** A greedy set-cover engine picks the fewest controls that cover the most requirements for each asset.
- **Reads policies locally.** Embeddings find likely matches and a local LLM judges them, quoting the clause it relied on. No policy text leaves the machine, and nothing is confirmed without an analyst.
- **Verifies configurations.** Hostile files (XXE, billion laughs, duplicate keys) are refused at intake. The rest go through deterministic rules, not a model.
- **Red-teams AI assets.** 20 probes across OWASP LLM01 to LLM10 use canary tokens and repeated trials. Findings go to the risk register.
- **Rescores risk automatically.** When evidence changes, only the affected controls and risks are recalculated.
- **Keeps the record.** Role-based access, tenant isolation, an audit trail and a PDF gap report.

## Screenshots

All data shown is synthetic. "Bank A" is fictional.

| | |
|---|---|
| ![Dashboard](docs/screenshots/dashboard.png) **Dashboard** | ![Risk register](docs/screenshots/risk-register.png) **Risk register and heat map** |
| ![Asset detail](docs/screenshots/asset-detail.png) **Asset with exposure gaps** | ![Red-team results](docs/screenshots/red-team-results.png) **Red-team results (simulated run)** |
| ![Policy triage](docs/screenshots/policy-triage.png) **Policy triage** | ![Config result](docs/screenshots/config-result.png) **Verified configuration** |

<details>
<summary><b>More screens</b></summary>

| | |
|---|---|
| ![Sign in](docs/screenshots/login.png) Sign in | ![Assets](docs/screenshots/assets.png) Asset registry |
| ![Exposure](docs/screenshots/exposure.png) Data exposure | ![Config verification](docs/screenshots/config-verification.png) Config verification |
| ![Red team](docs/screenshots/red-team.png) Red-team hub | ![Audit](docs/screenshots/audit-trail.png) Audit trail |
| ![Frameworks](docs/screenshots/frameworks.png) Frameworks | ![Candidates](docs/screenshots/candidate-controls.png) Candidate controls |
| ![Candidate](docs/screenshots/candidate-detail.png) Reviewing a candidate | ![Uncovered](docs/screenshots/uncovered-requirements.png) Uncovered requirements |
| ![Gap report](docs/screenshots/gap-report.png) Gap report (PDF) | |

</details>

## Try the core

Python 3.10 or newer. No database, API key or model needed.

```bash
git clone https://github.com/BilalAli6/AI-Guard.git
cd AI-Guard
pip install -e ".[dev]"
python -m aiguard_core samples/configs/ai_gateway_bad.json samples/configs/xxe_attack.xml
pytest
```

```text
ai_gateway_bad.json
  FAIL        Critical  Public / anonymous access denied (expected true, got false)
  FAIL        Critical  DLP scanning enabled on chat traffic (expected true, got false)
  ...
xxe_attack.xml
  REFUSED  Unsafe XML refused (DTDForbidden): ...
```

| File | What it shows |
|---|---|
| [`config_check.py`](aiguard_core/config_check.py) | Safe intake and the 16-rule table |
| [`canary.py`](aiguard_core/canary.py) | Canary-trap testing against any model you can call |
| [`risk.py`](aiguard_core/risk.py) | Inherent and residual scoring |
| [`mapping.py`](aiguard_core/mapping.py) | Minimum control set |
| [`frameworks.py`](aiguard_core/frameworks.py) | Splitting a framework into requirements |
| [`criticality.py`](aiguard_core/criticality.py) | Explainable criticality tiers |

## Results

Measured on the full platform.

| What | Result |
|---|---|
| Policy clause to control matching (local LLM judge) | F1 **0.81** (precision 0.69, recall 0.96) |
| Same task, TF-IDF baseline | F1 0.46 |
| Requirements imported from six frameworks | 1,351 |
| Control statuses recomputed after new evidence on 25 of 300 assets | 19, instead of 2,852 |
| Automated tests | 331 |

The matching score comes from 36 synthetic clauses labelled by one person, so treat it as an early signal and not a benchmark.

## Limits

- The red-team scanner runs in **simulated** mode unless a live, authorised endpoint is configured. Simulated outcomes are derived from the asset's control posture, so they can raise risks but never count as control evidence.
- ISO/IEC 42001 is only seeded with 12 clauses, because the standard is not freely available.
- The dashboard and asset list take just over 500 ms at 5,000 assets. Pagination is planned.

## Roadmap

**FYP-1 is complete.**

- [x] Multi-tenant platform with role-based access and an audit trail
- [x] Import of six AI and security frameworks
- [x] Three evidence levels: declared, config-verified and tested
- [x] Risk register, red-team engine and PDF gap report
- [x] Local LLM policy matching with analyst review

**FYP-2 is next. Stay tuned.**

- [ ] Live red-teaming on real, authorised endpoints
- [ ] Scheduled automation
- [ ] User study

Watch or star this repository to follow the updates.

## Stack

Python, Flask, Jinja, SQLite or PostgreSQL, scikit-learn, Ollama (bge-m3 and qwen3:8b), Docker Compose, Caddy, pytest

## Request the full project

The complete source, test suite and FYP-1 report are shared on request. [Message Bilal on LinkedIn](https://www.linkedin.com/in/muhammad-bilal-ali-saif-pro) with who you are and what you'd like to review. We read each request ourselves.

## Authors

| | Worked on |
|---|---|
| **Muhammad Bilal Ali Saif** · [GitHub](https://github.com/BilalAli6) · [LinkedIn](https://www.linkedin.com/in/muhammad-bilal-ali-saif-pro) | Red-teaming engine, risk register |
| **Syed M Umair** | Platform core: multi-tenant access, assets, evidence layers, dashboard |

Framework import, the matching pipeline and testing were built together.

Final-year project (F26-071), BS Cyber Security, FAST-NUCES Islamabad. Supervised by Dr. Qaiser Shafi and co-supervised by Adeela Waqar (PKCERT).

## License

Copyright © 2026 Muhammad Bilal Ali Saif and Syed M Umair. All rights reserved. You're welcome to read this code and run it to evaluate it. See [LICENSE](LICENSE) for anything else.
