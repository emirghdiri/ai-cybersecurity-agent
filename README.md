# SentinelPath

**AI Agent for Vulnerability & Attack Path Analysis**

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-backend-009688?logo=fastapi&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-lab-2496ED?logo=docker&logoColor=white)
[![tests](https://github.com/emirghdiri/ai-cybersecurity-agent/actions/workflows/tests.yml/badge.svg)](https://github.com/emirghdiri/ai-cybersecurity-agent/actions/workflows/tests.yml)
![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)

**English** | [Français](README.fr.md)

---

## Overview

On a real infrastructure, manually correlating known vulnerabilities with the network topology is slow, and it is hard to know which flaw to fix first. A critical CVE on an isolated service matters less than a medium one that opens the way to the database.

**SentinelPath** is an orchestrating AI agent that automates this chain: it collects the infrastructure, detects the CVEs of each service through the NVD database, builds an attack graph, derives the possible paths to critical assets, prioritizes the risk and explains everything in natural language.

Guiding principle: **the tools compute, the AI agent explains.** No CVE or attack path is ever guessed by the LLM; everything comes from deterministic, verifiable Python modules that the agent calls as tools.

---

## Architecture

![SentinelPath Architecture](docs/architecture.jpg)

The platform is organized into six blocks:

1. **Lab**: a **Kali Linux** attacker machine and an **Ubuntu Server** target machine, whose services run in Docker containers split between a public network (`public_net`, exposed) and an isolated internal network (`internal_net`).
2. **Data Collector** (`backend/live_collector.py`, paramiko): the Python orchestrator for data collection. Over SSH, it runs `nmap -sV -p-` on Kali (external view, as seen by an attacker) and retrieves `nmap_scan.xml`; it then runs the local inventory on Ubuntu (containers, Docker networks) and retrieves the result over SFTP. The two views are merged into `collector_output.json`.
3. **Analysis engine, 100% deterministic** (no LLM in the computations): Vulnerability Analyzer (NVD API + SQLite cache, CISA KEV), Attack Graph Builder (NetworkX DiGraph), Attack Path Finder (NetworkX `all_simple_paths`) and Risk Analyzer (max CVSS × impact weight).
4. **REST backend** (FastAPI + SQLite): the single gateway to the results and the analysis history (`/import`, `/analyze`, `/collect-and-analyze`, `/analyses`, `/vulnerabilities`, `/graph`, `/attack-paths`, `/risk-analysis`, `/health`).
5. **AI agent** (Groq, `openai/gpt-oss-20b`): through tool calling, it queries the results **exclusively via the REST API** (read-only tools) and has a single action, `launch_analysis`, which triggers a live collection after explicit confirmation from the user. It does not compute any CVE, graph, path or score.
6. **Web interface** (HTML / CSS / JavaScript): dashboard, interactive attack graph (Cytoscape.js) and chat with the agent.

**Data flow**

```
Kali (nmap) + Ubuntu (inventory) ──SSH/SFTP──► Data Collector ──► collector_output.json
    ──► Analysis engine ──► REST backend (SQLite) ◄──► AI agent
                                   ▲
                                   └──► Web interface
```

Each step communicates through a JSON file with a documented format, so every module can be tested and replayed independently.

---

## Key Features

- **One-click live collection**: from the interface (or the agent), SentinelPath uses SSH to launch an Nmap scan from the attacker machine and an inventory on the target machine (ports, services, Docker containers and networks), then merges the two views to identify which services are actually exposed.
- **Internal assets analyzed**: containers with no published port, invisible to an external scan (database, cache, etc.), are identified from their Docker image. An imprecise tag (`latest`) leaves the version "unknown" rather than guessing it.
- **Vulnerability detection via NVD**, with a local SQLite cache, and flagging of **actively exploited CVEs** (CISA KEV catalog).
- **Realistic attack graph** (NetworkX), including pivots between containers through internal Docker networks.
- **Attack paths** from the attacker machine to each critical asset, with a **risk score** that combines the worst CVSS on the path, the nature of the target (internal asset or entry point) and the presence of exploited CVEs.
- **AI agent with tool calling** (Groq, `openai/gpt-oss-20b`): it chooses which tools to call (vulnerabilities, graph, paths, risk, history), compares two analyses and can launch a new collection on request. It does not invent data: missing information is reported explicitly ("not available", "unknown vulnerabilities").
- **Web interface**: dashboard, exploited-CVE filter, interactive graph, paths ranked by risk, analysis history and chat with the agent.

---

## Tech Stack

| Area | Technologies |
|---|---|
| Language | Python |
| Backend API | FastAPI |
| Storage | SQLite (analysis history, CVE cache) |
| Attack graph | NetworkX |
| Collection | Nmap, psutil, Docker, SSH/SFTP (paramiko) |
| Vulnerability data | NVD API 2.0, CISA KEV catalog |
| AI agent | Groq API, tool calling (`openai/gpt-oss-20b`) |
| Frontend | HTML / JavaScript |
| Graph visualization | Cytoscape.js |
| Tests | pytest, GitHub Actions |

---

## Lab Environment

The project is developed and evaluated on an isolated lab made of two virtual machines:

- **Attacker machine**: Kali Linux, from which the external scans are launched.
- **Target machine**: Ubuntu Server, which hosts several intentionally vulnerable services in Docker containers.

The containers are split across two networks: a **public network**, exposed to the attacker machine, and an **isolated internal network**, reachable only by certain containers that act as pivots. This separation makes it possible to verify that SentinelPath detects not only directly exposed flaws, but also multi-step attack paths.

---

## Project Structure

```
.
├── collector/       Local inventory (psutil, Docker) and merge with the Nmap scan
├── vulnerability/   CVE lookup via the NVD API (SQLite cache, CISA KEV status)
├── agent/           Attack graph, paths, risk score, and AI agent (Groq)
├── backend/         FastAPI API: analyses, live collection over SSH, chat with the agent
├── frontend/        Web interface: dashboard, interactive graph, chat
├── tests/           Automated tests (pytest), run by GitHub Actions
├── samples/         Sample input and output files (fictitious data)
└── docs/            Documentation and architecture diagrams
```

---

## Getting Started

**1. Clone the repository and install the dependencies**

```bash
git clone https://github.com/emirghdiri/ai-cybersecurity-agent.git
cd ai-cybersecurity-agent
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

**2. Configure the keys** (environment variables only, never in the code)

```bash
export GROQ_API_KEY="..."     # AI agent (chat)
export NVD_API_KEY="..."      # optional: speeds up NVD requests
```

**3. Configure live collection** (SSH access to both lab machines)

```bash
export KALI_SSH_HOST="<kali-ip>"     KALI_SSH_USER="kali"  KALI_SSH_KEY="~/.ssh/id_ed25519"
export UBUNTU_SSH_HOST="<ubuntu-ip>" UBUNTU_SSH_USER="..." UBUNTU_SSH_KEY="~/.ssh/id_ed25519"
export NMAP_TARGET="<target-ip-on-the-lab-network>"
```

On Kali, allow only the exact scan command with `sudo visudo -f /etc/sudoers.d/sentinelpath-nmap`:

```
kali ALL=(root) NOPASSWD: /usr/bin/nmap -sV -T4 -p- -oX /home/kali/sentinelpath_nmap.xml <target-ip>
```

An `nmap *` rule would effectively grant root access (`--script`), which is why all the arguments are fixed.

**4. (Optional) Create a login account**

Without a password, SentinelPath opens directly from this PC and the Tailscale network, and rejects any request coming from the internet. A password is only needed to publish it on the internet (Funnel):

```bash
python -m backend.auth      # prompts for the password and saves it
```

The password itself is never stored: only its PBKDF2 hash is, in `~/.sentinelpath/auth.json` (outside the repository; the `SENTINELPATH_PASSWORD_HASH` variable takes precedence). `SENTINELPATH_AUTH=required` denies all access until a password is set.

**5. Start SentinelPath**

```bash
python -m uvicorn backend.main:app --reload
```

Open http://127.0.0.1:8000, then click **Lancer une analyse** ("Run an analysis": live collection followed by analysis; the interface is in French). If live collection is not configured, import a `collector_output.json` via `POST /import` (see http://127.0.0.1:8000/docs).

**6. Run the tests**

```bash
pytest
```

The tests use neither the network nor the VMs. Real scan results (`local_inventory.json`, `nmap_scan.xml`, `collector_output.json`, the `backend/data/` database, etc.) are excluded from the repository by `.gitignore`.

---

## HTTPS Deployment

**Demo on this PC: `https://sentinelpath.local`** (locally trusted certificate, [mkcert](https://github.com/FiloSottile/mkcert)):

```powershell
winget install FiloSottile.mkcert
mkcert -install                                   # local certificate authority
mkdir $HOME\.sentinelpath\certs; cd $HOME\.sentinelpath\certs
mkcert -cert-file sentinelpath.pem -key-file sentinelpath-key.pem sentinelpath.local localhost 127.0.0.1
# as administrator: add "127.0.0.1 sentinelpath.local" to the hosts file
.\scripts\start_https.ps1                         # from the project root
```

The certificates stay outside the repository. The AI agent then calls the API over HTTPS, trusting only this local authority (`SENTINELPATH_CA_BUNDLE`).

**Recommended option: private HTTPS, no password (Tailscale Serve).** A real certificate and a `https://<machine>.<tailnet>.ts.net` address, accessible only to members of the Tailscale network (the team, invited jury members):

```bash
# once, by the Tailscale network administrator: enable "HTTPS Certificates"
# at https://login.tailscale.com/admin/dns
python -m uvicorn backend.main:app      # with no password configured
tailscale serve --bg 8000
```

Without a password, the server accepts only this PC and members of the Tailscale network (identity added by Tailscale); any request relayed from the internet is rejected (403).

**Public option (Tailscale Funnel), password required:**

SentinelPath can be published with a real HTTPS certificate and a free fixed address using **Tailscale Funnel**, without opening a port on the router:

```bash
tailscale funnel --bg 8000          # https://<machine>.<tailnet>.ts.net -> 127.0.0.1:8000
tailscale funnel status             # public address
tailscale funnel --https=443 off    # stop publishing
```

The server stays bound to `127.0.0.1`; only Funnel makes it reachable. **Login is then essential**: without it, anyone could launch scans on the lab and use up the Groq quota. Protections in place: hashed password (PBKDF2, 600,000 iterations), signed session cookie (`HttpOnly`, `Secure`, `SameSite=Lax`, 8 h), lockout after 5 failed attempts, all routes protected (including `/docs` and the chat), `X-Frame-Options` and `nosniff` headers.

---

## Limits

- CVEs are **inferred from software versions** (NVD database): whether they are actually exploitable on the machine is not tested.
- The version of an internal container comes from its Docker **image tag**, not from a direct measurement.
- The risk score is deliberately simple and explainable (worst CVSS, nature of the target, exploited-CVE bonus): it is a prioritization aid, not a probability of attack.

---

## Authors

| | Role | GitHub |
|---|---|---|
| **Amir Ghdiri** | Collection, infrastructure, AI agent | [@emirghdiri](https://github.com/emirghdiri) |
| **Arij Cheikhrouhou** | Vulnerability analysis, backend | [@arijcheikhrouhou](https://github.com/arijcheikhrouhou) |

The team's working rules are described in [CONTRIBUTING.md](CONTRIBUTING.md) (in French).

---

## License

Distributed under the MIT License. See [LICENSE](LICENSE).

> Educational project. The scanning tools must only be used on systems for which you have explicit authorization.
