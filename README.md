# Asur 🔺

**Autonomous red-team security research agent.**

Asur is a CLI-first security agent built for authorized web security research.
It wraps best-in-class tools (gobuster, httpx, and more) under an intelligent
orchestration layer: run individual modules manually, or let the agent loop
plan and execute a full DAST assessment end-to-end.

> ⚠️ **For authorized testing only.** Asur requires explicit opt-in (`--authorized`)
> before running any active scan. Never use it against targets you don't own or
> have written permission to test.

---

## Features (v0.1 — Enumeration)

| Module | What it does |
|---|---|
| **Subdomain enum** | `gobuster dns` with a bundled 5,000-entry wordlist (auto-upgrades to SecLists if installed) |
| **Directory enum** | `gobuster dir` with a bundled 4,751-entry wordlist + configurable extensions |
| **Project folders** | Every scan writes structured JSON + raw logs to `~/asur-projects/<project>/` |
| **Target state** | Persistent `target.json` accumulates findings across module runs |

### Planned modules

- `recon` — DNS records, tech fingerprinting, WAF detection, TLS audit
- `crawl` — Spider + JS endpoint extraction
- `vuln` — Header misconfigs, CORS, open redirects, reflected XSS probes, SQLi error patterns
- `scan` — Full DAST pipeline (enum → crawl → vuln → report)
- `report` — HTML + Markdown + JSON severity-ranked report

---

## Requirements

- Python ≥ 3.11
- [gobuster](https://github.com/OJ/gobuster) (`brew install gobuster` / `apt install gobuster`)

Optional but recommended:

- [SecLists](https://github.com/danielmiessler/SecLists) — Asur auto-detects it and uses larger wordlists automatically.

---

## Installation

```bash
git clone https://github.com/nrpartheev/asur.git
cd asur
pip install -e ".[dev]"
```

Verify:

```bash
asur --help
```

---

## Usage

### Enumeration

```bash
# Full enum (subdomains + directories) — requires --authorized flag
asur enum example.com --authorized --project my_project

# Subdomains only
asur enum example.com --authorized --no-dirs -p my_project

# Directories only with custom extensions
asur enum example.com --authorized --no-subdomains --ext "php,asp,aspx,json" -p my_project

# Custom wordlists
asur enum example.com --authorized \
  --wl-subs ~/wordlists/my-subs.txt \
  --wl-dirs ~/wordlists/my-dirs.txt \
  -p my_project
```

### Project output structure

```
~/asur-projects/<project>/
├── target.json          ← accumulated target state
├── recon/
│   ├── subdomains.json  ← structured subdomain results
│   └── subdomains_raw.txt
├── discovery/
│   ├── directories.json ← structured path results
│   └── directories_raw.txt
├── vulns/               ← (future) vulnerability findings
├── screenshots/         ← (future) page captures
├── report/              ← (future) HTML/MD/JSON reports
└── logs/
    ├── gobuster_dns.log
    └── gobuster_dir.log
```

### Result schema

**`recon/subdomains.json`**
```json
{
  "domain": "example.com",
  "timestamp": "2026-12-03T15:00:00Z",
  "wordlist": "/path/to/subdomains.txt",
  "elapsed_seconds": 42.1,
  "count": 12,
  "subdomains": ["api.example.com", "www.example.com", "..."]
}
```

**`discovery/directories.json`**
```json
{
  "target_url": "https://example.com",
  "timestamp": "2026-12-03T15:00:00Z",
  "wordlist": "/path/to/directories.txt",
  "extensions": "php,html,js,json,txt,bak,zip,xml,env",
  "elapsed_seconds": 180.5,
  "count": 34,
  "paths": [
    { "url": "https://example.com/admin", "status": 200, "size": 4321 },
    { "url": "https://example.com/api",   "status": 301, "size": 0 }
  ]
}
```

---

## Architecture

```
asur/
├── cli.py               ← Typer entry point
├── core/
│   ├── config.py        ← Paths, defaults, project layout
│   ├── target.py        ← Target state model (JSON-serialisable)
│   └── logger.py        ← Rich-based structured logger
├── modules/
│   ├── enumeration.py   ← gobuster dns + dir wrappers
│   └── ...              ← (future modules)
├── report/              ← (future) report generators
└── wordlists/
    ├── subdomains.txt   ← 5,000 entries (SecLists top-1m subset)
    └── directories.txt  ← 4,751 entries (SecLists common.txt)
```

The agent loop (planned for v0.2) will sit above the modules:
```
plan → pick module → run → read JSON → update target state → reason → next module → …
```
Until coverage criteria is met, then emit report.

---

## Contributing

PRs welcome. Keep modules self-contained: each module takes a `Target` and a
`paths` dict, appends to `target.findings`, and writes structured JSON output.
That contract is what the agent loop relies on.

---

## License

MIT
