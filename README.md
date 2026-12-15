# litellm-exposure-audit

Read-only security audit script to detect compromised `litellm` versions (`1.82.7`, `1.82.8`) across:
- System Python (`python3` / `python`)
- Local Python virtual environments (`*/bin/python*`)
- Running (or all) Docker containers

## Quick Start

```bash
git clone https://github.com/hugprat/litellm-exposure-audit.git
cd litellm-exposure-audit

# Scan $HOME virtualenvs + running Docker containers
bash audit_litellm_exposure.sh

# Scan a custom root directory and include stopped containers
ONLY_RUNNING_CONTAINERS=0 bash audit_litellm_exposure.sh /opt
```

## Output Legend

- `ok` — Not installed or outside the compromised version range
- `skip` — Docker not available or container stopped
- `ALERT` — Vulnerable version detected; isolate, rotate secrets, and inspect network/persistence

## License

MIT — Copyright (c) 2026 Hugo Prat
