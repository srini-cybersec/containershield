# 🛡️ ContainerShield

> **Offline static security scanner for Dockerfiles, Docker Compose files, and Kubernetes manifests — mapped to CIS Benchmarks, with SARIF 2.1.0 output.**

[![CI](https://github.com/srini-cybersec/containershield/actions/workflows/ci.yml/badge.svg)](https://github.com/srini-cybersec/containershield/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Coverage](https://img.shields.io/badge/coverage-97%25-brightgreen.svg)](#testing)
[![Rules](https://img.shields.io/badge/rules-34-orange.svg)](#detection-rules)

ContainerShield is a **pure-Python, fully offline** static analyzer for the
configuration files that define your container supply chain. It parses
Dockerfiles, `docker-compose.yml`, and Kubernetes manifests, then evaluates
**34 detection rules** mapped to the **CIS Docker & Kubernetes Benchmarks**,
NSA/CISA hardening guidance, and CWE identifiers.

It performs **zero network calls**, never executes what it scans, and redacts
any secret it finds — making it safe to drop into CI or air-gapped pipelines.

---

## Why ContainerShield?

Container misconfigurations are one of the most common — and most preventable —
sources of cloud compromise: a `privileged: true` pod, a mounted Docker socket,
a base image on `:latest`, an `AWS` key baked into an image layer. Most of these
are visible in the *config files* long before anything is deployed.

ContainerShield catches them at the earliest possible point — **at author time
and in CI**, before an image is ever built or a pod ever scheduled.

- ✅ **One tool, three dialects** — Dockerfile, Compose, and Kubernetes through a single normalized engine.
- ✅ **Air-gap safe** — no daemon, no API, no telemetry, no network.
- ✅ **CI-native** — SARIF 2.1.0 for GitHub Code Scanning + `--fail-on` gating.
- ✅ **Explainable** — every finding carries a CWE, a CIS control, redacted evidence, and remediation.

---

## Architecture

```mermaid
flowchart LR
    A[Files / dirs] --> B[Detect type]
    B --> C1[Dockerfile parser]
    B --> C2[Compose parser]
    B --> C3[K8s parser]
    C1 & C2 & C3 --> D[Rule engine\n34 CIS-mapped rules]
    D --> E[Scoring 0-100\n+ verdict]
    E --> F[console / json / csv / sarif / html]
    E --> G{--fail-on}
    G -->|exceeded| X[exit 1]
```

See [`docs/architecture.md`](docs/architecture.md) for the full design.

---

## Installation

```bash
# From source
git clone https://github.com/srini-cybersec/containershield.git
cd containershield
pip install -e .

# Or bootstrap a dev environment (venv + dev deps + tests)
./scripts/setup.sh
```

Requires **Python 3.11+**. Runtime dependencies: `click`, `rich`, `PyYAML`, `Jinja2`.

---

## Usage

```bash
# Scan a single file (type auto-detected)
containershield scan Dockerfile

# Scan a whole project directory recursively
containershield scan ./deploy/

# Emit SARIF for GitHub Code Scanning
containershield scan ./deploy/ -f sarif -o results.sarif

# Fail a CI job if any HIGH+ issue is present
containershield scan ./deploy/ --fail-on HIGH

# Only show critical issues, and exclude a noisy rule
containershield scan Dockerfile --min-severity CRITICAL --exclude-rule CS-DKR-006

# Force a file to be treated as a specific type
containershield scan my.tmpl --target kubernetes

# List every built-in rule
containershield rules
containershield rules --target kubernetes --json
```

### Example output

```
                          ContainerShield Findings
┏━━━━━━━━━━━━┳━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Severity   ┃ Rule       ┃ Location          ┃ Issue                          ┃
┡━━━━━━━━━━━━╇━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ CRITICAL   │ CS-CMP-001 │ compose.yml (web) │ Service runs in privileged     │
│            │            │                   │ mode…                          │
│ CRITICAL   │ CS-CMP-003 │ compose.yml (web) │ Mounts the Docker daemon       │
│            │            │                   │ socket…                        │
│ HIGH       │ CS-CMP-002 │ compose.yml (web) │ Host network namespace…        │
└────────────┴────────────┴───────────────────┴────────────────────────────────┘
╭──────────────────────────── Summary ────────────────────────────╮
│ Files scanned: 1   CRITICAL: 4  HIGH: 2  MEDIUM: 3  LOW: 1       │
│ Risk score: 100/100   Verdict: CRITICAL                          │
╰──────────────────────────────────────────────────────────────────╯
```

---

## Detection Rules

ContainerShield ships **34 rules** across three families. Full list: `containershield rules`.

### Dockerfile (`CS-DKR-*`, 11 rules)

| ID | Severity | Check | CIS |
|----|----------|-------|-----|
| CS-DKR-001 | HIGH | Container runs as root (no non-root `USER`) | 4.1 |
| CS-DKR-002 | MEDIUM | Base image uses a mutable tag / `:latest` | 4.2 |
| CS-DKR-003 | LOW | `ADD` used where `COPY` is safer | 4.9 |
| CS-DKR-004 | HIGH | Remote script piped to a shell (`curl \| bash`) | 4.7 |
| CS-DKR-005 | CRITICAL | Hardcoded secret in `ENV` / `ARG` | 4.10 |
| CS-DKR-006 | LOW | No `HEALTHCHECK` defined | 4.6 |
| CS-DKR-007 | MEDIUM | Privilege escalation via `sudo` | 4.1 |
| CS-DKR-008 | MEDIUM | World-writable permissions (`chmod 777`) | 4.1 |
| CS-DKR-009 | LOW | Package install without version pinning | 4.2 |
| CS-DKR-010 | MEDIUM | Sensitive port exposed (SSH/RDP/Docker API) | 4.1 |
| CS-DKR-013 | MEDIUM | `ADD` fetches a remote URL (no checksum) | 4.9 |

### Docker Compose (`CS-CMP-*`, 10 rules)

| ID | Severity | Check | CIS |
|----|----------|-------|-----|
| CS-CMP-001 | CRITICAL | Privileged container | 5.4 |
| CS-CMP-002 | HIGH | Host network mode | 5.9 |
| CS-CMP-003 | CRITICAL | Docker socket mounted | 5.31 |
| CS-CMP-004 | HIGH | Dangerous capability added (`SYS_ADMIN`, …) | 5.3 |
| CS-CMP-005 | HIGH | Host PID/IPC namespace shared | 5.15 |
| CS-CMP-006 | LOW | Writable root filesystem | 5.12 |
| CS-CMP-007 | MEDIUM | `no-new-privileges` not set | 5.25 |
| CS-CMP-008 | HIGH | Sensitive host path bind-mounted | 5.5 |
| CS-CMP-009 | CRITICAL | Hardcoded secret in `environment` | 5.10 |
| CS-CMP-010 | MEDIUM | Container runs as root user | 5.9 |

### Kubernetes (`CS-K8S-*`, 13 rules)

| ID | Severity | Check | CIS |
|----|----------|-------|-----|
| CS-K8S-001 | CRITICAL | Privileged container | 5.2.1 |
| CS-K8S-002 | HIGH | `allowPrivilegeEscalation` not `false` | 5.2.5 |
| CS-K8S-003 | HIGH | May run as root (no `runAsNonRoot`) | 5.2.6 |
| CS-K8S-004 | HIGH | `hostNetwork: true` | 5.2.4 |
| CS-K8S-005 | HIGH | `hostPID` / `hostIPC` shared | 5.2.2 |
| CS-K8S-006 | HIGH | `hostPath` volume mounted | 5.2.4 |
| CS-K8S-007 | HIGH | Dangerous capability added | 5.2.9 |
| CS-K8S-008 | MEDIUM | Writable root filesystem | 5.2.11 |
| CS-K8S-009 | MEDIUM | Missing CPU/memory limits | 5.7.3 |
| CS-K8S-010 | MEDIUM | Image uses mutable tag | 5.5.1 |
| CS-K8S-011 | LOW | Service account token auto-mounted | 5.1.6 |
| CS-K8S-012 | HIGH | RBAC wildcard permission | 5.1.3 |
| CS-K8S-013 | MEDIUM | `hostPort` exposed | 5.2.4 |

---

## Configuration

Precedence (highest wins): **CLI flags → environment → config file → defaults**.

`.containershield.yml`:

```yaml
min_severity: INFO      # suppress findings below this severity
fail_on: HIGH           # exit 1 if any finding at/above this severity
exclude_rules:
  - CS-DKR-006          # e.g. ignore missing HEALTHCHECK
```

Environment variables:

```bash
export CONTAINERSHIELD_MIN_SEVERITY=MEDIUM
export CONTAINERSHIELD_EXCLUDE_RULES=CS-DKR-006,CS-CMP-006
export CONTAINERSHIELD_FAIL_ON=CRITICAL
```

---

## Output Formats

| Format  | Flag | Use case |
|---------|------|----------|
| Console | `-f console` | Human-readable Rich table (default) |
| JSON    | `-f json`    | Machine parsing / pipelines |
| CSV     | `-f csv`     | Spreadsheets / ticketing |
| SARIF   | `-f sarif`   | GitHub Code Scanning, IDE integrations |
| HTML    | `-f html`    | Shareable executive report |

Risk score maps to a verdict: **CRITICAL** (≥80 or any critical finding),
**HIGH_RISK** (≥50 or any high), **MODERATE** (≥25), **LOW_RISK** (>0), **CLEAN** (0).

---

## Docker

The scanner ships as a hardened, non-root image:

```bash
docker build -t containershield .

# Scan a mounted project, fully sandboxed (no network, read-only, no caps)
docker run --rm --network none --read-only \
    -v "$PWD:/project:ro" containershield scan /project
```

Or via Compose:

```bash
docker compose run --rm containershield scan /project
```

Image hardening: non-root **UID 10001**, `read_only`, `cap_drop: ALL`,
`no-new-privileges`, `network_mode: none`.

---

## GitHub Actions integration

```yaml
- name: ContainerShield scan
  run: |
    pip install containershield
    containershield scan . -f sarif -o containershield.sarif --fail-on HIGH

- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: containershield.sarif
```

---

## Testing

```bash
pytest tests/ -v --cov=src --cov-report=term-missing
```

- **102 tests**, **97% coverage**
- `black`, `ruff`, `mypy` clean; `bandit` reports **zero** findings
- CI runs the full gate on Python 3.11 & 3.12, builds the Docker image, and self-scans the sample manifests

---

## Security Considerations

- **Fully passive & offline.** ContainerShield parses configuration; it never
  builds images, runs containers, or contacts any network endpoint. No
  authorization is required to run it.
- **Secret redaction.** Detected credentials are redacted before appearing in
  any report (only a short prefix is retained for triage).
- **Defensive parsing.** A malformed or malicious file records a parse error and
  is skipped — it never aborts a scan or executes code.
- **Static analysis is not a substitute** for runtime admission control (e.g.
  Pod Security Standards, OPA/Gatekeeper) or image vulnerability scanning. Use
  ContainerShield as the shift-left first line of defense.

---

## Contributing

1. Fork and create a feature branch.
2. Add a rule under `src/core/rules/` with a `RuleMeta` (id, severity, CWE, CIS, remediation) and tests.
3. Ensure `black`, `ruff`, `mypy`, `bandit`, and `pytest` all pass.
4. Open a PR — CI must be green.

New rule IDs follow `CS-<FAMILY>-NNN` (`DKR`, `CMP`, `K8S`).

---

## License

[MIT](LICENSE) © 2026 srini-cybersec

---

> ContainerShield is a defensive security tool intended for auditing
> infrastructure you own or are authorized to assess.
