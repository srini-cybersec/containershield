# ContainerShield Architecture

ContainerShield is a **fully offline, pure-Python static analyzer**. It never
executes the artifacts it scans and never makes a network call. The design goal
is a single rule engine and a single reporting pipeline that serve three very
different input dialects (Dockerfile, Docker Compose, Kubernetes) by first
normalizing them into a shared intermediate representation (IR).

## High-level flow

```mermaid
flowchart TD
    A[Files / directories] --> B[Discovery + type detection]
    B -->|Dockerfile| C1[Dockerfile parser]
    B -->|Compose| C2[Compose parser]
    B -->|Kubernetes| C3[K8s parser]
    C1 --> D[Rule engine]
    C2 --> D
    C3 --> D
    D --> E[Findings]
    E --> F[Scoring + verdict]
    F --> G{Reporter}
    G --> G1[Console]
    G --> G2[JSON]
    G --> G3[CSV]
    G --> G4[SARIF 2.1.0]
    G --> G5[HTML]
    F --> H{fail-on threshold?}
    H -->|exceeded| X[exit 1]
    H -->|ok| Z[exit 0]
```

## Components

| Layer        | Module                              | Responsibility                                  |
|--------------|-------------------------------------|-------------------------------------------------|
| Parsing      | `core/dockerfile_parser.py`         | Tokenize Dockerfiles, join continuations, stages|
|              | `core/compose_parser.py`            | Parse Compose services (line-annotated YAML)    |
|              | `core/k8s_parser.py`                | Multi-doc manifests, extract pod specs          |
| Rules        | `core/rules/*.py`                   | 34 CIS-mapped detection rules across 3 families |
| Engine       | `core/scanner.py`                   | Discovery, detection, orchestration             |
| Scoring      | `core/scoring.py`                   | Capped 0-100 risk score + 5-level verdict       |
| Config       | `config.py`                         | File / env / CLI precedence                     |
| Reporting    | `reporting/*.py`                    | console / json / csv / sarif / html             |
| CLI          | `cli.py`, `main.py`                 | `scan`, `rules`, `version` commands             |

## Intermediate representation

Every parser produces objects the rule engine understands:

- **Dockerfile** -> `Dockerfile(stages[], instructions[])`
- **Compose** -> `ComposeFile(services[])`
- **Kubernetes** -> `K8sManifest(resources[])`, each `K8sResource` exposing a
  normalized `pod_spec` and `containers` list regardless of workload kind.

A `Finding` carries `rule_id`, `severity`, `Location(path, line, resource)`,
CWE + CIS mappings, redacted `evidence`, and `remediation`.

## Line-accurate YAML

`utils/yaml_loader.py` subclasses `yaml.SafeLoader` and annotates every mapping
with a `__line__` marker so Compose and Kubernetes findings can point at the
exact source line — without giving up the safety of `SafeLoader` (no arbitrary
object construction).

## Risk scoring

The score is a **capped, weighted sum**: each severity band contributes a fixed
weight per finding, but each band's total contribution is capped so a single
noisy file cannot saturate the score. The final value is clamped to `0-100` and
mapped to `CRITICAL / HIGH_RISK / MODERATE / LOW_RISK / CLEAN`.

## Security posture

- **Zero network calls** — safe for CI and air-gapped environments.
- **No execution** — artifacts are parsed, never run.
- **Secret redaction** — any detected credential is redacted before it reaches a
  report.
- **Hardened container** — non-root UID 10001, `read_only`, `cap_drop: ALL`,
  `no-new-privileges`, `network_mode: none`.
