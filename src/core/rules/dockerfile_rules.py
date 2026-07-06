"""Dockerfile security rules mapped to CIS Docker Benchmark controls."""

from __future__ import annotations

import re
from collections.abc import Iterable

from ...utils.secrets import find_secrets, is_sensitive_key, looks_like_secret_value
from ..dockerfile_parser import Dockerfile
from ..models import Finding, Severity, Target
from .base import Rule, RuleMeta, RuleRegistry

registry = RuleRegistry(target=Target.DOCKERFILE)

_DOC = "https://docs.docker.com/develop/develop-images/dockerfile_best-practices/"


@registry.register(
    RuleMeta(
        id="CS-DKR-001",
        title="Container runs as root",
        severity=Severity.HIGH,
        target=Target.DOCKERFILE,
        remediation="Add a non-root 'USER' instruction before CMD/ENTRYPOINT in "
        "the final stage (e.g. 'RUN adduser -D app && USER app').",
        cwe="CWE-250",
        cis="CIS Docker 4.1",
        references=(_DOC,),
    )
)
def no_root_user(df: Dockerfile, path: str) -> Iterable[Finding]:
    stage = df.final_stage
    if stage is None:
        return
    last_user = None
    last_user_line = stage.line
    for inst in stage.instructions:
        if inst.cmd == "USER":
            last_user = inst.argument.split(":")[0].strip()
            last_user_line = inst.line
    if last_user is None:
        yield registry.rules[0].meta.finding(
            path,
            "Final build stage never sets a non-root USER; the container will "
            "run as root (UID 0).",
            line=stage.line,
        )
    elif last_user in {"root", "0"}:
        yield registry.rules[0].meta.finding(
            path,
            f"Final USER is '{last_user}', which runs the container as root.",
            line=last_user_line,
            evidence=f"USER {last_user}",
        )


@registry.register(
    RuleMeta(
        id="CS-DKR-002",
        title="Base image uses mutable tag",
        severity=Severity.MEDIUM,
        target=Target.DOCKERFILE,
        remediation="Pin the base image to a specific version tag and ideally a "
        "digest (e.g. 'python:3.11.9-slim@sha256:...').",
        cwe="CWE-1104",
        cis="CIS Docker 4.2",
        references=(_DOC,),
    )
)
def mutable_base_tag(df: Dockerfile, path: str) -> Iterable[Finding]:
    for stage in df.stages:
        image = stage.base_image
        # Skip references to earlier named stages in multi-stage builds.
        earlier = {s.name for s in df.stages if s is not stage}
        if image in earlier:
            continue
        if "@sha256:" in image:
            continue
        tag = image.rsplit(":", 1)[-1] if ":" in image.rsplit("/", 1)[-1] else ""
        if not tag or tag == "latest":
            yield _meta("CS-DKR-002").finding(
                path,
                f"Base image '{image}' is not pinned to an immutable version"
                f"{' (implicit :latest)' if not tag else ''}.",
                line=stage.line,
                evidence=f"FROM {image}",
            )


@registry.register(
    RuleMeta(
        id="CS-DKR-003",
        title="ADD used instead of COPY",
        severity=Severity.LOW,
        target=Target.DOCKERFILE,
        remediation="Use 'COPY' for local files. 'ADD' has implicit tar "
        "extraction and remote-fetch behaviour that can be abused.",
        cwe="CWE-669",
        cis="CIS Docker 4.9",
        references=(_DOC,),
    )
)
def add_instead_of_copy(df: Dockerfile, path: str) -> Iterable[Finding]:
    for inst in df.by_command("ADD"):
        arg = inst.argument
        if arg.startswith("--"):  # e.g. --chown ...
            arg_body = arg.split(None, 1)[1] if " " in arg else arg
        else:
            arg_body = arg
        is_remote = bool(re.match(r"https?://", arg_body.strip()))
        if is_remote:
            yield _meta("CS-DKR-013").finding(
                path,
                "ADD fetches a remote URL, bypassing checksum verification.",
                line=inst.line,
                evidence=f"ADD {arg}",
            )
        else:
            yield _meta("CS-DKR-003").finding(
                path,
                "ADD used for a local path where COPY is safer.",
                line=inst.line,
                evidence=f"ADD {arg}",
            )


# CS-DKR-013 shares the check above; declare its metadata so it appears in listings.
registry.rules.append(
    Rule(
        meta=RuleMeta(
            id="CS-DKR-013",
            title="ADD fetches remote URL",
            severity=Severity.MEDIUM,
            target=Target.DOCKERFILE,
            remediation="Download with a pinned checksum via RUN curl + sha256sum "
            "verification, or COPY a vendored artifact instead of ADD <url>.",
            cwe="CWE-494",
            cis="CIS Docker 4.9",
            references=(_DOC,),
        ),
        check=lambda data, path: iter(()),
    )
)


@registry.register(
    RuleMeta(
        id="CS-DKR-004",
        title="Remote script piped to shell",
        severity=Severity.HIGH,
        target=Target.DOCKERFILE,
        remediation="Download the script, verify its checksum/signature, then "
        "execute it as a separate step. Never pipe curl/wget straight to a shell.",
        cwe="CWE-494",
        cis="CIS Docker 4.7",
        references=(_DOC,),
    )
)
def curl_pipe_shell(df: Dockerfile, path: str) -> Iterable[Finding]:
    pattern = re.compile(
        r"(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba|z|da)?sh", re.IGNORECASE
    )
    for inst in df.by_command("RUN"):
        if pattern.search(inst.argument):
            yield _meta("CS-DKR-004").finding(
                path,
                "RUN pipes a downloaded script directly into a shell "
                "interpreter (curl|bash pattern).",
                line=inst.line,
                evidence=inst.argument[:120],
            )


@registry.register(
    RuleMeta(
        id="CS-DKR-005",
        title="Hardcoded secret in Dockerfile",
        severity=Severity.CRITICAL,
        target=Target.DOCKERFILE,
        remediation="Never bake secrets into image layers. Use build secrets "
        "('RUN --mount=type=secret'), runtime env injection, or a secrets manager.",
        cwe="CWE-798",
        cis="CIS Docker 4.10",
        references=(_DOC,),
    )
)
def hardcoded_secret(df: Dockerfile, path: str) -> Iterable[Finding]:
    from ...utils.secrets import redact

    for inst in df.by_command("ENV", "ARG"):
        # High-signal pattern match on the raw argument.
        matches = find_secrets(inst.argument)
        for name, redacted in matches:
            yield _meta("CS-DKR-005").finding(
                path,
                f"{inst.cmd} appears to contain a {name}.",
                line=inst.line,
                evidence=f"{name}: {redacted}",
            )
        # KEY=value where the key name looks sensitive. Skip when a signature
        # match already fired on this instruction to avoid double-reporting.
        if matches:
            continue
        for key, value in _iter_kv(inst.argument):
            if is_sensitive_key(key) and looks_like_secret_value(value):
                yield _meta("CS-DKR-005").finding(
                    path,
                    f"{inst.cmd} '{key}' hardcodes a credential value into the image.",
                    line=inst.line,
                    evidence=f"{key}={redact(value)}",
                )


@registry.register(
    RuleMeta(
        id="CS-DKR-006",
        title="No HEALTHCHECK defined",
        severity=Severity.LOW,
        target=Target.DOCKERFILE,
        remediation="Add a HEALTHCHECK so orchestrators can detect and restart "
        "unhealthy containers.",
        cwe="CWE-1059",
        cis="CIS Docker 4.6",
        references=(_DOC,),
    )
)
def missing_healthcheck(df: Dockerfile, path: str) -> Iterable[Finding]:
    if df.stages and not df.by_command("HEALTHCHECK"):
        yield _meta("CS-DKR-006").finding(
            path,
            "No HEALTHCHECK instruction; container health cannot be observed.",
            line=df.final_stage.line if df.final_stage else 0,
        )


@registry.register(
    RuleMeta(
        id="CS-DKR-007",
        title="Privilege escalation via sudo",
        severity=Severity.MEDIUM,
        target=Target.DOCKERFILE,
        remediation="Avoid installing or invoking sudo in images. Set the "
        "required USER directly instead.",
        cwe="CWE-250",
        cis="CIS Docker 4.1",
        references=(_DOC,),
    )
)
def sudo_usage(df: Dockerfile, path: str) -> Iterable[Finding]:
    for inst in df.by_command("RUN"):
        if re.search(r"\bsudo\b", inst.argument):
            yield _meta("CS-DKR-007").finding(
                path,
                "RUN invokes 'sudo', enabling privilege escalation inside the image.",
                line=inst.line,
                evidence=inst.argument[:120],
            )


@registry.register(
    RuleMeta(
        id="CS-DKR-008",
        title="World-writable permissions set",
        severity=Severity.MEDIUM,
        target=Target.DOCKERFILE,
        remediation="Grant the least privilege required; avoid 'chmod 777'. Use "
        "specific owners and 0644/0755 modes.",
        cwe="CWE-732",
        cis="CIS Docker 4.1",
        references=(_DOC,),
    )
)
def world_writable(df: Dockerfile, path: str) -> Iterable[Finding]:
    for inst in df.by_command("RUN", "COPY", "ADD"):
        if re.search(r"chmod\s+(-\w+\s+)*(0?777|a\+rwx|o\+w)\b", inst.argument):
            yield _meta("CS-DKR-008").finding(
                path,
                "Sets world-writable permissions (chmod 777 / o+w).",
                line=inst.line,
                evidence=inst.argument[:120],
            )


@registry.register(
    RuleMeta(
        id="CS-DKR-009",
        title="Package install without version pin",
        severity=Severity.LOW,
        target=Target.DOCKERFILE,
        remediation="Pin package versions (e.g. 'apt-get install pkg=1.2.3') for "
        "reproducible, auditable builds.",
        cwe="CWE-1104",
        cis="CIS Docker 4.2",
        references=(_DOC,),
    )
)
def unpinned_packages(df: Dockerfile, path: str) -> Iterable[Finding]:
    installers = re.compile(
        r"\b(apt-get|apt)\s+install\b|\bapk\s+add\b|\byum\s+install\b|\bpip3?\s+install\b"
    )
    for inst in df.by_command("RUN"):
        arg = inst.argument
        if not installers.search(arg):
            continue
        # Heuristic: an install command with no '=' / '==' pin and no requirements file.
        has_pin = "==" in arg or re.search(r"[A-Za-z0-9_.-]+=[0-9]", arg)
        uses_reqfile = "-r " in arg or "requirements" in arg
        if not has_pin and not uses_reqfile:
            yield _meta("CS-DKR-009").finding(
                path,
                "Package installation does not pin versions; builds are "
                "non-reproducible and may pull vulnerable releases.",
                line=inst.line,
                evidence=arg[:120],
            )


@registry.register(
    RuleMeta(
        id="CS-DKR-010",
        title="Sensitive port exposed",
        severity=Severity.MEDIUM,
        target=Target.DOCKERFILE,
        remediation="Do not EXPOSE administrative ports (SSH/22, RDP/3389). Manage "
        "containers via the orchestrator, not in-container remote access.",
        cwe="CWE-284",
        cis="CIS Docker 4.1",
        references=(_DOC,),
    )
)
def sensitive_expose(df: Dockerfile, path: str) -> Iterable[Finding]:
    sensitive = {"22": "SSH", "23": "Telnet", "3389": "RDP", "2375": "Docker API"}
    for inst in df.by_command("EXPOSE"):
        for token in inst.argument.split():
            port = token.split("/")[0]
            if port in sensitive:
                yield _meta("CS-DKR-010").finding(
                    path,
                    f"Exposes {sensitive[port]} port {port}; remote-management "
                    "surfaces should not live inside containers.",
                    line=inst.line,
                    evidence=f"EXPOSE {token}",
                )


def _meta(rule_id: str) -> RuleMeta:
    for rule in registry.rules:
        if rule.meta.id == rule_id:
            return rule.meta
    raise KeyError(rule_id)  # pragma: no cover


def _iter_kv(argument: str) -> Iterable[tuple[str, str]]:
    """Yield KEY=value pairs from an ENV/ARG argument string."""
    # Handle both "ENV KEY=value" and legacy "ENV KEY value" (single pair) forms.
    tokens = re.findall(r"(\w[\w.-]*)=((?:\"[^\"]*\")|(?:'[^']*')|\S+)", argument)
    if tokens:
        for key, value in tokens:
            yield key, value.strip("'\"")
        return
    parts = argument.split(None, 1)
    if len(parts) == 2 and "=" not in parts[0]:
        yield parts[0], parts[1].strip("'\"")
