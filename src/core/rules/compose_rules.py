"""Docker Compose security rules mapped to CIS Docker Benchmark controls."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from ...utils.secrets import (
    find_secrets,
    is_sensitive_key,
    looks_like_secret_value,
    redact,
)
from ..compose_parser import ComposeFile
from ..models import Finding, Severity, Target
from .base import RuleMeta, RuleRegistry

registry = RuleRegistry(target=Target.COMPOSE)

_REF = "https://docs.docker.com/compose/compose-file/"


def _meta(rule_id: str) -> RuleMeta:
    for rule in registry.rules:
        if rule.meta.id == rule_id:
            return rule.meta
    raise KeyError(rule_id)  # pragma: no cover


def _as_list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    if value is None:
        return []
    return [value]


def _env_items(config: dict[str, Any]) -> Iterable[tuple[str, str]]:
    """Normalize the ``environment`` block (list or dict) into KEY,value pairs."""
    env = config.get("environment")
    if isinstance(env, dict):
        for key, value in env.items():
            if key == "__line__":
                continue
            yield str(key), "" if value is None else str(value)
    elif isinstance(env, list):
        for item in env:
            if isinstance(item, str) and "=" in item:
                key, value = item.split("=", 1)
                yield key, value


@registry.register(
    RuleMeta(
        id="CS-CMP-001",
        title="Privileged container",
        severity=Severity.CRITICAL,
        target=Target.COMPOSE,
        remediation="Remove 'privileged: true'. Grant only the specific "
        "capabilities the workload needs via 'cap_add'.",
        cwe="CWE-250",
        cis="CIS Docker 5.4",
        references=(_REF,),
    )
)
def privileged(compose: ComposeFile, path: str) -> Iterable[Finding]:
    for svc in compose.services:
        if svc.config.get("privileged") is True:
            yield _meta("CS-CMP-001").finding(
                path,
                "Service runs in privileged mode, disabling nearly all container "
                "isolation.",
                line=svc.line,
                resource=svc.name,
                evidence="privileged: true",
            )


@registry.register(
    RuleMeta(
        id="CS-CMP-002",
        title="Host network mode",
        severity=Severity.HIGH,
        target=Target.COMPOSE,
        remediation="Use the default bridge network and publish only required "
        "ports instead of 'network_mode: host'.",
        cwe="CWE-668",
        cis="CIS Docker 5.9",
        references=(_REF,),
    )
)
def host_network(compose: ComposeFile, path: str) -> Iterable[Finding]:
    for svc in compose.services:
        if str(svc.config.get("network_mode", "")).lower() == "host":
            yield _meta("CS-CMP-002").finding(
                path,
                "Service shares the host network namespace, bypassing network "
                "isolation and firewall boundaries.",
                line=svc.line,
                resource=svc.name,
                evidence="network_mode: host",
            )


@registry.register(
    RuleMeta(
        id="CS-CMP-003",
        title="Docker socket mounted",
        severity=Severity.CRITICAL,
        target=Target.COMPOSE,
        remediation="Do not mount '/var/run/docker.sock'. Access to it is "
        "equivalent to root on the host.",
        cwe="CWE-269",
        cis="CIS Docker 5.31",
        references=(_REF,),
    )
)
def docker_socket(compose: ComposeFile, path: str) -> Iterable[Finding]:
    for svc in compose.services:
        for vol in _as_list(svc.config.get("volumes")):
            source = (
                vol.split(":")[0]
                if isinstance(vol, str)
                else (vol.get("source", "") if isinstance(vol, dict) else "")
            )
            if "docker.sock" in str(source):
                yield _meta("CS-CMP-003").finding(
                    path,
                    "Mounts the Docker daemon socket, granting host-root "
                    "equivalent control to the container.",
                    line=svc.line,
                    resource=svc.name,
                    evidence=str(vol)[:100],
                )


@registry.register(
    RuleMeta(
        id="CS-CMP-004",
        title="Dangerous Linux capability added",
        severity=Severity.HIGH,
        target=Target.COMPOSE,
        remediation="Drop all capabilities ('cap_drop: [ALL]') and add back only "
        "the minimal set required. Avoid SYS_ADMIN/NET_ADMIN/ALL.",
        cwe="CWE-250",
        cis="CIS Docker 5.3",
        references=(_REF,),
    )
)
def dangerous_caps(compose: ComposeFile, path: str) -> Iterable[Finding]:
    dangerous = {
        "ALL",
        "SYS_ADMIN",
        "NET_ADMIN",
        "SYS_PTRACE",
        "SYS_MODULE",
        "DAC_OVERRIDE",
    }
    for svc in compose.services:
        for cap in _as_list(svc.config.get("cap_add")):
            name = str(cap).upper().removeprefix("CAP_")
            if name in dangerous:
                yield _meta("CS-CMP-004").finding(
                    path,
                    f"Adds dangerous capability CAP_{name}.",
                    line=svc.line,
                    resource=svc.name,
                    evidence=f"cap_add: {cap}",
                )


@registry.register(
    RuleMeta(
        id="CS-CMP-005",
        title="Host PID/IPC namespace shared",
        severity=Severity.HIGH,
        target=Target.COMPOSE,
        remediation="Remove 'pid: host' / 'ipc: host' so the container keeps its "
        "own process and IPC namespaces.",
        cwe="CWE-668",
        cis="CIS Docker 5.15",
        references=(_REF,),
    )
)
def host_namespaces(compose: ComposeFile, path: str) -> Iterable[Finding]:
    for svc in compose.services:
        for key in ("pid", "ipc"):
            if str(svc.config.get(key, "")).lower() == "host":
                yield _meta("CS-CMP-005").finding(
                    path,
                    f"Service shares the host {key.upper()} namespace, enabling "
                    "cross-container process/IPC visibility.",
                    line=svc.line,
                    resource=svc.name,
                    evidence=f"{key}: host",
                )


@registry.register(
    RuleMeta(
        id="CS-CMP-006",
        title="Root filesystem is writable",
        severity=Severity.LOW,
        target=Target.COMPOSE,
        remediation="Set 'read_only: true' and mount tmpfs for paths that need "
        "to be writable.",
        cwe="CWE-732",
        cis="CIS Docker 5.12",
        references=(_REF,),
    )
)
def writable_rootfs(compose: ComposeFile, path: str) -> Iterable[Finding]:
    for svc in compose.services:
        if svc.config.get("read_only") is not True:
            yield _meta("CS-CMP-006").finding(
                path,
                "Container root filesystem is writable; consider 'read_only: true'.",
                line=svc.line,
                resource=svc.name,
            )


@registry.register(
    RuleMeta(
        id="CS-CMP-007",
        title="Privilege escalation not disabled",
        severity=Severity.MEDIUM,
        target=Target.COMPOSE,
        remediation="Add 'security_opt: [no-new-privileges:true]' to block setuid "
        "privilege escalation.",
        cwe="CWE-250",
        cis="CIS Docker 5.25",
        references=(_REF,),
    )
)
def no_new_privileges(compose: ComposeFile, path: str) -> Iterable[Finding]:
    for svc in compose.services:
        opts = [str(o) for o in _as_list(svc.config.get("security_opt"))]
        if not any("no-new-privileges" in o and "true" in o.lower() for o in opts):
            yield _meta("CS-CMP-007").finding(
                path,
                "'no-new-privileges' is not set; setuid binaries can escalate "
                "privileges inside the container.",
                line=svc.line,
                resource=svc.name,
            )


@registry.register(
    RuleMeta(
        id="CS-CMP-008",
        title="Sensitive host path bind-mounted",
        severity=Severity.HIGH,
        target=Target.COMPOSE,
        remediation="Do not bind-mount host system paths. Use named volumes or "
        "narrowly scoped, read-only mounts.",
        cwe="CWE-668",
        cis="CIS Docker 5.5",
        references=(_REF,),
    )
)
def sensitive_bind(compose: ComposeFile, path: str) -> Iterable[Finding]:
    sensitive_prefixes = ("/etc", "/root", "/var/run", "/boot", "/sys", "/proc")
    for svc in compose.services:
        for vol in _as_list(svc.config.get("volumes")):
            source = (
                vol.split(":")[0]
                if isinstance(vol, str)
                else (vol.get("source", "") if isinstance(vol, dict) else "")
            )
            source = str(source)
            if "docker.sock" in source:
                continue  # handled by CS-CMP-003
            if source == "/" or any(
                source == p or source.startswith(p + "/") for p in sensitive_prefixes
            ):
                yield _meta("CS-CMP-008").finding(
                    path,
                    f"Bind-mounts sensitive host path '{source}' into the container.",
                    line=svc.line,
                    resource=svc.name,
                    evidence=str(vol)[:100],
                )


@registry.register(
    RuleMeta(
        id="CS-CMP-009",
        title="Hardcoded secret in environment",
        severity=Severity.CRITICAL,
        target=Target.COMPOSE,
        remediation="Move secrets to Docker/Swarm secrets or an external vault; "
        "reference them at runtime instead of committing literals.",
        cwe="CWE-798",
        cis="CIS Docker 5.10",
        references=(_REF,),
    )
)
def env_secret(compose: ComposeFile, path: str) -> Iterable[Finding]:
    for svc in compose.services:
        for key, value in _env_items(svc.config):
            for name, redacted in find_secrets(value):
                yield _meta("CS-CMP-009").finding(
                    path,
                    f"Environment variable '{key}' contains a {name}.",
                    line=svc.line,
                    resource=svc.name,
                    evidence=f"{key}={redacted}",
                )
                break
            else:
                if is_sensitive_key(key) and looks_like_secret_value(value):
                    yield _meta("CS-CMP-009").finding(
                        path,
                        f"Environment variable '{key}' hardcodes a credential.",
                        line=svc.line,
                        resource=svc.name,
                        evidence=f"{key}={redact(value)}",
                    )


@registry.register(
    RuleMeta(
        id="CS-CMP-010",
        title="Container runs as root user",
        severity=Severity.MEDIUM,
        target=Target.COMPOSE,
        remediation="Set 'user:' to a non-zero UID/GID, or bake a non-root USER "
        "into the image.",
        cwe="CWE-250",
        cis="CIS Docker 5.9",
        references=(_REF,),
    )
)
def root_user(compose: ComposeFile, path: str) -> Iterable[Finding]:
    for svc in compose.services:
        user = svc.config.get("user")
        if user is None:
            continue
        uid = str(user).split(":")[0].strip()
        if uid in {"0", "root"}:
            yield _meta("CS-CMP-010").finding(
                path,
                f"Service explicitly runs as root (user: {user}).",
                line=svc.line,
                resource=svc.name,
                evidence=f"user: {user}",
            )
