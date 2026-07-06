"""Kubernetes security rules mapped to CIS Kubernetes / Pod Security Standards."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from ..k8s_parser import K8sManifest, K8sResource
from ..models import Finding, Severity, Target
from .base import RuleMeta, RuleRegistry

registry = RuleRegistry(target=Target.KUBERNETES)

_PSS = "https://kubernetes.io/docs/concepts/security/pod-security-standards/"


def _meta(rule_id: str) -> RuleMeta:
    for rule in registry.rules:
        if rule.meta.id == rule_id:
            return rule.meta
    raise KeyError(rule_id)  # pragma: no cover


def _sc(container: dict[str, Any]) -> dict[str, Any]:
    sc = container.get("securityContext")
    return sc if isinstance(sc, dict) else {}


def _pod_sc(resource: K8sResource) -> dict[str, Any]:
    if not resource.pod_spec:
        return {}
    sc = resource.pod_spec.get("securityContext")
    return sc if isinstance(sc, dict) else {}


def _workloads(manifest: K8sManifest) -> Iterable[K8sResource]:
    return (r for r in manifest.resources if r.pod_spec is not None)


def _cname(container: dict[str, Any]) -> str:
    return str(container.get("name", "?"))


@registry.register(
    RuleMeta(
        id="CS-K8S-001",
        title="Privileged container",
        severity=Severity.CRITICAL,
        target=Target.KUBERNETES,
        remediation="Set 'securityContext.privileged: false'. Privileged pods "
        "have full host access.",
        cwe="CWE-250",
        cis="CIS Kubernetes 5.2.1",
        references=(_PSS,),
    )
)
def privileged(manifest: K8sManifest, path: str) -> Iterable[Finding]:
    for res in _workloads(manifest):
        for c in res.containers:
            if _sc(c).get("privileged") is True:
                yield _meta("CS-K8S-001").finding(
                    path,
                    f"Container '{_cname(c)}' runs privileged, granting full host "
                    "device and kernel access.",
                    line=res.line,
                    resource=f"{res.kind}/{res.name}",
                    evidence="securityContext.privileged: true",
                )


@registry.register(
    RuleMeta(
        id="CS-K8S-002",
        title="Privilege escalation allowed",
        severity=Severity.HIGH,
        target=Target.KUBERNETES,
        remediation="Set 'allowPrivilegeEscalation: false' in each container's "
        "securityContext.",
        cwe="CWE-250",
        cis="CIS Kubernetes 5.2.5",
        references=(_PSS,),
    )
)
def priv_escalation(manifest: K8sManifest, path: str) -> Iterable[Finding]:
    for res in _workloads(manifest):
        for c in res.containers:
            if _sc(c).get("allowPrivilegeEscalation") is not False:
                yield _meta("CS-K8S-002").finding(
                    path,
                    f"Container '{_cname(c)}' does not set "
                    "allowPrivilegeEscalation=false.",
                    line=res.line,
                    resource=f"{res.kind}/{res.name}",
                )


@registry.register(
    RuleMeta(
        id="CS-K8S-003",
        title="Container may run as root",
        severity=Severity.HIGH,
        target=Target.KUBERNETES,
        remediation="Set 'runAsNonRoot: true' and a non-zero 'runAsUser' at pod "
        "or container level.",
        cwe="CWE-250",
        cis="CIS Kubernetes 5.2.6",
        references=(_PSS,),
    )
)
def run_as_root(manifest: K8sManifest, path: str) -> Iterable[Finding]:
    for res in _workloads(manifest):
        pod = _pod_sc(res)
        for c in res.containers:
            merged = {**pod, **_sc(c)}
            run_as_user = merged.get("runAsUser")
            non_root = merged.get("runAsNonRoot")
            if run_as_user == 0:
                yield _meta("CS-K8S-003").finding(
                    path,
                    f"Container '{_cname(c)}' sets runAsUser: 0 (root).",
                    line=res.line,
                    resource=f"{res.kind}/{res.name}",
                    evidence="runAsUser: 0",
                )
            elif non_root is not True and run_as_user is None:
                yield _meta("CS-K8S-003").finding(
                    path,
                    f"Container '{_cname(c)}' does not enforce runAsNonRoot; it "
                    "may run as root.",
                    line=res.line,
                    resource=f"{res.kind}/{res.name}",
                )


@registry.register(
    RuleMeta(
        id="CS-K8S-004",
        title="Host network namespace shared",
        severity=Severity.HIGH,
        target=Target.KUBERNETES,
        remediation="Remove 'hostNetwork: true' from the pod spec.",
        cwe="CWE-668",
        cis="CIS Kubernetes 5.2.4",
        references=(_PSS,),
    )
)
def host_network(manifest: K8sManifest, path: str) -> Iterable[Finding]:
    for res in _workloads(manifest):
        if res.pod_spec and res.pod_spec.get("hostNetwork") is True:
            yield _meta("CS-K8S-004").finding(
                path,
                "Pod uses the host network namespace, exposing host interfaces "
                "and bypassing NetworkPolicies.",
                line=res.line,
                resource=f"{res.kind}/{res.name}",
                evidence="hostNetwork: true",
            )


@registry.register(
    RuleMeta(
        id="CS-K8S-005",
        title="Host PID/IPC namespace shared",
        severity=Severity.HIGH,
        target=Target.KUBERNETES,
        remediation="Remove 'hostPID: true' / 'hostIPC: true' from the pod spec.",
        cwe="CWE-668",
        cis="CIS Kubernetes 5.2.2",
        references=(_PSS,),
    )
)
def host_pid_ipc(manifest: K8sManifest, path: str) -> Iterable[Finding]:
    for res in _workloads(manifest):
        spec = res.pod_spec or {}
        for key in ("hostPID", "hostIPC"):
            if spec.get(key) is True:
                yield _meta("CS-K8S-005").finding(
                    path,
                    f"Pod shares the host namespace via {key}: true.",
                    line=res.line,
                    resource=f"{res.kind}/{res.name}",
                    evidence=f"{key}: true",
                )


@registry.register(
    RuleMeta(
        id="CS-K8S-006",
        title="hostPath volume mounted",
        severity=Severity.HIGH,
        target=Target.KUBERNETES,
        remediation="Avoid hostPath volumes; use PersistentVolumeClaims or "
        "ephemeral volumes. hostPath can expose or tamper with host files.",
        cwe="CWE-668",
        cis="CIS Kubernetes 5.2.4",
        references=(_PSS,),
    )
)
def host_path(manifest: K8sManifest, path: str) -> Iterable[Finding]:
    for res in _workloads(manifest):
        spec = res.pod_spec or {}
        for vol in (
            spec.get("volumes", []) if isinstance(spec.get("volumes"), list) else []
        ):
            if isinstance(vol, dict) and isinstance(vol.get("hostPath"), dict):
                host = vol["hostPath"].get("path", "")
                yield _meta("CS-K8S-006").finding(
                    path,
                    f"Volume '{vol.get('name', '?')}' mounts host path '{host}'.",
                    line=res.line,
                    resource=f"{res.kind}/{res.name}",
                    evidence=f"hostPath: {host}",
                )


@registry.register(
    RuleMeta(
        id="CS-K8S-007",
        title="Dangerous Linux capability added",
        severity=Severity.HIGH,
        target=Target.KUBERNETES,
        remediation="Drop all capabilities and add back only the minimum. Avoid "
        "SYS_ADMIN/NET_ADMIN/NET_RAW/ALL.",
        cwe="CWE-250",
        cis="CIS Kubernetes 5.2.9",
        references=(_PSS,),
    )
)
def dangerous_caps(manifest: K8sManifest, path: str) -> Iterable[Finding]:
    dangerous = {"ALL", "SYS_ADMIN", "NET_ADMIN", "NET_RAW", "SYS_PTRACE", "SYS_MODULE"}
    for res in _workloads(manifest):
        for c in res.containers:
            caps = _sc(c).get("capabilities")
            if not isinstance(caps, dict):
                continue
            for cap in caps.get("add", []) if isinstance(caps.get("add"), list) else []:
                name = str(cap).upper().removeprefix("CAP_")
                if name in dangerous:
                    yield _meta("CS-K8S-007").finding(
                        path,
                        f"Container '{_cname(c)}' adds dangerous capability "
                        f"CAP_{name}.",
                        line=res.line,
                        resource=f"{res.kind}/{res.name}",
                        evidence=f"capabilities.add: {cap}",
                    )


@registry.register(
    RuleMeta(
        id="CS-K8S-008",
        title="Writable root filesystem",
        severity=Severity.MEDIUM,
        target=Target.KUBERNETES,
        remediation="Set 'readOnlyRootFilesystem: true' and mount emptyDir for "
        "writable paths.",
        cwe="CWE-732",
        cis="CIS Kubernetes 5.2.11",
        references=(_PSS,),
    )
)
def readonly_rootfs(manifest: K8sManifest, path: str) -> Iterable[Finding]:
    for res in _workloads(manifest):
        for c in res.containers:
            if _sc(c).get("readOnlyRootFilesystem") is not True:
                yield _meta("CS-K8S-008").finding(
                    path,
                    f"Container '{_cname(c)}' has a writable root filesystem.",
                    line=res.line,
                    resource=f"{res.kind}/{res.name}",
                )


@registry.register(
    RuleMeta(
        id="CS-K8S-009",
        title="Missing CPU/memory limits",
        severity=Severity.MEDIUM,
        target=Target.KUBERNETES,
        remediation="Set 'resources.limits' (cpu and memory) to prevent noisy-"
        "neighbour and resource-exhaustion denial of service.",
        cwe="CWE-770",
        cis="CIS Kubernetes 5.7.3",
        references=(_PSS,),
    )
)
def resource_limits(manifest: K8sManifest, path: str) -> Iterable[Finding]:
    for res in _workloads(manifest):
        for c in res.containers:
            limits = c.get("resources", {})
            limits = limits.get("limits") if isinstance(limits, dict) else None
            if not isinstance(limits, dict) or not (
                "cpu" in limits and "memory" in limits
            ):
                yield _meta("CS-K8S-009").finding(
                    path,
                    f"Container '{_cname(c)}' does not define both CPU and memory "
                    "limits.",
                    line=res.line,
                    resource=f"{res.kind}/{res.name}",
                )


@registry.register(
    RuleMeta(
        id="CS-K8S-010",
        title="Container image uses mutable tag",
        severity=Severity.MEDIUM,
        target=Target.KUBERNETES,
        remediation="Pin images to an immutable tag and digest "
        "(e.g. 'app:1.4.2@sha256:...').",
        cwe="CWE-1104",
        cis="CIS Kubernetes 5.5.1",
        references=(_PSS,),
    )
)
def mutable_image(manifest: K8sManifest, path: str) -> Iterable[Finding]:
    for res in _workloads(manifest):
        for c in res.containers:
            image = str(c.get("image", ""))
            if not image or "@sha256:" in image:
                continue
            tag = image.rsplit(":", 1)[-1] if ":" in image.rsplit("/", 1)[-1] else ""
            if not tag or tag == "latest":
                yield _meta("CS-K8S-010").finding(
                    path,
                    f"Container '{_cname(c)}' image '{image}' is not pinned to an "
                    "immutable version.",
                    line=res.line,
                    resource=f"{res.kind}/{res.name}",
                    evidence=f"image: {image}",
                )


@registry.register(
    RuleMeta(
        id="CS-K8S-011",
        title="Service account token auto-mounted",
        severity=Severity.LOW,
        target=Target.KUBERNETES,
        remediation="Set 'automountServiceAccountToken: false' unless the pod "
        "needs to call the Kubernetes API.",
        cwe="CWE-732",
        cis="CIS Kubernetes 5.1.6",
        references=(_PSS,),
    )
)
def automount_token(manifest: K8sManifest, path: str) -> Iterable[Finding]:
    for res in _workloads(manifest):
        spec = res.pod_spec or {}
        if spec.get("automountServiceAccountToken") is not False:
            yield _meta("CS-K8S-011").finding(
                path,
                "Pod auto-mounts the service account token; disable it if the "
                "Kubernetes API is not used.",
                line=res.line,
                resource=f"{res.kind}/{res.name}",
            )


@registry.register(
    RuleMeta(
        id="CS-K8S-012",
        title="RBAC wildcard permission",
        severity=Severity.HIGH,
        target=Target.KUBERNETES,
        remediation="Replace '*' verbs/resources/apiGroups with an explicit, "
        "least-privilege list.",
        cwe="CWE-269",
        cis="CIS Kubernetes 5.1.3",
        references=(_PSS,),
    )
)
def rbac_wildcard(manifest: K8sManifest, path: str) -> Iterable[Finding]:
    for res in manifest.resources:
        if res.kind not in {"Role", "ClusterRole"}:
            continue
        rules = res.manifest.get("rules")
        if not isinstance(rules, list):
            continue
        for rule in rules:
            if not isinstance(rule, dict):
                continue
            for field_name in ("verbs", "resources", "apiGroups"):
                values = rule.get(field_name)
                if isinstance(values, list) and "*" in values:
                    yield _meta("CS-K8S-012").finding(
                        path,
                        f"{res.kind} '{res.name}' grants wildcard '*' in "
                        f"{field_name}.",
                        line=res.line,
                        resource=f"{res.kind}/{res.name}",
                        evidence=f"{field_name}: ['*']",
                    )
                    break


@registry.register(
    RuleMeta(
        id="CS-K8S-013",
        title="hostPort exposed",
        severity=Severity.MEDIUM,
        target=Target.KUBERNETES,
        remediation="Remove 'hostPort'; expose the workload through a Service "
        "instead of binding directly to a node port.",
        cwe="CWE-668",
        cis="CIS Kubernetes 5.2.4",
        references=(_PSS,),
    )
)
def host_port(manifest: K8sManifest, path: str) -> Iterable[Finding]:
    for res in _workloads(manifest):
        for c in res.containers:
            ports = c.get("ports")
            for port in ports if isinstance(ports, list) else []:
                if isinstance(port, dict) and port.get("hostPort"):
                    yield _meta("CS-K8S-013").finding(
                        path,
                        f"Container '{_cname(c)}' binds hostPort "
                        f"{port.get('hostPort')} directly to the node.",
                        line=res.line,
                        resource=f"{res.kind}/{res.name}",
                        evidence=f"hostPort: {port.get('hostPort')}",
                    )
