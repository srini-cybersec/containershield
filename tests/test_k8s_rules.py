"""Tests for Kubernetes security rules."""

from __future__ import annotations

from src.config import Config
from src.core.models import Target
from src.core.scanner import scan_content


def _ids(text: str) -> set[str]:
    findings = scan_content(Target.KUBERNETES, text, "m.yaml", Config())
    return {f.rule_id for f in findings}


def _deploy(pod_extra: str = "", ctr_sc: str = "") -> str:
    return f"""
apiVersion: apps/v1
kind: Deployment
metadata:
  name: app
spec:
  template:
    spec:
{pod_extra}      containers:
        - name: c
          image: myapp:1.0
{ctr_sc}"""


def test_privileged():
    text = _deploy(ctr_sc="          securityContext:\n            privileged: true\n")
    assert "CS-K8S-001" in _ids(text)


def test_priv_escalation_default_flagged():
    assert "CS-K8S-002" in _ids(_deploy())


def test_run_as_root_uid_zero():
    text = _deploy(ctr_sc="          securityContext:\n            runAsUser: 0\n")
    assert "CS-K8S-003" in _ids(text)


def test_run_as_root_ok_when_nonroot():
    text = _deploy(pod_extra="      securityContext:\n        runAsNonRoot: true\n")
    assert "CS-K8S-003" not in _ids(text)


def test_host_network_pid_ipc():
    assert "CS-K8S-004" in _ids(_deploy(pod_extra="      hostNetwork: true\n"))
    assert "CS-K8S-005" in _ids(_deploy(pod_extra="      hostPID: true\n"))


def test_host_path_volume():
    text = _deploy(
        pod_extra="      volumes:\n        - name: h\n          hostPath:\n"
        "            path: /\n"
    )
    assert "CS-K8S-006" in _ids(text)


def test_dangerous_cap():
    text = _deploy(
        ctr_sc="          securityContext:\n            capabilities:\n"
        '              add: ["NET_ADMIN"]\n'
    )
    assert "CS-K8S-007" in _ids(text)


def test_readonly_rootfs_default_flagged():
    assert "CS-K8S-008" in _ids(_deploy())


def test_missing_resource_limits():
    assert "CS-K8S-009" in _ids(_deploy())


def test_mutable_image_tag():
    assert "CS-K8S-010" in _ids(
        _deploy().replace("image: myapp:1.0", "image: myapp:latest")
    )


def test_automount_token():
    assert "CS-K8S-011" in _ids(_deploy())
    hardened = _deploy(pod_extra="      automountServiceAccountToken: false\n")
    assert "CS-K8S-011" not in _ids(hardened)


def test_rbac_wildcard():
    text = """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: r
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
"""
    assert "CS-K8S-012" in _ids(text)


def test_host_port():
    text = _deploy(
        ctr_sc="          ports:\n            - containerPort: 80\n"
        "              hostPort: 80\n"
    )
    assert "CS-K8S-013" in _ids(text)


def test_hardened_deployment_is_clean_of_high_severity():
    text = _deploy(
        pod_extra="      automountServiceAccountToken: false\n"
        "      securityContext:\n        runAsNonRoot: true\n",
        ctr_sc="          securityContext:\n            privileged: false\n"
        "            allowPrivilegeEscalation: false\n"
        "            readOnlyRootFilesystem: true\n"
        '            capabilities:\n              drop: ["ALL"]\n'
        "          resources:\n            limits:\n"
        '              cpu: "100m"\n              memory: "64Mi"\n',
    )
    ids = _ids(text)
    assert ids == set()
