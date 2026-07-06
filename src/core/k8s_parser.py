"""Parser for Kubernetes manifests into the shared IR.

Supports multi-document YAML files and extracts the pod template from common
workload kinds (Deployment, StatefulSet, DaemonSet, Job, CronJob, ReplicaSet,
Pod) so a single rule set can inspect the pod spec regardless of wrapper kind.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..utils.yaml_loader import line_of, load_all

_POD_TEMPLATE_KINDS = {
    "Deployment",
    "StatefulSet",
    "DaemonSet",
    "ReplicaSet",
    "Job",
    "ReplicationController",
}


@dataclass
class K8sResource:
    """A single Kubernetes object with its extracted pod spec (if any)."""

    kind: str
    name: str
    api_version: str
    manifest: dict[str, Any]
    pod_spec: dict[str, Any] | None
    line: int = 0

    @property
    def containers(self) -> list[dict[str, Any]]:
        if not self.pod_spec:
            return []
        result: list[dict[str, Any]] = []
        for key in ("initContainers", "containers", "ephemeralContainers"):
            block = self.pod_spec.get(key)
            if isinstance(block, list):
                result.extend(c for c in block if isinstance(c, dict))
        return result


@dataclass
class K8sManifest:
    """All resources parsed from one manifest file."""

    path: str
    resources: list[K8sResource] = field(default_factory=list)


def _extract_pod_spec(kind: str, manifest: dict[str, Any]) -> dict[str, Any] | None:
    """Return the pod spec for a workload manifest, or ``None``."""
    spec = manifest.get("spec")
    if not isinstance(spec, dict):
        return None
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        job = spec.get("jobTemplate")
        if isinstance(job, dict):
            job_spec = job.get("spec")
            if isinstance(job_spec, dict):
                template = job_spec.get("template")
                if isinstance(template, dict):
                    tmpl_spec = template.get("spec")
                    return tmpl_spec if isinstance(tmpl_spec, dict) else None
        return None
    if kind in _POD_TEMPLATE_KINDS:
        template = spec.get("template")
        if isinstance(template, dict):
            tmpl_spec = template.get("spec")
            return tmpl_spec if isinstance(tmpl_spec, dict) else None
    return None


def parse_k8s(text: str, path: str = "manifest.yaml") -> K8sManifest:
    """Parse a (possibly multi-document) Kubernetes manifest file."""
    manifest = K8sManifest(path=path)
    for doc in load_all(text):
        if not isinstance(doc, dict) or "kind" not in doc:
            continue
        kind = str(doc.get("kind", ""))
        metadata = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
        name = str(metadata.get("name", "")) if isinstance(metadata, dict) else ""
        manifest.resources.append(
            K8sResource(
                kind=kind,
                name=name,
                api_version=str(doc.get("apiVersion", "")),
                manifest=doc,
                pod_spec=_extract_pod_spec(kind, doc),
                line=line_of(doc),
            )
        )
    return manifest
