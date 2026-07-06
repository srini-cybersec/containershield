"""Tests for the Dockerfile, Compose, and Kubernetes parsers."""

from __future__ import annotations

import pytest

from src.core.compose_parser import parse_compose
from src.core.dockerfile_parser import parse_dockerfile
from src.core.k8s_parser import parse_k8s


def test_dockerfile_line_continuation_and_stages():
    text = (
        "# comment\n"
        "FROM python:3.11 AS build\n"
        "RUN apt-get update && \\\n"
        "    apt-get install -y curl\n"
        "FROM python:3.11-slim\n"
        "COPY --from=build /app /app\n"
        "USER app\n"
    )
    df = parse_dockerfile(text, "Dockerfile")
    assert len(df.stages) == 2
    assert df.stages[0].name == "build"
    run = df.by_command("RUN")
    assert len(run) == 1
    # continuation joined into one logical instruction
    assert "apt-get install -y curl" in run[0].argument
    assert df.final_stage is not None
    assert df.final_stage.base_image == "python:3.11-slim"


def test_dockerfile_from_without_as():
    df = parse_dockerfile("FROM alpine:3.19\n", "Dockerfile")
    assert df.stages[0].name == "0"
    assert df.stages[0].base_image == "alpine:3.19"


def test_dockerfile_unknown_instruction_ignored():
    df = parse_dockerfile("FROM alpine\nRANDOMDIRECTIVE foo\n", "Dockerfile")
    assert df.by_command("RANDOMDIRECTIVE") == []


def test_compose_parser_services():
    text = """
version: "3.8"
services:
  web:
    image: nginx
    privileged: true
  db:
    image: postgres
"""
    compose = parse_compose(text, "docker-compose.yml")
    assert compose.version == "3.8"
    names = {s.name for s in compose.services}
    assert names == {"web", "db"}


def test_compose_parser_rejects_non_mapping():
    with pytest.raises(ValueError):
        parse_compose("- just\n- a\n- list\n")


def test_compose_parser_requires_services():
    with pytest.raises(ValueError):
        parse_compose("version: '3'\n")


def test_k8s_parser_extracts_pod_spec_from_deployment():
    text = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      containers:
        - name: app
          image: nginx:latest
"""
    manifest = parse_k8s(text, "d.yaml")
    assert len(manifest.resources) == 1
    res = manifest.resources[0]
    assert res.kind == "Deployment"
    assert res.pod_spec is not None
    assert res.containers[0]["name"] == "app"


def test_k8s_parser_cronjob_and_pod():
    text = """
apiVersion: v1
kind: Pod
metadata:
  name: p
spec:
  containers:
    - name: c
      image: busybox
---
apiVersion: batch/v1
kind: CronJob
metadata:
  name: cj
spec:
  jobTemplate:
    spec:
      template:
        spec:
          containers:
            - name: cjc
              image: busybox
"""
    manifest = parse_k8s(text)
    kinds = {r.kind: r for r in manifest.resources}
    assert kinds["Pod"].containers[0]["name"] == "c"
    assert kinds["CronJob"].containers[0]["name"] == "cjc"


def test_k8s_parser_non_workload_has_no_pod_spec():
    text = """
apiVersion: v1
kind: ConfigMap
metadata:
  name: cm
data:
  key: value
"""
    manifest = parse_k8s(text)
    assert manifest.resources[0].pod_spec is None
    assert manifest.resources[0].containers == []
