"""Tests for Dockerfile security rules."""

from __future__ import annotations

from src.config import Config
from src.core.models import Target
from src.core.scanner import scan_content


def _ids(text: str) -> set[str]:
    findings = scan_content(Target.DOCKERFILE, text, "Dockerfile", Config())
    return {f.rule_id for f in findings}


def test_no_root_user_when_no_user_instruction():
    assert "CS-DKR-001" in _ids("FROM alpine:3.19\nCMD sh\n")


def test_no_root_user_when_user_root():
    assert "CS-DKR-001" in _ids("FROM alpine:3.19\nUSER root\n")


def test_root_ok_when_nonroot_user():
    assert "CS-DKR-001" not in _ids("FROM alpine:3.19\nUSER app\n")


def test_mutable_tag_latest_and_implicit():
    assert "CS-DKR-002" in _ids("FROM python:latest\nUSER app\n")
    assert "CS-DKR-002" in _ids("FROM python\nUSER app\n")


def test_mutable_tag_ok_with_digest():
    text = "FROM python:3.11@sha256:" + "a" * 64 + "\nUSER app\n"
    assert "CS-DKR-002" not in _ids(text)


def test_multistage_reference_not_flagged():
    text = "FROM python:3.11.9-slim AS build\n" "USER app\n" "FROM build\n" "USER app\n"
    # 'FROM build' references a named stage, not an unpinned image.
    assert "CS-DKR-002" not in _ids(text)


def test_add_local_and_remote():
    ids = _ids("FROM alpine:3.19\nUSER app\nADD app.tar /app\n")
    assert "CS-DKR-003" in ids
    remote = _ids("FROM alpine:3.19\nUSER app\nADD https://x/y.tar /app\n")
    assert "CS-DKR-013" in remote


def test_curl_pipe_shell():
    assert "CS-DKR-004" in _ids(
        "FROM alpine:3.19\nUSER app\nRUN curl https://x/i.sh | bash\n"
    )


def test_hardcoded_secret_env_pattern_and_key():
    text = (
        "FROM alpine:3.19\nUSER app\n"
        "ENV GITHUB_TOKEN=ghp_AbCdEfGh1234567890AbCdEfGh1234567890\n"
    )
    assert "CS-DKR-005" in _ids(text)
    text2 = "FROM alpine:3.19\nUSER app\nARG DB_PASSWORD=realSecret1234\n"
    assert "CS-DKR-005" in _ids(text2)


def test_missing_healthcheck():
    assert "CS-DKR-006" in _ids("FROM alpine:3.19\nUSER app\n")
    with_hc = _ids("FROM alpine:3.19\nUSER app\nHEALTHCHECK CMD true\n")
    assert "CS-DKR-006" not in with_hc


def test_sudo_and_world_writable():
    assert "CS-DKR-007" in _ids("FROM alpine:3.19\nUSER app\nRUN sudo ls\n")
    assert "CS-DKR-008" in _ids("FROM alpine:3.19\nUSER app\nRUN chmod 777 /x\n")


def test_unpinned_packages_and_pinned_ok():
    assert "CS-DKR-009" in _ids(
        "FROM alpine:3.19\nUSER app\nRUN apt-get install -y curl\n"
    )
    pinned = _ids("FROM alpine:3.19\nUSER app\nRUN apt-get install -y curl=7.88.1\n")
    assert "CS-DKR-009" not in pinned


def test_sensitive_expose():
    assert "CS-DKR-010" in _ids("FROM alpine:3.19\nUSER app\nEXPOSE 22\n")
    assert "CS-DKR-010" not in _ids("FROM alpine:3.19\nUSER app\nEXPOSE 8080\n")
