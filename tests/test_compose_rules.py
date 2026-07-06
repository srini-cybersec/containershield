"""Tests for Docker Compose security rules."""

from __future__ import annotations

from src.config import Config
from src.core.models import Target
from src.core.scanner import scan_content


def _ids(text: str) -> set[str]:
    findings = scan_content(Target.COMPOSE, text, "docker-compose.yml", Config())
    return {f.rule_id for f in findings}


BASE = 'version: "3.9"\nservices:\n  app:\n    image: nginx:1.25\n'


def test_privileged():
    assert "CS-CMP-001" in _ids(BASE + "    privileged: true\n")


def test_host_network():
    assert "CS-CMP-002" in _ids(BASE + "    network_mode: host\n")


def test_docker_socket_mount():
    text = BASE + "    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n"
    ids = _ids(text)
    assert "CS-CMP-003" in ids
    # socket mount must not double-report as generic sensitive bind
    assert "CS-CMP-008" not in ids


def test_dangerous_cap():
    text = BASE + "    cap_add:\n      - SYS_ADMIN\n"
    assert "CS-CMP-004" in _ids(text)


def test_host_pid_ipc():
    assert "CS-CMP-005" in _ids(BASE + "    pid: host\n")
    assert "CS-CMP-005" in _ids(BASE + "    ipc: host\n")


def test_writable_rootfs_default_then_readonly():
    assert "CS-CMP-006" in _ids(BASE)
    assert "CS-CMP-006" not in _ids(BASE + "    read_only: true\n")


def test_no_new_privileges_then_set():
    assert "CS-CMP-007" in _ids(BASE)
    hardened = BASE + "    security_opt:\n      - no-new-privileges:true\n"
    assert "CS-CMP-007" not in _ids(hardened)


def test_sensitive_bind():
    text = BASE + "    volumes:\n      - /etc:/host-etc\n"
    assert "CS-CMP-008" in _ids(text)


def test_env_secret_dict_and_list():
    dict_form = BASE + "    environment:\n" "      API_KEY: AKIAIOSFODNN7EXAMPLE\n"
    assert "CS-CMP-009" in _ids(dict_form)
    list_form = BASE + "    environment:\n      - DB_PASSWORD=realSecret12345\n"
    assert "CS-CMP-009" in _ids(list_form)


def test_root_user():
    assert "CS-CMP-010" in _ids(BASE + "    user: root\n")
    assert "CS-CMP-010" in _ids(BASE + '    user: "0"\n')
    assert "CS-CMP-010" not in _ids(BASE + "    user: 1000\n")
