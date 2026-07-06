"""Tests for secret detection helpers."""

from __future__ import annotations

from src.utils.secrets import (
    find_secrets,
    is_sensitive_key,
    looks_like_secret_value,
    redact,
    shannon_entropy,
)


def test_redact_short_and_long():
    assert redact("ab") == "**"
    out = redact("supersecretvalue1234")
    assert out.startswith("supe")
    assert "*" in out


def test_shannon_entropy_bounds():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("abcd") > 1.0


def test_is_sensitive_key():
    assert is_sensitive_key("DB_PASSWORD")
    assert is_sensitive_key("api_key")
    assert not is_sensitive_key("PORT")


def test_find_secrets_detects_known_tokens():
    text = "token=ghp_AbCdEfGh1234567890AbCdEfGh1234567890 key=AKIAIOSFODNN7EXAMPLE"
    names = {n for n, _ in find_secrets(text)}
    assert "GitHub Token" in names
    assert "AWS Access Key ID" in names


def test_find_secrets_low_entropy_hex_skipped():
    # 32 zeros is low entropy and should not be flagged as a generic hex secret.
    assert find_secrets("0" * 32) == []


def test_looks_like_secret_value_filters_placeholders():
    assert not looks_like_secret_value("changeme")
    assert not looks_like_secret_value("${VAR}")
    assert not looks_like_secret_value("short")
    assert looks_like_secret_value("realLooking9271value")
