"""Public smoke tests for dynamic client registration."""

from __future__ import annotations

import hashlib

import pytest

from dynreg import (
    check_grant_types,
    check_redirect_uris,
    derive_secret,
    digest_client,
    parse_metadata,
    register,
)


def metadata(**overrides):
    value = {
        "redirect_uris": ["https://app.example.test/cb"],
        "grant_types": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_method": "client_secret_basic",
        "software_id": "sw-1",
    }
    value.update(overrides)
    return value


def policy(**overrides):
    value = {
        "hosts": ["app.example.test"],
        "grants": ["authorization_code", "refresh_token"],
        "max_clients": 3,
    }
    value.update(overrides)
    return value


def test_redirect_scheme_follows_the_client_kind():
    assert check_redirect_uris(["https://app.example.test/cb"], policy())["ok"] is True
    assert check_redirect_uris(["http://app.example.test/cb"], policy())["reason"] == "scheme"
    loop = ["http://127.0.0.1:8080/cb"]
    assert check_redirect_uris(loop, policy(native=True))["ok"] is True
    assert check_redirect_uris(loop, policy())["reason"] == "scheme"


def test_fragment_and_wildcard_are_refused():
    assert check_redirect_uris(["https://app.example.test/cb#f"], policy())["reason"] == "fragment"
    assert check_redirect_uris(
        ["https://app.example.test/cb?x=1#f"], policy()
    )["reason"] == "fragment"
    assert check_redirect_uris(["https://*.example.test/cb"], policy())["reason"] == "wildcard"


def test_host_allowlist_is_exact():
    assert check_redirect_uris(["https://evil-app.example.test/cb"], policy())["reason"] == "host"
    assert check_redirect_uris(
        ["https://app.example.test.evil.test/cb"], policy()
    )["reason"] == "host"


def test_grant_types_are_restricted():
    assert check_grant_types(["authorization_code"], policy())["ok"] is True
    assert check_grant_types(["client_credentials"], policy())["reason"] == "grant"
    assert check_grant_types(
        ["implicit", "authorization_code"],
        policy(grants=["authorization_code", "refresh_token", "implicit"]),
    )["reason"] == "combo"


def test_registration_issues_a_derived_secret():
    state = {}
    result = register(metadata(), policy(), state)
    assert result["created"] is True
    manual = hashlib.sha256((result["client_id"] + ":secret").encode()).hexdigest()[:32]
    assert result["secret"] == manual
    assert result["access_token"] == derive_secret(result["client_id"], "rat:0")
    assert state["stats"] == {"registrations": 1, "refused": 0, "rotations": 0}
    assert digest_client(state["clients"][result["client_id"]]) == digest_client(
        dict(state["clients"][result["client_id"]])
    )