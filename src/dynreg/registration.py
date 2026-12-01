"""OpenID Connect dynamic client registration.

A client posts its metadata, including one or more redirect URIs, the grant
types it wants and the software identifier of the vendor build. The server
checks the redirect URIs against the host allowlist, restricts the grant types,
enforces the per software quota, and issues a client identifier with a derived
secret and a registration access token. Registering the same software again is
idempotent for the identifier: the secret stays, the token version moves on.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from urllib.parse import urlsplit

MAX_URIS = 8
METHODS = ("client_secret_basic", "client_secret_post", "private_key_jwt")
LOOPBACK = ("127.0.0.1", "::1", "localhost")


def _fail(reason):
    return {"ok": False, "reason": reason, "client_id": None, "secret": None,
            "access_token": None, "created": False}


def parse_metadata(value):
    """Parse and normalise one client metadata document."""
    if not isinstance(value, Mapping):
        raise ValueError("metadata must be a mapping")
    uris = value.get("redirect_uris")
    if not isinstance(uris, (list, tuple)) or not uris:
        raise ValueError("metadata needs redirect uris")
    if len(uris) > MAX_URIS:
        raise ValueError("too many redirect uris")
    grants = value.get("grant_types", ["authorization_code"])
    if not isinstance(grants, (list, tuple)) or not grants:
        raise ValueError("metadata needs grant types")
    method = value.get("token_endpoint_auth_method", "client_secret_basic")
    if method not in METHODS:
        raise ValueError("token endpoint auth method is not supported")
    software = value.get("software_id")
    if not isinstance(software, str) or not software:
        raise ValueError("metadata needs a software id")
    for uri in uris:
        if not isinstance(uri, str):
            raise ValueError("redirect uris must be strings")
    return {
        "redirect_uris": list(uris),
        "grant_types": list(grants),
        "method": method,
        "software_id": software,
        "native": bool(value.get("native", False)),
    }


def check_redirect_uris(uris, policy):
    """Check scheme, fragment, wildcard and host for every redirect uri."""
    if not isinstance(uris, (list, tuple)) or not uris:
        raise ValueError("redirect uris must be a non-empty sequence")
    if not isinstance(policy, Mapping):
        raise ValueError("policy must be a mapping")
    hosts = policy.get("hosts", ())
    if not isinstance(hosts, (list, tuple)) or not hosts:
        raise ValueError("policy needs hosts")
    native = bool(policy.get("native", False))
    for uri in uris:
        if not isinstance(uri, str) or not uri:
            return {"ok": False, "reason": "shape"}
        try:
            parts = urlsplit(uri)
        except ValueError:
            return {"ok": False, "reason": "shape"}
        # Order is fixed: scheme, fragment, wildcard, host. First hit wins.
        if parts.scheme not in ("https", "http"):
            return {"ok": False, "reason": "scheme"}
        if parts.scheme == "http" and not (
            native and parts.hostname in LOOPBACK
        ):
            return {"ok": False, "reason": "scheme"}
        if "#" in uri:
            return {"ok": False, "reason": "fragment"}
        if "*" in uri:
            return {"ok": False, "reason": "wildcard"}
        host = parts.hostname or ""
        if not host:
            return {"ok": False, "reason": "shape"}
        if native and host in LOOPBACK:
            continue
        if not any(host == name for name in hosts):
            return {"ok": False, "reason": "host"}
    return {"ok": True, "reason": None}


def check_grant_types(grants, policy):
    """Check the requested grants against the allowed set."""
    if not isinstance(grants, (list, tuple)) or not grants:
        raise ValueError("grant types must be a non-empty sequence")
    if not isinstance(policy, Mapping):
        raise ValueError("policy must be a mapping")
    allowed = policy.get("grants", ("authorization_code", "refresh_token"))
    if not isinstance(allowed, (list, tuple)):
        raise ValueError("policy grants must be a sequence")
    for grant in grants:
        if not isinstance(grant, str):
            return {"ok": False, "reason": "grant"}
    if not all(grant in allowed for grant in grants):
        return {"ok": False, "reason": "grant"}
    if "implicit" in grants and "authorization_code" in grants:
        return {"ok": False, "reason": "combo"}
    return {"ok": True, "reason": None}


def derive_secret(client_id, salt):
    """Derive a deterministic secret from the identifier and a label."""
    if not isinstance(client_id, str) or not client_id:
        raise ValueError("client id must be a string")
    if not isinstance(salt, str) or not salt:
        raise ValueError("salt must be a string")
    return hashlib.sha256((client_id + ":" + salt).encode("utf-8")).hexdigest()[:32]


def digest_client(client):
    """Fold one client record into a stable digest."""
    if not isinstance(client, Mapping):
        raise ValueError("client must be a mapping")
    canonical = json.dumps(
        dict(client), sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


def rotate_access_token(client_id, state):
    """Move the registration access token of a client one version forward."""
    if not isinstance(client_id, str) or not client_id:
        raise ValueError("client id must be a string")
    if not isinstance(state, Mapping):
        raise ValueError("state must be a mapping")
    clients = state.get("clients", {})
    tokens = state.setdefault("tokens", {})
    stats = state.setdefault("stats", {"registrations": 0, "refused": 0, "rotations": 0})
    if not isinstance(clients, Mapping) or not isinstance(tokens, dict):
        raise ValueError("registry tables are malformed")
    client = clients.get(client_id)
    if client is None:
        return {"ok": False, "reason": "unknown", "access_token": None}
    version = int(client.get("token_version", 0)) + 1
    client["token_version"] = version
    tokens[client_id] = derive_secret(client_id, "rat:%d" % version)
    stats["rotations"] += 1
    return {"ok": True, "reason": None, "access_token": tokens[client_id]}


def register(request, policy, state):
    """Run the registration pipeline and commit one client record."""
    if not isinstance(request, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("request and policy must be mappings")
    if not isinstance(state, Mapping):
        raise ValueError("state must be a mapping")
    clients = state.setdefault("clients", {})
    tokens = state.setdefault("tokens", {})
    stats = state.setdefault("stats", {"registrations": 0, "refused": 0, "rotations": 0})
    if not isinstance(clients, dict) or not isinstance(tokens, dict) or not isinstance(stats, dict):
        raise ValueError("registry tables are malformed")
    try:
        meta = parse_metadata(request)
    except ValueError:
        stats["refused"] += 1
        return _fail("metadata")
    verdict = check_redirect_uris(meta["redirect_uris"], {**policy, "native": meta["native"]})
    if not verdict["ok"]:
        stats["refused"] += 1
        return _fail(verdict["reason"])
    grants = check_grant_types(meta["grant_types"], policy)
    if not grants["ok"]:
        stats["refused"] += 1
        return _fail(grants["reason"])
    limit = policy.get("max_clients", 3)
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("max_clients must be a positive integer")
    used = len(clients)
    if used > limit:
        stats["refused"] += 1
        return _fail("quota")
    existing = next(
        (cid for cid, record in clients.items()
         if record.get("software_id") == meta["software_id"]),
        None,
    )
    if existing is not None:
        client = clients[existing]
        version = int(client.get("token_version", 0)) + 1
        client["token_version"] = version
        tokens[existing] = derive_secret(existing, "rat:%d" % version)
        stats["rotations"] += 1
        return {
            "ok": True,
            "reason": None,
            "client_id": existing,
            "secret": client["secret"],
            "access_token": tokens[existing],
            "created": False,
        }
    seed = meta["software_id"] + "|" + str(len(clients))
    client_id = "c-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12]
    client = {
        "client_id": client_id,
        "software_id": meta["software_id"],
        "redirect_uris": list(meta["redirect_uris"]),
        "grant_types": list(meta["grant_types"]),
        "method": meta["method"],
        "token_version": 0,
        "secret": derive_secret(client_id, "secret"),
    }
    clients[client_id] = client
    tokens[client_id] = derive_secret(client_id, "rat:0")
    stats["registrations"] += 1
    return {
        "ok": True,
        "reason": None,
        "client_id": client_id,
        "secret": client["secret"],
        "access_token": tokens[client_id],
        "created": True,
    }