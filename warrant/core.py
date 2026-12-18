"""Warrants: signed, scoped, expiring, delegable permissions for AI agents.

A warrant is a compact JWS (EdDSA / Ed25519):  base64url(header) . base64url(claims) . base64url(signature)

claims = {
  "iss": "acme-finance",            issuer key id (a human, team or parent agent)
  "sub": "agent:invoice-bot",       the agent holding it
  "aud": "payments-api",            the service that will accept it ("*" = any)
  "scope": [{"action": "payments:create", "resource": "vendor/*", "max_amount": 500, "currency": "EUR", "uses": 20}],
  "nbf": 1765000000, "exp": 1765086400, "jti": "w_…",
  "max_depth": 1,                   how many more times it may be delegated
  "parent": "<parent warrant>"      present on delegated warrants; children can only narrow
}
"""

import base64
import fnmatch
import json
import secrets
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def b64(b):
    """Encode bytes as unpadded URL-safe base64."""
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64(s):
    """Decode unpadded URL-safe base64."""
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def canon(o):
    """Serialise an object as canonical JSON bytes for signing."""
    return json.dumps(o, separators=(",", ":"), sort_keys=True).encode()


class Key:
    """An Ed25519 signing key with its key identifier."""

    def __init__(self, kid, private=None, public=None):
        self.kid = kid
        self.private = private
        self.public = public or (private.public_key() if private else None)

    @classmethod
    def generate(cls, kid):
        return cls(kid, Ed25519PrivateKey.generate())

    def public_b64(self):
        return b64(
            self.public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        )

    def private_b64(self):
        return b64(
            self.private.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                serialization.NoEncryption(),
            )
        )

    @classmethod
    def from_public(cls, kid, pub):
        return cls(kid, public=Ed25519PublicKey.from_public_bytes(unb64(pub)))

    @classmethod
    def from_private(cls, kid, priv):
        return cls(kid, Ed25519PrivateKey.from_private_bytes(unb64(priv)))


def sign(claims, key):
    """Sign a set of claims and return a compact JWS token."""
    h = {"alg": "EdDSA", "typ": "warrant+jwt", "kid": key.kid}
    si = b64(canon(h)) + "." + b64(canon(claims))
    return si + "." + b64(key.private.sign(si.encode()))


def decode(token):
    """Split a token into header, claims and signature without verifying it."""
    try:
        h, c, s = token.split(".")
        return json.loads(unb64(h)), json.loads(unb64(c)), unb64(s), (h + "." + c).encode()
    except Exception as e:
        raise WarrantError("malformed", "Not a warrant token.") from e


class WarrantError(Exception):
    """Raised when a warrant is malformed, expired or not allowed."""

    def __init__(self, code, msg):
        super().__init__(msg)
        self.code = code
        self.msg = msg


def issue(key, sub, scope, aud="*", ttl=3600, max_depth=0, note="", nbf=None):
    """Issue a root warrant granting ``scope`` to ``sub``."""
    now = int(time.time())
    nbf = nbf or now
    return sign(
        {
            "iss": key.kid,
            "sub": sub,
            "aud": aud,
            "scope": scope,
            "nbf": nbf,
            "exp": nbf + int(ttl),
            "jti": "w_" + secrets.token_urlsafe(9),
            "max_depth": max_depth,
            "note": note,
        },
        key,
    )


def _within(child, parents):
    """A child scope item is allowed only if some parent item covers it and its limits are no looser."""
    for p in parents:
        if not fnmatch.fnmatchcase(child["action"], p["action"]):
            continue
        if not fnmatch.fnmatchcase(child.get("resource", "*"), p.get("resource", "*")):
            continue
        ok = True
        for lim in ("max_amount", "uses"):
            if lim in p and (lim not in child or child[lim] > p[lim]):
                ok = False
        if "currency" in p and child.get("currency") != p["currency"]:
            ok = False
        if ok:
            return True
    return False


def delegate(parent_token, key, sub, scope, aud=None, ttl=900, note=""):
    """The holder of parent_token hands a narrower warrant to another agent. Signed by the holder's own key."""
    _, pc, _, _ = decode(parent_token)
    if pc.get("max_depth", 0) < 1:
        raise WarrantError("not_delegable", "Parent warrant does not allow delegation.")
    if key.kid != pc["sub"]:
        raise WarrantError("wrong_holder", "Only the parent's subject may delegate it.")
    for s in scope:
        if not _within(s, pc["scope"]):
            raise WarrantError(
                "widening",
                f"Scope {s['action']} on {s.get('resource', '*')} is wider than the parent.",
            )
    now = int(time.time())
    return sign(
        {
            "iss": key.kid,
            "sub": sub,
            "aud": aud or pc["aud"],
            "scope": scope,
            "nbf": now,
            "exp": min(pc["exp"], now + int(ttl)),
            "jti": "w_" + secrets.token_urlsafe(9),
            "max_depth": pc["max_depth"] - 1,
            "parent": parent_token,
            "note": note,
        },
        key,
    )


def chain(token):
    """Return the delegation chain of a token, root first."""
    out = []
    t = token
    while t:
        h, c, _, _ = decode(t)
        out.append((h, c, t))
        t = c.get("parent")
    return list(reversed(out))  # root first
