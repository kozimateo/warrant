"""Verify a warrant for one concrete request, enforce usage limits and revocation, and write a tamper-evident audit log."""

import fnmatch
import hashlib
import json
import sqlite3
import threading
import time

from cryptography.exceptions import InvalidSignature

from .core import Key, WarrantError, _within, chain, decode


class Verifier:
    """Verifies warrant chains against trusted root keys and records an audit log."""

    def __init__(self, db=":memory:", trusted=None):
        self.db = sqlite3.connect(db, check_same_thread=False)
        self.lock = threading.Lock()
        self.db.executescript("""
            create table if not exists keys(kid text primary key, pub text not null, root integer not null default 1, added real);
            create table if not exists revoked(jti text primary key, at real, reason text);
            create table if not exists usage(jti text, item integer, uses integer, amount real, primary key(jti, item));
            create table if not exists audit(seq integer primary key autoincrement, at real, decision text, code text, sub text, iss text,
                                             action text, resource text, amount real, aud text, jti text, chain text, prev text, hash text);""")
        for kid, pub in (trusted or {}).items():
            self.trust(kid, pub)

    # --- registry -------------------------------------------------------------
    def trust(self, kid, pub, root=True):
        with self.lock:
            self.db.execute(
                "insert or replace into keys values(?,?,?,?)", (kid, pub, int(root), time.time())
            )
            self.db.commit()

    def keys(self):
        return [
            {"kid": k, "pub": p, "root": bool(r)}
            for k, p, r in self.db.execute("select kid,pub,root from keys order by added")
        ]

    def revoke(self, jti, reason=""):
        with self.lock:
            self.db.execute(
                "insert or replace into revoked values(?,?,?)", (jti, time.time(), reason)
            )
            self.db.commit()

    # --- verification ---------------------------------------------------------
    def _key(self, kid):
        r = self.db.execute("select pub, root from keys where kid=?", (kid,)).fetchone()
        return (Key.from_public(kid, r[0]), bool(r[1])) if r else (None, False)

    def check(
        self,
        token,
        action,
        resource="*",
        amount=None,
        currency=None,
        aud=None,
        now=None,
        consume=True,
    ):
        now = now or time.time()
        steps = []
        try:
            links = chain(token)
            prev_c = None
            for depth, (h, c, t) in enumerate(links):
                if h.get("alg") != "EdDSA":
                    raise WarrantError("bad_alg", "Only EdDSA warrants are accepted.")
                _, _, sig, si = decode(t)
                if depth == 0:
                    key, root = self._key(c["iss"])
                    if not key or not root:
                        raise WarrantError(
                            "unknown_issuer", f"Issuer '{c['iss']}' is not a trusted root."
                        )
                else:
                    if c["iss"] != prev_c["sub"]:
                        raise WarrantError(
                            "broken_chain",
                            "Delegated warrant was not signed by the parent's holder.",
                        )
                    key, _ = self._key(c["iss"])
                    if not key:
                        raise WarrantError(
                            "unknown_holder", f"No public key registered for '{c['iss']}'."
                        )
                    if prev_c.get("max_depth", 0) < 1:
                        raise WarrantError(
                            "not_delegable", "A link in the chain was not delegable."
                        )
                    for s in c["scope"]:
                        if not _within(s, prev_c["scope"]):
                            raise WarrantError(
                                "widening", "A delegated warrant is wider than its parent."
                            )
                    if c["exp"] > prev_c["exp"]:
                        raise WarrantError("widening", "A delegated warrant outlives its parent.")
                key.public.verify(sig, si)
                if self.db.execute("select 1 from revoked where jti=?", (c["jti"],)).fetchone():
                    raise WarrantError("revoked", f"Warrant {c['jti']} was revoked.")
                if now < c["nbf"]:
                    raise WarrantError("not_yet_valid", "Warrant is not valid yet.")
                if now >= c["exp"]:
                    raise WarrantError("expired", "Warrant has expired.")
                steps.append({"iss": c["iss"], "sub": c["sub"], "jti": c["jti"], "exp": c["exp"]})
                prev_c = c
            leaf = links[-1][1]
            if aud and leaf["aud"] not in ("*", aud) and not fnmatch.fnmatchcase(aud, leaf["aud"]):
                raise WarrantError(
                    "wrong_audience", f"Warrant is for '{leaf['aud']}', not '{aud}'."
                )
            item = next(
                (
                    i
                    for i, s in enumerate(leaf["scope"])
                    if fnmatch.fnmatchcase(action, s["action"])
                    and fnmatch.fnmatchcase(resource, s.get("resource", "*"))
                ),
                None,
            )
            if item is None:
                raise WarrantError("out_of_scope", f"'{action}' on '{resource}' is not granted.")
            s = leaf["scope"][item]
            if "currency" in s and currency and currency != s["currency"]:
                raise WarrantError("currency", f"Only {s['currency']} is allowed.")
            if "max_amount" in s and amount is not None and amount > s["max_amount"]:
                raise WarrantError(
                    "over_limit", f"Amount {amount} exceeds the limit of {s['max_amount']}."
                )
            with self.lock:
                u = self.db.execute(
                    "select uses, amount from usage where jti=? and item=?", (leaf["jti"], item)
                ).fetchone() or (0, 0)
                if "uses" in s and u[0] >= s["uses"]:
                    raise WarrantError("uses_exhausted", f"All {s['uses']} uses are spent.")
                if "budget" in s and amount is not None and u[1] + amount > s["budget"]:
                    raise WarrantError(
                        "budget_exhausted", f"Budget {s['budget']} would be exceeded."
                    )
                if consume:
                    self.db.execute(
                        "insert into usage values(?,?,?,?) on conflict(jti,item) do update set uses=uses+1, amount=amount+?",
                        (leaf["jti"], item, 1, amount or 0, amount or 0),
                    )
                    self.db.commit()
            res = {
                "allow": True,
                "code": "ok",
                "reason": f"Granted by {' → '.join(x['iss'] for x in steps)} to {leaf['sub']}.",
                "sub": leaf["sub"],
                "chain": steps,
                "scope": s,
                "expires_in": int(leaf["exp"] - now),
                "uses_left": (s["uses"] - u[0] - (1 if consume else 0)) if "uses" in s else None,
            }
        except WarrantError as e:
            res = {"allow": False, "code": e.code, "reason": e.msg, "chain": steps}
        except InvalidSignature:
            res = {
                "allow": False,
                "code": "bad_signature",
                "reason": "Signature does not match: the warrant was altered or forged.",
                "chain": steps,
            }
        except Exception as e:
            res = {"allow": False, "code": "malformed", "reason": str(e)[:200], "chain": steps}
        self._log(res, token, action, resource, amount, aud)
        return res

    # --- audit ----------------------------------------------------------------
    def _log(self, res, token, action, resource, amount, aud):
        try:
            _, c, _, _ = decode(token)
        except Exception:
            c = {}
        with self.lock:
            prev = (
                self.db.execute("select hash from audit order by seq desc limit 1").fetchone()
                or ("genesis",)
            )[0]
            row = {
                "at": round(time.time(), 3),
                "decision": "allow" if res["allow"] else "deny",
                "code": res["code"],
                "sub": c.get("sub"),
                "iss": c.get("iss"),
                "action": action,
                "resource": resource,
                "amount": None if amount is None else float(amount),
                "aud": aud,
                "jti": c.get("jti"),
                "chain": json.dumps([x["iss"] for x in res["chain"]]),
            }
            h = hashlib.sha256((prev + json.dumps(row, sort_keys=True)).encode()).hexdigest()
            self.db.execute(
                "insert into audit(at,decision,code,sub,iss,action,resource,amount,aud,jti,chain,prev,hash) values(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (*row.values(), prev, h),
            )
            self.db.commit()

    def audit(self, limit=200):
        cols = [d[1] for d in self.db.execute("pragma table_info(audit)")]
        return [
            dict(zip(cols, r, strict=False))
            for r in self.db.execute("select * from audit order by seq desc limit ?", (limit,))
        ]

    def verify_log(self):
        prev = "genesis"
        for r in self.db.execute(
            "select at,decision,code,sub,iss,action,resource,amount,aud,jti,chain,prev,hash from audit order by seq"
        ):
            row = dict(
                zip(
                    (
                        "at",
                        "decision",
                        "code",
                        "sub",
                        "iss",
                        "action",
                        "resource",
                        "amount",
                        "aud",
                        "jti",
                        "chain",
                    ),
                    r[:11],
                    strict=False,
                )
            )
            if (
                r[11] != prev
                or hashlib.sha256((prev + json.dumps(row, sort_keys=True)).encode()).hexdigest()
                != r[12]
            ):
                return False
            prev = r[12]
        return True
