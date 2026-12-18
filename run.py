"""Warrant console + verification API on http://127.0.0.1:8113 (loopback only).

Services call POST /v1/verify with {"token", "action", "resource", "amount", "currency", "aud"} and act on "allow".
"""

import json
import os
from pathlib import Path

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import HTMLResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

ROOT = Path(__file__).resolve().parent
os.chdir(ROOT)
from warrant.core import Key, WarrantError, chain, delegate, issue  # noqa: E402
from warrant.verifier import Verifier  # noqa: E402

DATA = ROOT / "data"
DATA.mkdir(exist_ok=True)
KEYS = DATA / "keys.json"  # private keys stay on this machine (chmod 600)
V = Verifier(str(DATA / "warrant.db"))


def load_keys():
    return json.loads(KEYS.read_text()) if KEYS.exists() else {}


def save_keys(k):
    KEYS.write_text(json.dumps(k, indent=1))
    os.chmod(KEYS, 0o600)


def new_key(kid, root):
    k = load_keys()
    if kid in k:
        raise HTTPException(409, "Key id already exists.")
    key = Key.generate(kid)
    k[kid] = {"private": key.private_b64(), "public": key.public_b64(), "root": root}
    save_keys(k)
    V.trust(kid, key.public_b64(), root)
    return key


if not KEYS.exists():  # demo identities
    new_key("acme-finance", True)
    new_key("agent:invoice-bot", False)
    new_key("agent:helper", False)


def signer(kid):
    k = load_keys().get(kid)
    if not k:
        raise HTTPException(404, f"No private key for {kid} on this machine.")
    return Key.from_private(kid, k["private"])


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
app.mount("/static", StaticFiles(directory="static"))


@app.middleware("http")
async def guard(request: Request, call_next):
    h = request.headers
    if h.get("sec-fetch-site") in {"cross-site", "same-site"} or (
        "origin" in h and h["origin"] != "http://" + h["host"]
    ):
        return PlainTextResponse("Only same-origin requests are accepted.", 403)
    r = await call_next(request)
    r.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"
    )
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["Referrer-Policy"] = "no-referrer"
    return r


class NewKey(BaseModel):
    kid: str
    root: bool = False


class Issue(BaseModel):
    kid: str
    sub: str
    aud: str = "*"
    scope: list[dict]
    ttl: int = 3600
    max_depth: int = 0
    note: str = ""


class Deleg(BaseModel):
    parent: str
    kid: str
    sub: str
    scope: list[dict]
    ttl: int = 900
    note: str = ""


class Check(BaseModel):
    token: str
    action: str
    resource: str = "*"
    amount: float | None = None
    currency: str | None = None
    aud: str | None = None
    dry_run: bool = False


@app.get("/", response_class=HTMLResponse)
def index():
    return (ROOT / "pages" / "index.html").read_text(encoding="utf-8")


@app.get("/api/state")
def state():
    mine = load_keys()
    return {
        "keys": [{**k, "local": k["kid"] in mine} for k in V.keys()],  # noqa: SIM118
        "audit": V.audit(60),
        "log_ok": V.verify_log(),
    }


@app.post("/api/keys")
def add_key(r: NewKey):
    k = new_key(r.kid.strip(), r.root)
    return {"kid": k.kid, "public": k.public_b64()}


@app.post("/api/issue")
def do_issue(r: Issue):
    t = issue(signer(r.kid), r.sub, r.scope, r.aud, r.ttl, r.max_depth, r.note)
    return {"token": t, "chain": [c for _, c, _ in chain(t)]}


@app.post("/api/delegate")
def do_delegate(r: Deleg):
    try:
        t = delegate(r.parent, signer(r.kid), r.sub, r.scope, ttl=r.ttl, note=r.note)
    except WarrantError as e:
        raise HTTPException(400, e.msg) from e
    return {"token": t, "chain": [c for _, c, _ in chain(t)]}


@app.post("/api/decode")
def do_decode(r: dict):
    try:
        return {"chain": [c for _, c, _ in chain(r["token"])]}
    except Exception:
        raise HTTPException(400, "Not a warrant.") from None


@app.post("/api/revoke")
def do_revoke(r: dict):
    V.revoke(r["jti"], r.get("reason", ""))
    return {"ok": True}


@app.post("/v1/verify")
def verify(r: Check):
    return V.check(
        r.token, r.action, r.resource, r.amount, r.currency, r.aud, consume=not r.dry_run
    )


if __name__ == "__main__":
    print("Warrant → http://127.0.0.1:8113")
    uvicorn.run(
        app, host="127.0.0.1", port=int(os.environ.get("WARRANT_PORT", "8113")), log_level="warning"
    )
