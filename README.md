![Warrant](docs/cover.svg)

<p><b>Verifiable permissions for AI agents.</b><br>Signed, scoped, expiring and delegable warrants that prove who authorised an agent, what it may do, and when that authority ends. Checked on every call, written to a tamper-evident ledger.</p>

![Warrant console: issue, certificate, verify and audit ledger](docs/hero.webp)

## The problem

Agents now call payment, CRM and infrastructure APIs with long-lived API keys that say nothing about *who* allowed the action, *how much* is allowed, or *when* it stops. When an agent hands work to a sub-agent, the key goes with it, unchanged. Warrant replaces that with a credential that carries its own limits and its own chain of authority.

## How it works

| | |
|---|---|
| **Issue** | A trusted root (a person, team or company key) signs a warrant for one agent: actions, resource patterns, amount limits, currency, number of uses, audience, validity window, and how many times it may be delegated. Ed25519 / EdDSA, compact JWS. |
| **Delegate** | The holder can hand a *narrower* warrant to another agent, signed with its own key. Scope, limits and expiry can only shrink. The full chain travels inside the token. |
| **Verify** | `POST /v1/verify` checks every signature in the chain, trusted roots, time, audience, scope, amount, currency, remaining uses and revocation, then answers `allow` or `deny` with a reason code. |
| **Audit** | Every decision is appended to a SHA-256 hash-chained ledger. Editing or deleting a past row breaks the chain, and the console shows it. |

![A delegated warrant: chain of authority from the company to a helper agent, and a denied request](docs/delegation.webp)

## Run

```sh
pip install -r requirements.txt
python run.py      # console + API on http://127.0.0.1:8113
python -m pytest -q
```

On first start, Warrant creates three demo identities (`acme-finance` as the root issuer, plus `agent:invoice-bot` and `agent:helper`). Private keys stay in `data/keys.json` (mode 600) on your machine.

### Guard an agent tool

```python
from examples.agent_tool_guard import guarded


@guarded(
    "payments:create", resource=lambda a: f"vendor/{a['vendor_id']}", amount=lambda a: a["amount"]
)
def create_payment(vendor_id, amount, currency="EUR"): ...


create_payment(
    vendor_id=4471, amount=240, currency="EUR", warrant=token
)  # raises Denied with the reason
```

### Library

```python
from warrant.core import Key, issue, delegate
from warrant.verifier import Verifier

root = Key.generate("acme-finance")
bot = Key.generate("agent:invoice-bot")
v = Verifier("warrant.db")
v.trust(root.kid, root.public_b64())
v.trust(bot.kid, bot.public_b64(), root=False)
w = issue(
    root,
    bot.kid,
    [
        {
            "action": "payments:create",
            "resource": "vendor/*",
            "max_amount": 500,
            "currency": "EUR",
            "uses": 20,
        }
    ],
    aud="payments-api",
    max_depth=1,
)
v.check(w, "payments:create", "vendor/4471", 240, "EUR", "payments-api")  # {"allow": True, ...}
```

Reason codes: `ok`, `bad_signature`, `unknown_issuer`, `broken_chain`, `widening`, `not_delegable`, `revoked`, `expired`, `not_yet_valid`, `wrong_audience`, `out_of_scope`, `over_limit`, `currency`, `uses_exhausted`, `budget_exhausted`.

## Notes

- Usage counters and revocations are enforced by the verifier you run; run one per trust domain, or share its database.
- Keys are raw Ed25519. Swap in an HSM or KMS by implementing `Key.private.sign`.

[AGPL-3.0](LICENSE)
