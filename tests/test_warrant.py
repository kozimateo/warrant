import time

import pytest

from warrant.core import Key, WarrantError, delegate, issue
from warrant.verifier import Verifier

SCOPE = [
    {
        "action": "payments:create",
        "resource": "vendor/*",
        "max_amount": 500,
        "currency": "EUR",
        "uses": 3,
    }
]


@pytest.fixture
def env():
    root = Key.generate("acme-finance")
    bot = Key.generate("agent:invoice-bot")
    v = Verifier()
    v.trust(root.kid, root.public_b64())
    v.trust(bot.kid, bot.public_b64(), root=False)
    return root, bot, v


def test_allow_and_limits(env):
    root, bot, v = env
    w = issue(root, bot.kid, SCOPE, aud="payments-api", max_depth=1)
    assert v.check(w, "payments:create", "vendor/42", 120, "EUR", "payments-api")["allow"]
    assert (
        v.check(w, "payments:create", "vendor/42", 900, "EUR", "payments-api")["code"]
        == "over_limit"
    )
    assert (
        v.check(w, "payments:refund", "vendor/42", 10, "EUR", "payments-api")["code"]
        == "out_of_scope"
    )
    assert (
        v.check(w, "payments:create", "vendor/1", 10, "USD", "payments-api")["code"] == "currency"
    )
    assert (
        v.check(w, "payments:create", "vendor/1", 10, "EUR", "crm-api")["code"] == "wrong_audience"
    )
    v.check(w, "payments:create", "vendor/1", 10, "EUR")
    v.check(w, "payments:create", "vendor/1", 10, "EUR")
    assert v.check(w, "payments:create", "vendor/1", 10, "EUR")["code"] == "uses_exhausted"


def test_tamper_unknown_expiry_revoke(env):
    root, bot, v = env
    w = issue(root, bot.kid, SCOPE)
    h, c, s = w.split(".")
    forged = h + "." + c[:-2] + ("A" if c[-2] != "A" else "B") + c[-1] + "." + s
    assert v.check(forged, "payments:create", "vendor/1")["code"] in ("bad_signature", "malformed")
    assert (
        v.check(issue(Key.generate("evil"), bot.kid, SCOPE), "payments:create", "vendor/1")["code"]
        == "unknown_issuer"
    )
    assert (
        v.check(
            issue(root, bot.kid, SCOPE, ttl=1, nbf=int(time.time()) - 10),
            "payments:create",
            "vendor/1",
        )["code"]
        == "expired"
    )
    from warrant.core import decode

    v.revoke(decode(w)[1]["jti"])
    assert v.check(w, "payments:create", "vendor/1")["code"] == "revoked"


def test_delegation_can_only_narrow(env):
    root, bot, v = env
    helper = Key.generate("agent:helper")
    v.trust(helper.kid, helper.public_b64(), root=False)
    w = issue(root, bot.kid, SCOPE, max_depth=1)
    child = delegate(
        w,
        bot,
        helper.kid,
        [
            {
                "action": "payments:create",
                "resource": "vendor/42",
                "max_amount": 100,
                "currency": "EUR",
                "uses": 1,
            }
        ],
    )
    r = v.check(child, "payments:create", "vendor/42", 50, "EUR")
    assert r["allow"] and len(r["chain"]) == 2
    assert v.check(child, "payments:create", "vendor/7", 50, "EUR")["code"] == "out_of_scope"
    with pytest.raises(WarrantError):
        delegate(w, bot, helper.kid, [{"action": "payments:*", "resource": "*"}])
    with pytest.raises(WarrantError):
        delegate(
            child,
            helper,
            "agent:x",
            [
                {
                    "action": "payments:create",
                    "resource": "vendor/42",
                    "max_amount": 1,
                    "currency": "EUR",
                    "uses": 1,
                }
            ],
        )


def test_audit_chain_detects_edits(env):
    root, bot, v = env
    w = issue(root, bot.kid, SCOPE)
    for amt in (10, 20, 9999):
        v.check(w, "payments:create", "vendor/1", amt, "EUR")
    assert v.verify_log()
    v.db.execute("update audit set decision='allow' where code='over_limit'")
    assert not v.verify_log()
