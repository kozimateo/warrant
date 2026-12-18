"""Gate an agent's tool call on a warrant before it runs.

from examples.agent_tool_guard import guarded
@guarded("payments:create", resource=lambda a: f"vendor/{a['vendor_id']}", amount=lambda a: a["amount"])
def create_payment(vendor_id, amount, currency="EUR", *, warrant): ...
"""

import functools
import json
import urllib.request

VERIFY_URL = "http://127.0.0.1:8113/v1/verify"


class Denied(PermissionError):
    """Raised when a warrant does not allow the requested tool call."""



def guarded(
    action,
    resource=lambda a: "*",
    amount=lambda a: None,
    currency=lambda a: a.get("currency"),
    aud="payments-api",
):
    """Decorate a tool so it only runs when a valid warrant allows it."""

    def wrap(fn):
        @functools.wraps(fn)
        def inner(*args, warrant, **kw):
            body = {
                "token": warrant,
                "action": action,
                "resource": resource(kw),
                "amount": amount(kw),
                "currency": currency(kw),
                "aud": aud,
            }
            req = urllib.request.Request(
                VERIFY_URL, json.dumps(body).encode(), {"content-type": "application/json"}
            )
            res = json.loads(urllib.request.urlopen(req, timeout=5).read())
            if not res["allow"]:
                raise Denied(f"{res['code']}: {res['reason']}")
            return fn(*args, **kw)

        return inner

    return wrap
