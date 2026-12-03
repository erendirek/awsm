"""credential_process handler: `awsm _creds NAME`.

Runs on every AWS call, so it only reads the session cache. It cannot prompt
(the SDK captures stdin/stderr), so an expired MFA session is a hard error that
tells the user which command to run.
"""
from __future__ import annotations

import json
import sys

from awsm import store


def emit(name: str) -> int:
    acc = store.get_account(name)
    if acc is None:
        print(f"awsm: unknown account '{name}'. Run: awsm ls", file=sys.stderr)
        return 1

    if acc.get("mfa_arn"):
        s = store.load_session(name)
        if s is None:
            print(
                f"awsm: MFA session for '{name}' is missing or expired. "
                f"Run: awsm login {name}",
                file=sys.stderr,
            )
            return 1
        out = {
            "Version": 1,
            "AccessKeyId": s["AccessKeyId"],
            "SecretAccessKey": s["SecretAccessKey"],
            "SessionToken": s["SessionToken"],
            "Expiration": s["Expiration"],
        }
    else:
        # No MFA configured: hand out the long-term key from the keychain.
        from awsm import secrets

        key = secrets.get(name)
        if key is None:
            print(f"awsm: no key in keychain for '{name}'. Re-add it: awsm add {name}",
                  file=sys.stderr)
            return 1
        out = {"Version": 1, "AccessKeyId": key[0], "SecretAccessKey": key[1]}

    json.dump(out, sys.stdout)
    return 0
