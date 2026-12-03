"""Long-term access keys live in the OS keychain, never in a plain file."""
from __future__ import annotations

import json

import keyring
import keyring.errors

from awsm.store import KEYRING_SERVICE


def get(name: str) -> tuple[str, str] | None:
    raw = keyring.get_password(KEYRING_SERVICE, name)
    if not raw:
        return None
    d = json.loads(raw)
    return d["AccessKeyId"], d["SecretAccessKey"]


def put(name: str, key_id: str, secret: str) -> None:
    keyring.set_password(
        KEYRING_SERVICE, name, json.dumps({"AccessKeyId": key_id, "SecretAccessKey": secret})
    )


def delete(name: str) -> None:
    try:
        keyring.delete_password(KEYRING_SERVICE, name)
    except keyring.errors.PasswordDeleteError:
        pass
