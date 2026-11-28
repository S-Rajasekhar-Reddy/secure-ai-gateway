"""Create an API key for a tenant.

    python -m gateway.keys new            # prints the key once, and the hash to put in the config
    python -m gateway.keys hash sk-gw-... # hash an existing key

The key is shown once and never stored by the gateway. Give it to the tenant over a secure
channel and put only the hash under that tenant's `key_sha256` in the config.
"""
from __future__ import annotations

import secrets
import sys

from .auth import KEY_PREFIX, hash_key


def new_key() -> str:
    return KEY_PREFIX + secrets.token_urlsafe(32)


def main(argv: list[str]) -> int:
    if argv[:1] == ["new"]:
        key = new_key()
        print(f"api key (shown once): {key}")
        print(f"key_sha256:           {hash_key(key)}")
        return 0
    if argv[:1] == ["hash"] and len(argv) == 2:
        print(hash_key(argv[1]))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
