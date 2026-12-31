"""What the audit log says about where a request came from: a keyed hash of the client's address, never the address.

The audit log can't be edited, so a personal value written to it would stay there. The key is a secret of this deployment,
so nobody can work out addresses from the log alone by hashing all of them. To check whether a suspect address is in the log,
run this where the gateway runs, which has the key, and search for what it prints:

    kubectl exec deploy/secure-ai-gateway -- python -m gateway.client_ref 203.0.113.7

IPv6 addresses count per /64, the smallest network a client usually has to itself.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import os
import sys


def group(address: str) -> str:
    """The address, or its network, in one spelling."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:  # not an address, e.g. the path of a Unix socket
        return address
    if ip.version == 4:
        return str(ip)
    if ip.ipv4_mapped:  # how a server that listens on both sees an IPv4 client
        return str(ip.ipv4_mapped)
    return str(ipaddress.IPv6Network((int(ip) >> 64 << 64, 64)))


def client_ref(key: bytes, address: str) -> str:
    return hmac.new(key, group(address).encode(), hashlib.sha256).hexdigest()[:16]


def main(argv: list[str]) -> int:
    from .config import load_config
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        ipaddress.ip_address(argv[0])
    except ValueError:
        print(f"not an IP address: {argv[0]}", file=sys.stderr)
        return 2
    name = load_config().audit.address_key_env
    if not (key := os.environ.get(name)):
        print(f"env var {name} is not set, so the audit log has no address hashes", file=sys.stderr)
        return 1
    print(client_ref(key.encode(), argv[0]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
