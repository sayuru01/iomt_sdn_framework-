"""Load the optional exact-IPv4 maintenance allowlist.

JSON format: {"allowed_ips": ["192.0.2.10"]}. Missing file means no
addresses are authorized. Invalid content is an error, never an allow-all.
"""

import ipaddress
import json


def load_maintenance_ips(path):
    try:
        with open(path, encoding='utf-8') as file:
            config = json.load(file)
    except FileNotFoundError:
        print(f'[i] Maintenance allowlist not found at {path}; no IPs authorized')
        return frozenset()
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise ValueError(f'Invalid maintenance allowlist {path}: {exc}') from exc
    if not isinstance(config, dict) or set(config) != {'allowed_ips'} or not isinstance(config['allowed_ips'], list):
        raise ValueError(f'Invalid maintenance allowlist {path}: expected {{"allowed_ips": [IPv4 addresses]}}')
    addresses = set()
    for value in config['allowed_ips']:
        if not isinstance(value, str):
            raise ValueError(f'Invalid maintenance allowlist {path}: address must be an IPv4 string')
        try:
            addresses.add(str(ipaddress.IPv4Address(value)))
        except ipaddress.AddressValueError as exc:
            raise ValueError(f'Invalid maintenance allowlist {path}: invalid IPv4 address {value!r}') from exc
    return frozenset(addresses)
