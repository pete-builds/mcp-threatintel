"""One spelling per indicator, so a lookup cannot miss on case or defanging."""

import ipaddress
import re

_DEFANGED = (("[.]", "."), ("(.)", "."), ("[dot]", "."), ("[:]", ":"), ("[://]", "://"))


def normalize_indicator(value: str) -> str:
    """Refang an indicator and put it in the form the cache stores.

    Hostnames, IPs and hashes are lowercased. In a URL only the scheme and host
    are, because the path is case sensitive.
    """
    text = (value or "").strip()
    for defanged, plain in _DEFANGED:
        text = text.replace(defanged, plain)
    text = re.sub(r"^hxxp", "http", text, flags=re.IGNORECASE)

    scheme, sep, rest = text.partition("://")
    if sep:
        host = re.match(r"[^/?#]*", rest)[0]
        return f"{scheme.lower()}://{host.lower()}{rest[len(host):]}"

    text = text.lower()
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return text.rstrip(".")


def url_ranges(host: str) -> list[tuple[str, str]]:
    """Index ranges ``[low, high)`` that hold every URL on ``host``.

    Empty if ``host`` is not a hostname or an IP.
    """
    prefix = ip_port_prefix(host)
    if prefix:
        host = prefix[:-1]
    elif not re.fullmatch(r"[^\s/:@?#]+\.[^\s/:@?#]+", host):
        return []
    ranges = []
    for base in (f"http://{host}", f"https://{host}"):
        ranges.append((base, base + "\0"))  # Exactly the bare URL.
        ranges += [(base + end, base + chr(ord(end) + 1)) for end in "/:?#"]
    return ranges


def ip_port_prefix(indicator: str) -> str | None:
    """The prefix of ``ip:port`` entries for a bare IP, or None if not an IP.

    ThreatFox publishes C2 servers as ``192.0.2.10:443``.
    """
    try:
        address = ipaddress.ip_address(indicator)
    except ValueError:
        return None
    return f"[{address}]:" if address.version == 6 else f"{address}:"
