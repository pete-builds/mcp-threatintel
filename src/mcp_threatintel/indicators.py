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


_HOSTNAME = re.compile(r"(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}")
_HASHES = {32: "hash_md5", 40: "hash_sha1", 64: "hash_sha256"}


def _split_port(text: str) -> tuple[str, str]:
    """``("192.0.2.1", "443")``, or ``(text, "")`` when there is no port."""
    match = re.fullmatch(r"\[?([^\[\]]+)\]?:([0-9]{1,5})", text)
    if match and (":" not in match[1] or text.startswith("[")):
        return match[1], match[2]
    return text, ""


def indicator_type(normalized: str) -> str | None:
    """What a normalised indicator is, or None if it is not one we can look up."""
    scheme, sep, rest = normalized.partition("://")
    if sep:
        host = re.match(r"[^/?#]*", rest)[0].rpartition("@")[2]
        named = host and host.isascii() and not re.search(r"\s", host)
        return "url" if named and re.fullmatch(r"[a-z][a-z0-9+.-]*", scheme) else None
    try:
        ipaddress.ip_address(_split_port(normalized)[0])
        return "ip"
    except ValueError:
        pass
    if len(normalized) in _HASHES and re.fullmatch(r"[0-9a-f]+", normalized):
        return _HASHES[len(normalized)]
    if _HOSTNAME.fullmatch(normalized) and not normalized.rpartition(".")[2].isdigit():
        return "domain"
    return None


def host_of(normalized: str) -> str | None:
    """The bare host of an indicator, or None if it has none."""
    kind = indicator_type(normalized)
    if kind == "url":
        authority = re.match(r"[^/?#]*", normalized.partition("://")[2])[0]
        host = _split_port(authority.rpartition("@")[2])[0].strip("[]")
        return normalize_indicator(host)
    if kind == "ip":
        return str(ipaddress.ip_address(_split_port(normalized)[0]))
    return normalized if kind == "domain" else None


def spellings(normalized: str) -> list[str]:
    """Other cached forms that list the same thing.

    A bare IP listing covers every port on it. ``http://host`` and
    ``http://host/`` are the same URL.
    """
    kind = indicator_type(normalized)
    if kind == "ip":
        return sorted({normalized, host_of(normalized)})
    if kind == "url" and re.fullmatch(r"[^:]+://[^/?#]+/?", normalized):
        bare = normalized.rstrip("/")
        return [bare, bare + "/"]
    return [normalized]
