"""Validation and routing for the ASI faucet transfer API."""
from ipaddress import ip_address, ip_network
import socket
from urllib.parse import urlsplit

import httpx

from .validation import WalletError


_SFI_SITE = "http://3.68.98.65:84"
SFI_FAUCET = _SFI_SITE + "/api/transfer"
_SFI_URLS = {_SFI_SITE, _SFI_SITE + "/api", SFI_FAUCET}

_NAT64 = ip_network("64:ff9b::/96")


def faucet_endpoint(value, *, allow_http=False):
    """Normalize a faucet site, API base, or transfer URL."""
    if isinstance(value, str) and value.removesuffix("/") in _SFI_URLS:
        if allow_http:
            return SFI_FAUCET
        raise WalletError("Select the SFI testnet network to use its HTTP faucet.")
    message = "Enter an HTTPS faucet URL, or an HTTP URL for an SFI network, without embedded credentials, a query, or a fragment."
    if (not isinstance(value, str) or not value.isascii() or len(value) > 1024
            or any(ord(c) <= 32 or ord(c) == 127 for c in value) or any(c in value for c in "\\?#")):
        raise WalletError(message)
    try:
        parts = urlsplit(value)
        if (parts.scheme not in ("https", "http") or (parts.scheme == "http" and not allow_http)
                or not parts.hostname or parts.username is not None
                or "%" in parts.netloc or parts.port == 0):
            raise ValueError
        url = httpx.URL(value)
    except (ValueError, httpx.InvalidURL):
        raise WalletError(message) from None
    path = parts.path.rstrip("/")
    if not path:
        path = "/api"
    if not path.endswith("/transfer"):
        path += "/transfer"
    result = str(url.copy_with(path=path))
    if len(result) > 1024:
        raise WalletError(message)
    return result


def faucet_uses_https(endpoint):
    return httpx.URL(endpoint).scheme == "https"


def basic_login(user, password):
    if (not all(isinstance(s, str) and s and len(s.encode("utf-8")) <= 512 and
                all(ord(c) >= 32 and ord(c) != 127 for c in s) for s in (user, password)) or ":" in user):
        raise WalletError("Enter both a faucet username and password (up to 512 bytes each).")
    return user, password


def _public_addresses(url, *, unresolved_message, private_message):
    try:
        results = socket.getaddrinfo(url.host, url.port or (443 if url.scheme == "https" else 80),
                                     type=socket.SOCK_STREAM)
        addresses = [ip_address(item[4][0]) for item in results]
    except (ValueError, OSError):
        raise WalletError(unresolved_message) from None
    if not addresses:
        raise WalletError(unresolved_message)
    for addr in addresses:
        if (not addr.is_global or addr.is_multicast or getattr(addr, "ipv4_mapped", None)
                or getattr(addr, "sixtofour", None) or getattr(addr, "teredo", None)
                or addr in _NAT64):
            raise WalletError(private_message)
    return addresses


def require_public_endpoint(endpoint):
    """Reject personal RPC endpoints that resolve to any non-public address."""
    _public_addresses(httpx.URL(endpoint),
                      unresolved_message="Could not resolve the network endpoint address.",
                      private_message="Personal network endpoints must resolve to public addresses.")


def _pinned_destination(url, address):
    options = {"headers": {"Host": url.netloc.decode("ascii")}}
    if url.scheme == "https":
        options["extensions"] = {"sni_hostname": url.host}
    return url.copy_with(host=str(address)), options


def public_endpoint_destination(endpoint):
    """Pin a public personal RPC endpoint and preserve its original host and TLS SNI."""
    url = httpx.URL(endpoint)
    addresses = _public_addresses(url,
                                  unresolved_message="Could not resolve the network endpoint address.",
                                  private_message="Personal network endpoints must resolve to public addresses.")
    return _pinned_destination(url, addresses[0])


def public_destination(endpoint):
    """Pin a personal faucet to a public IP and preserve its original host for HTTP and TLS."""
    url = httpx.URL(endpoint)
    addresses = _public_addresses(url,
                                  unresolved_message="Could not resolve the faucet address.",
                                  private_message="Personal faucets must resolve to a public address.")
    return _pinned_destination(url, addresses[0])
