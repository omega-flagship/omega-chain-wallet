"""Public ASI:chain connection profiles accepted by the host deploy transport."""
from dataclasses import dataclass, field, replace
from ipaddress import ip_address
import os
import re
from urllib.parse import urlsplit

from .faucets import SFI_FAUCET, faucet_endpoint, faucet_uses_https
from .validation import WalletError, _name

HOST = "host"
PERSONAL_PREFIX = "personal-"
PUBLIC_RPC = "https://rpc.testnet.asichain.io"
SFI_OBSERVER = "http://3.68.98.65:83"
SFI_VALIDATOR = "http://3.68.98.65:80"
SFI_CONNECTION = ("sfi-testnet", "root", SFI_OBSERVER, SFI_VALIDATOR)


def profile_id(value):
    if value != HOST and not (isinstance(value, str) and re.fullmatch(r"(?:net|personal)-[0-9a-f]{24}", value)):
        raise WalletError("Choose a saved network.")
    return value


def node_endpoint(value, *, validator=False):
    """Canonical HTTP(S) base for an operator-configured node, including an ingress path."""
    message = "Enter an HTTP or HTTPS node URL without credentials, a query, or a fragment."
    if not isinstance(value, str) or not value.isascii() or len(value) > 256 or any(
        ord(c) <= 32 or ord(c) == 127 for c in value
    ) or any(c in value for c in "\\?#%"):
        raise WalletError(message)
    public = PUBLIC_RPC + "/validator" if validator else PUBLIC_RPC
    try:
        parts = urlsplit(value)
        if (parts.scheme not in ("http", "https") or not parts.hostname or parts.username is not None
                or parts.port == 0 or parts.netloc.endswith(":")):
            raise ValueError
        host = parts.hostname
        if ":" in host:
            host = f"[{ip_address(host)}]"
        elif not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                     for label in host.split(".")):
            raise ValueError
        path = parts.path.rstrip("/")
        if path and any(seg in ("", ".", "..") or not re.fullmatch(r"[A-Za-z0-9._~-]+", seg)
                        for seg in path[1:].split("/")):
            raise ValueError
        path = path.removesuffix("/api")
        if path.endswith("/api"):
            raise ValueError
        port = f":{parts.port}" if parts.port is not None else ""
        base = f"{parts.scheme}://{host}{port}"
        # The public gateways have specific read/write routes and identity checks.
        if host == "rpc.testnet.asichain.io" and parts.port in (None, 443):
            if parts.scheme == "https" and "https://" + host + path == public:
                return public
            raise ValueError
        if host == "3.68.98.65" and parts.port in (None, 80, 83):
            if parts.scheme == "http" and validator and parts.port in (None, 80) and path in ("", "/validator"):
                return SFI_VALIDATOR
            if parts.scheme == "http" and not validator and parts.port == 83 and not path:
                return SFI_OBSERVER
            raise ValueError
        return base + path
    except (ValueError, TypeError):
        pass
    raise WalletError(message)


@dataclass(frozen=True)
class NetworkProfile:
    name: str
    chain: str
    shard: str
    observer: str
    validator: str
    faucet_url: str | None = None  # None inherits the network default, empty disables the faucet.
    faucet_auth: str = field(default="", repr=False)

    @classmethod
    def parse(cls, data):
        if not isinstance(data, dict) or set(data) != {"name", "chain", "shard", "observer", "validator"}:
            raise WalletError("Enter a network name, chain and shard IDs, and both endpoints.")
        name = _name(data["name"])
        if not name:
            raise WalletError("Enter a name for the network.")
        for value in (data["chain"], data["shard"]):
            if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,80}", value):
                raise WalletError("Use a chain and shard ID of up to 80 letters, digits, dots, underscores, colons or hyphens.")
        observer = node_endpoint(data["observer"])
        validator = node_endpoint(data["validator"], validator=True)
        if observer == PUBLIC_RPC or validator == PUBLIC_RPC + "/validator":
            if (data["chain"] != "ASItestnet" or data["shard"] not in ("root", "testnet")
                    or observer != PUBLIC_RPC or validator != PUBLIC_RPC + "/validator"):
                raise WalletError("Choose a supported ASItestnet shard and its paired public observer and validator.")
        if observer == SFI_OBSERVER or validator == SFI_VALIDATOR:
            if (data["chain"], data["shard"], observer, validator) != SFI_CONNECTION:
                raise WalletError("Use sfi-testnet, shard root, and the paired SFI observer and validator.")
        return cls(name, data["chain"], data["shard"], observer, validator)

    @property
    def is_sfi(self):
        return (self.chain, self.shard, self.observer, self.validator) == SFI_CONNECTION

    @property
    def effective_faucet_url(self):
        if self.faucet_url is None and self.is_sfi:
            return SFI_FAUCET
        return self.faucet_url

    @classmethod
    def host(cls):
        return cls.parse({"name": "Hive network", "chain": os.getenv("CHAIN_NETWORK_ID", "testnet"),
                          "shard": os.getenv("CHAIN_SHARD_ID", "root"),
                          "observer": os.getenv("CHAIN_OBSERVER_URL", "http://127.0.0.1:40453"),
                          "validator": os.getenv("CHAIN_DEPLOY_URL", "http://127.0.0.1:40413")})

    def fields(self):
        return {"name": self.name, "chain": self.chain, "shard": self.shard,
                "observer": self.observer, "validator": self.validator}

    def stored_fields(self):
        fields = self.fields()
        if self.faucet_url is not None:
            fields["faucet_url"] = self.faucet_url
        if self.faucet_auth:
            fields["faucet_auth"] = self.faucet_auth
        return fields

    @classmethod
    def from_record(cls, record):
        if not isinstance(record, dict):
            raise WalletError("Invalid network profile.")
        fields = record.copy()
        url = fields.pop("faucet_url", None)
        sealed = fields.pop("faucet_auth", "")
        profile = cls.parse(fields)
        if url not in (None, ""):
            url = faucet_endpoint(url, allow_http=profile.chain.casefold().startswith("sfi"))
        if not isinstance(sealed, str) or (sealed and (not url or not faucet_uses_https(url))):
            raise WalletError("Invalid stored faucet settings.")
        return replace(profile, faucet_url=url, faucet_auth=sealed)


def check_personal_connection(profile, profiles):
    """Member-supplied URLs are contacted by the Hive host, including loopback URLs."""
    if profile.observer in (PUBLIC_RPC, SFI_OBSERVER):  # parse() already validated the validator and shard.
        return
    pair = (profile.observer, profile.validator)
    for host in ("127.0.0.1", "localhost", "[::1]"):
        if pair == (f"http://{host}:40453", f"http://{host}:40413"):
            return
    if any(pair == (p.observer, p.validator) for key, p in profiles.items() if not key.startswith(PERSONAL_PREFIX)):
        return
    raise WalletError("Use a supported network preset or a connection configured by the Hive operator.")


def resolve_network(profiles, key):
    profile = profiles.get(profile_id(key))
    if profile is None:
        raise WalletError("Choose a saved network.")
    if key.startswith(PERSONAL_PREFIX):
        check_personal_connection(profile, profiles)
    return profile
