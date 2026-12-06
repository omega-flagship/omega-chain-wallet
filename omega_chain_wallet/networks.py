"""Public ASI:chain connection profiles accepted by the host deploy transport."""
from dataclasses import dataclass, field, replace
from ipaddress import ip_address
import os
import re
from urllib.parse import urlsplit

from .faucets import faucet_endpoint
from .validation import WalletError, _name

HOST = "host"
PERSONAL_PREFIX = "personal-"
PUBLIC_RPC = "https://rpc.testnet.asichain.io"


def profile_id(value):
    if value != HOST and not (isinstance(value, str) and re.fullmatch(r"(?:net|personal)-[0-9a-f]{24}", value)):
        raise WalletError("Choose a saved network.")
    return value


def _endpoint(value, public):
    message = "Use a loopback HTTP endpoint or the ASI public testnet endpoint."
    if not isinstance(value, str) or not value.isascii() or len(value) > 256 or any(
        ord(c) <= 32 or ord(c) == 127 for c in value
    ):
        raise WalletError(message)
    if value.rstrip("/") == public or (public == PUBLIC_RPC and value.rstrip("/") == public + "/api"):
        return public
    try:
        parts = urlsplit(value)
        if (parts.scheme == "http" and (parts.hostname == "localhost" or ip_address(parts.hostname).is_loopback)
                and parts.username is None and parts.password is None and parts.port != 0
                and parts.path in ("", "/", "/api", "/api/") and "?" not in value and "#" not in value):
            return "http://" + parts.netloc.lower()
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
    faucet_url: str | None = None  # None inherits the testnet setting, empty disables the faucet.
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
        observer = _endpoint(data["observer"], PUBLIC_RPC)
        validator = _endpoint(data["validator"], PUBLIC_RPC + "/validator")
        if observer == PUBLIC_RPC or validator == PUBLIC_RPC + "/validator":
            if (data["chain"] != "ASItestnet" or data["shard"] not in ("root", "testnet")
                    or observer != PUBLIC_RPC or validator != PUBLIC_RPC + "/validator"):
                raise WalletError("Choose a supported ASItestnet shard and its paired public observer and validator.")
        return cls(name, data["chain"], data["shard"], observer, validator)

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
        if url not in (None, ""):
            url = faucet_endpoint(url)
        if not isinstance(sealed, str) or (sealed and not url):
            raise WalletError("Invalid stored faucet settings.")
        return replace(cls.parse(fields), faucet_url=url, faucet_auth=sealed)


def check_personal_connection(profile, profiles):
    """Member-supplied URLs are contacted by the Hive host, including loopback URLs."""
    if profile.observer == PUBLIC_RPC:  # parse() already validated the validator and shard.
        return
    pair = (profile.observer, profile.validator)
    for host in ("127.0.0.1", "localhost", "[::1]"):
        if pair == (f"http://{host}:40453", f"http://{host}:40413"):
            return
    if any(pair == (p.observer, p.validator) for key, p in profiles.items() if not key.startswith(PERSONAL_PREFIX)):
        return
    raise WalletError("Use the local shard preset, the ASI public testnet, or a connection configured by the Hive operator.")


def resolve_network(profiles, key):
    profile = profiles.get(profile_id(key))
    if profile is None:
        raise WalletError("Choose a saved network.")
    if key.startswith(PERSONAL_PREFIX):
        check_personal_connection(profile, profiles)
    return profile
