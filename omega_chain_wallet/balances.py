"""Public native balances and operator-initiated ASI testnet faucet claims."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import blake2b
import os
from pathlib import Path
import re
from threading import Lock
from time import monotonic
from urllib.parse import urlsplit

from Crypto.Hash import keccak
from dotenv import dotenv_values
import httpx

from .networks import PUBLIC_RPC, resolve_network
from .validation import WalletError

# A balance batch divides a signer catalog page evenly for any network count.
BATCH = 8
SIGNERS_PER_PAGE = 32
BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_claims = {}
_claim_lock = Lock()


def native_address(key):
    # ASI Wallet SDK: Ethereum address bytes, hashed again under the ASI prefix.
    public = bytes.fromhex(key)
    eth = keccak.new(digest_bits=256, data=public[1:]).digest()[-20:]
    payload = bytes(4) + keccak.new(digest_bits=256, data=eth).digest()
    raw = payload + blake2b(payload, digest_size=32).digest()[:4]
    digits = []
    value = int.from_bytes(raw, "big")
    while value:
        value, digit = divmod(value, 58)
        digits.append(BASE58[digit])
    return "1" * (len(raw) - len(raw.lstrip(b"\0"))) + "".join(reversed(digits))


def public_testnet(profile):
    return (profile.chain == "ASItestnet" and profile.observer == PUBLIC_RPC
            and profile.validator == PUBLIC_RPC + "/validator")


def _faucet_settings():
    keys = ("TESTNET_FAUCET_URL", "TESTNET_FAUCET_USER", "TESTNET_FAUCET_PASS")
    stored = {}
    if not all(k in os.environ for k in keys):
        try:
            stored = dotenv_values(Path(__file__).resolve().parents[1] / ".env", interpolate=False)
        except (OSError, UnicodeError):
            return None
    url, user, password = (os.environ.get(k, stored.get(k)) for k in keys)
    if not (url and user and password):
        return None
    try:
        parts = urlsplit(url)
        if (parts.scheme != "https" or not parts.hostname or parts.username is not None
                or parts.password is not None or parts.query or parts.fragment):
            return None
        parts.port  # Validate the configured port before making a request.
    except ValueError:
        return None
    base = url.rstrip("/")
    return (base if parts.path.strip("/") else base + "/api", user, password)


def _status(client, observer):
    result = client.get(observer + "/api/status")
    result.raise_for_status()
    return result.json()


def _decimals(status, profile):
    if not isinstance(status, dict) or (status.get("networkId"), status.get("shardId")) != (profile.chain, profile.shard):
        raise WalletError("Observer reports a different network or shard.")
    if status.get("isReady") is False:
        raise WalletError("Observer is not ready.")
    decimals = status.get("nativeTokenDecimals")
    return decimals if type(decimals) is int and 0 <= decimals <= 255 else None


def _balance(client, observer, address):
    result = client.get(observer + "/api/balance/" + address)
    result.raise_for_status()
    data = result.json()
    if not isinstance(data, dict) or data.get("address") != address:
        raise WalletError("Observer returned an invalid balance.")
    value = data.get("balance")
    if type(value) not in (int, str) or not re.fullmatch(r"[0-9]{1,256}", str(value)):
        raise WalletError("Observer returned an invalid balance.")
    return str(value)


def _read(fn, *args):
    try:
        return fn(*args), None
    except WalletError as exc:
        return None, str(exc)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code in (429, 503) and exc.response.headers.get("Retry-After"):
            return None, "Observer busy. Refresh to try again."
        return None, "Observer unavailable."
    except (httpx.HTTPError, ValueError):
        return None, "Observer unavailable."


def _read_observer(client, observer, rows, profiles, configured):
    # A node has limited exploratory-query capacity. Reuse its session and read serially.
    deadline = monotonic() + 10
    status, status_error = _read(_status, client, observer)
    amounts = {}
    for row in rows:
        profile = profiles[row["network"]]
        decimals, error = (None, status_error) if status_error else _read(_decimals, status, profile)
        row["decimals"] = decimals
        row["faucet"] = not error and configured and public_testnet(profile)
        if not row["faucet"]:
            row["faucet_hint"] = ("Testnet faucet only" if not public_testnet(profile) else
                                  "Faucet not configured" if not configured else "Network unavailable")
        address = row["address"]
        if not error:
            if address not in amounts:
                amounts[address] = (_read(_balance, client, observer, address) if monotonic() < deadline else
                                    (None, "Observer timed out. Refresh to try again."))
            row["amount"], error = amounts[address]
        row["error"] = error


def balance_page(page, profiles, requested):
    total = page.count * len(profiles)
    pages = max(1, (total + BATCH - 1) // BATCH)
    number = min(requested, pages)
    offset = (number - 1) * BATCH - (page.number - 1) * SIGNERS_PER_PAGE * len(profiles)
    listed = list(profiles.items())
    rows = []
    for index in range(offset, min(offset + BATCH, len(page.entries) * len(listed))):
        signer, net = divmod(index, len(listed))
        key, name = page.entries[signer]
        profile_id = listed[net][0]
        rows.append({"key": key, "name": name, "address": native_address(key), "network": profile_id,
                     "faucet": False})
    if rows:
        configured = _faucet_settings() is not None
        grouped = {}
        for row in rows:
            try:
                profile = resolve_network(profiles, row["network"])
            except WalletError as exc:
                row.update(error=str(exc), faucet_hint="Connection unavailable")
                continue
            grouped.setdefault(profile.observer, []).append(row)
        if grouped:
            with httpx.Client(timeout=3.0, trust_env=False) as client, ThreadPoolExecutor(max_workers=len(grouped)) as pool:
                reads = [pool.submit(_read_observer, client, observer, batch, profiles, configured)
                         for observer, batch in grouped.items()]
                for read in reads:
                    read.result()
    return {"number": number, "pages": pages, "total": total, "rows": rows}


def request_faucet(profile, key, *, principal=None):
    settings = _faucet_settings()
    if not public_testnet(profile) or settings is None:
        raise WalletError("Configure the testnet faucet on the host and select an ASI public testnet profile.")
    base, user, password = settings
    address = native_address(key)
    with httpx.Client(timeout=8.0, follow_redirects=False, trust_env=False) as client:
        status, error = _read(_status, client, profile.observer)
        if error:
            raise WalletError(error)
        _decimals(status, profile)
        # Hold a short retry window even when a POST's response was lost.
        now = monotonic()
        with _claim_lock:
            for recipient in [k for k, until in _claims.items() if until <= now]:
                del _claims[recipient]
            limits = (address, principal) if principal else (address,)
            if any(recipient in _claims for recipient in limits):
                raise WalletError("A request was made recently. Refresh the balance before requesting again.")
            _claims.update(dict.fromkeys(limits, now + 60))
        try:
            response = client.post(base + "/transfer", auth=httpx.BasicAuth(user, password),
                                   json={"to_address": address})
        except httpx.HTTPError:
            raise WalletError("Faucet response unavailable. Check the balance before requesting again.") from None
        if response.status_code in (401, 403):
            raise WalletError("The faucet rejected the host credentials.")
        if response.status_code == 429:
            raise WalletError("The faucet rate limit was reached. Try again later.")
        if response.status_code == 400:
            raise WalletError("The faucet declined the request. Check the balance and faucet eligibility.")
        if not response.is_success:
            raise WalletError("Faucet response unavailable. Check the balance before requesting again.")
        try:
            body = response.json()
        except ValueError:
            body = None
        deploy_id = body.get("deploy_id") if isinstance(body, dict) else None
        if not isinstance(deploy_id, str) or not re.fullmatch(r"[0-9a-fA-F]{16,160}", deploy_id):
            raise WalletError("Faucet returned no valid deploy ID. Check the balance before requesting again.")
        return deploy_id
