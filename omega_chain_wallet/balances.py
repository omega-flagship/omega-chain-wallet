"""Native balances and network-specific ASI faucet claims."""
from hashlib import blake2b
import json
import os
from pathlib import Path
import re
from threading import Lock
from time import monotonic, sleep

from Crypto.Hash import keccak
from dotenv import dotenv_values
import httpx

from .faucets import (SFI_FAUCET, basic_login, faucet_endpoint, faucet_uses_https,
                      public_destination, public_endpoint_destination)
from .networks import PUBLIC_RPC, resolve_network
from .validation import WalletError

# Bound the number of serial observer reads in one view request.
BATCH = 8
TESTNET_BATCH = 10
# On SFI even the status read can take tens of seconds. Share a budget across both reads.
SFI_PAGE_SECONDS = 120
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


def balance_page_size(profile):
    return TESTNET_BATCH if profile.is_sfi or public_testnet(profile) else BATCH


def _faucet_settings():
    keys = ("TESTNET_FAUCET_URL", "TESTNET_FAUCET_USER", "TESTNET_FAUCET_PASS")
    stored = {}
    if not all(k in os.environ for k in keys):
        try:
            stored = dotenv_values(Path(__file__).resolve().parents[1] / ".env", interpolate=False)
        except (OSError, UnicodeError):
            return None
    url, user, password = (os.environ.get(k, stored.get(k)) for k in keys)
    if not url:
        return None
    try:
        endpoint = faucet_endpoint(url)
        # Bind file-sourced credentials to the endpoint configured alongside them.
        if "TESTNET_FAUCET_URL" in os.environ and stored.get(keys[0]) and faucet_endpoint(stored[keys[0]]) != endpoint:
            user, password = (os.environ.get(k) for k in keys[1:])
        if user or password:
            basic_login(user, password)
        return endpoint.removesuffix("/transfer"), user or None, password or None
    except WalletError:
        return None


def _status(client, observer, options=None):
    result = client.get(str(observer) + "/api/status", **(options or {}))
    result.raise_for_status()
    return result.json()


def _decimals(status, profile):
    if not isinstance(status, dict) or (status.get("networkId"), status.get("shardId")) != (profile.chain, profile.shard):
        raise WalletError("Observer reports a different network or shard.")
    if status.get("isReady") is False:
        raise WalletError("Observer is not ready.")
    decimals = status.get("nativeTokenDecimals")
    return decimals if type(decimals) is int and 0 <= decimals <= 255 else None


def _balance(client, observer, address, options=None):
    result = client.get(str(observer) + "/api/balance/" + address, **(options or {}))
    result.raise_for_status()
    data = result.json()
    if not isinstance(data, dict) or data.get("address") != address:
        raise WalletError("Observer returned an invalid balance.")
    amount = _balance_amount(data.get("balance"))
    if amount is None:
        raise WalletError("Observer returned an invalid balance.")
    return amount


def _balance_amount(value):
    if type(value) not in (int, str) or not re.fullmatch(r"[0-9]{1,256}", str(value)):
        return None
    return str(value)


# The observer evaluates this against finalized state. Each result includes its
# address because return-channel messages may arrive in any order.
_BALANCE_QUERY = """new ret, lookup(`rho:registry:lookup`), registryCh, read in {
  lookup!(`rho:vault:system`, *registryCh) |
  for (@(_, SystemVault) <- registryCh) {
    contract read(@address) = {
      new vaultCh, amountCh in {
        @SystemVault!("findOrCreate", address, *vaultCh) |
        for (@result <- vaultCh) {
          match result {
            (true, vault) => { @vault!("balance", *amountCh) | for (@value <- amountCh) { ret!((address, value)) } }
            (false, _) => { ret!((address, Nil)) }
          }
        }
      }
    } | ADDRESS_READS
  }
}"""


def _batch_balances(client, observer, addresses, shard, options):
    # Addresses come from native_address(), which encodes them in Base58.
    calls = " | ".join(f'read!("{address}")' for address in addresses)
    result = client.post(str(observer) + "/api/explore-deploy",
                         json={"term": _BALANCE_QUERY.replace("ADDRESS_READS", calls)}, **(options or {}))
    result.raise_for_status()
    match result.json():
        case {"block": {"shardId": returned_shard}, "expr": list(expressions)} if returned_shard == shard:
            pass
        case _:
            raise WalletError("Observer returned an invalid balance batch.")

    amounts = {}
    for expr in expressions:
        match expr:
            case {"ExprTuple": {"data": [{"ExprString": {"data": str(address)}}, value]}} if address in addresses:
                pass
            case _:
                raise WalletError("Observer returned an invalid balance batch.")
        match value:
            case {"ExprBigInt": {"data": raw}} | {"ExprInt": {"data": raw}} if address not in amounts:
                amounts[address] = _balance_amount(raw)
            case _:  # Failed lookup, malformed amount or duplicate address.
                amounts[address] = None
    return amounts


def _read(fn, *args, retry_busy=False, timeout_error="Observer timed out."):
    try:
        return fn(*args), None
    except WalletError as exc:
        return None, str(exc)
    except httpx.HTTPStatusError as exc:
        retry_after = exc.response.headers.get("Retry-After")
        if exc.response.status_code == 429 or (exc.response.status_code == 503 and retry_after):
            # Keep reads bounded. Longer or date-based delays are left to a later refresh.
            if retry_busy and retry_after in (None, "0", "1", "2"):
                sleep(int(retry_after or 1))
                return _read(fn, *args, timeout_error=timeout_error)
            return None, "Observer busy. Refresh to try again."
        return None, "Observer unavailable."
    except httpx.TimeoutException:
        return None, timeout_error
    except (httpx.HTTPError, ValueError):
        return None, "Observer unavailable."


def _read_observer(client, profile, rows, observer=None, options=None):
    # A node has limited exploratory-query capacity. Reuse its session and read serially.
    deadline = monotonic() + (SFI_PAGE_SECONDS if profile.is_sfi else 10)
    observer = observer or profile.observer
    public = public_testnet(profile)
    status, error = _read(_status, client, observer, options, retry_busy=public,
                          timeout_error="Observer timed out checking network status.")
    decimals = None
    if not error:
        decimals, error = _read(_decimals, status, profile)
    symbol = status.get("nativeTokenSymbol") if not error else None
    if not isinstance(symbol, str) or not symbol.isprintable() or len(symbol) > 24:
        symbol = "ASI" if public else None
    url = profile.effective_faucet_url
    has_faucet = bool(url) if url is not None else public and _faucet_settings() is not None
    for row in rows:
        row.update(decimals=decimals, symbol=symbol,
                   error=error, faucet=not error and has_faucet)
        if not row["faucet"]:
            row["faucet_hint"] = "Network unavailable" if has_faucet else "Faucet not configured"
    if error:
        return
    if profile.is_sfi:
        remaining = deadline - monotonic()
        if remaining <= 0:
            for row in rows:
                row.update(amount=None, error="Observer timed out before reading balances.")
            return
        options = {**(options or {}), "timeout": httpx.Timeout(3.0, read=min(90.0, remaining))}
    if (public or profile.is_sfi) and len(rows) > 1:
        addresses = [row["address"] for row in rows]
        amounts, error = _read(_batch_balances, client, observer, addresses, profile.shard, options,
                               retry_busy=public, timeout_error="Observer timed out reading the balance batch.")
        for row in rows:
            row["amount"] = None if error else amounts.get(row["address"])
            if row["amount"] is None:
                row["error"] = error or "Observer returned an invalid balance."
        return
    for row in rows:
        row["amount"], row["error"] = (_read(_balance, client, observer, row["address"], options, retry_busy=public)
                                       if monotonic() < deadline else (None, "Observer timed out."))


def balance_page(page, profiles, selected):
    rows = [{"key": key, "name": name, "address": native_address(key), "network": selected, "faucet": False}
            for key, name in page.entries]
    if rows:
        try:
            profile = resolve_network(profiles, selected)
            observer, options = (public_endpoint_destination(profile.observer) if profile.pin_endpoints
                                 else (profile.observer, {}))
        except WalletError as exc:
            for row in rows:
                row.update(error=str(exc), faucet_hint="Connection unavailable")
        else:
            timeout = httpx.Timeout(3.0, read=60.0) if profile.is_sfi else 3.0
            with httpx.Client(timeout=timeout, trust_env=False) as client:
                _read_observer(client, profile, rows, observer, options)
    return {"network": selected, "number": page.number, "pages": page.pages, "total": page.count, "rows": rows}


def request_faucet(profile, key, *, principal=None, login=None, personal_url=False):
    url = profile.effective_faucet_url
    if url is None and public_testnet(profile):
        settings = _faucet_settings()
        if settings:
            base, user, password = settings
            return _transfer(profile, key, principal, base + "/transfer", (user, password) if user else None, False)
    if not url:
        raise WalletError("Configure a faucet for this network in Networks.")
    endpoint = faucet_endpoint(url, allow_http=profile.chain.casefold().startswith("sfi"))
    if login is not None and not faucet_uses_https(endpoint):
        raise WalletError("Faucet login requires an HTTPS URL.")
    return _transfer(profile, key, principal, endpoint, login, personal_url)


def _faucet_rejection(body):
    # Faucet diagnostics can include private node URLs and credentials. Only expose known reasons.
    error = body.get("error") if isinstance(body, dict) else None
    details = body.get("details") if isinstance(body, dict) else None
    if error == "FAUCET: Balance retrieval failed" or (
            error == "Validation Error" and details == "FAUCET: Unable to parse existing balance for address"):
        return "The faucet could not read this address’s balance from its node. Try again in one minute."
    threshold = "Address balance must be strictly below the pre-claim eligibility threshold."
    if error == threshold or (error == "Validation Error" and details in (
            threshold, "Address balance exceeds faucet eligibility threshold")):
        return "This address already meets or exceeds the faucet’s balance limit."
    if error == "Validation Error" and details == "Address must start with 1111":
        return "The faucet rejected the address format. Check the faucet configured for this network."
    if error == "FAUCET: Transfer failed":
        if details == "Insufficient funds in faucet wallet":
            return "The faucet wallet has insufficient funds. Its operator needs to refill it."
        return "The faucet reported a transfer failure. Check the balance before requesting again."
    return "The faucet rejected the request (HTTP 400). Check the faucet service for details."


def _transfer(profile, key, principal, endpoint, login, personal_url):
    address = native_address(key)
    observer_url, observer_options = (public_endpoint_destination(profile.observer) if profile.pin_endpoints
                                      else (profile.observer, {}))
    with httpx.Client(timeout=8.0, follow_redirects=False, trust_env=False) as observer_client:
        status, error = _read(_status, observer_client, observer_url, observer_options)
        if error:
            raise WalletError(error)
        _decimals(status, profile)
    destination, options = public_destination(endpoint) if personal_url else (endpoint, {})
    # Keep the cooldown after a lost response because the transfer may have succeeded.
    now = monotonic()
    with _claim_lock:
        for recipient in [k for k, until in _claims.items() if until <= now]:
            del _claims[recipient]
        limits = (address, principal) if principal else (address,)
        if any(recipient in _claims for recipient in limits):
            raise WalletError("A request was made recently. Refresh the balance before requesting again.")
        _claims.update(dict.fromkeys(limits, now + 60))
    auth = httpx.BasicAuth(*login) if login else None
    try:
        with httpx.Client(timeout=8.0, follow_redirects=False, trust_env=False, headers={"Accept-Encoding": "identity"}) as client:
            with client.stream("POST", destination, auth=auth, json={"to_address": address}, **options) as response:
                if response.status_code in (401, 403):
                    raise WalletError("The faucet requires a valid login. Check its network settings.")
                if response.status_code == 429:
                    raise WalletError("The faucet rate limit was reached. Try again later.")
                rejected = response.status_code == 400
                if (not rejected and not response.is_success
                        or response.headers.get("content-encoding", "identity") != "identity"):
                    raise WalletError("Faucet response unavailable. Check the balance before requesting again.")
                content = bytearray()
                for chunk in response.iter_bytes(chunk_size=4096):
                    content.extend(chunk)
                    if len(content) > 16384:
                        raise WalletError("Faucet response too large. Check the balance before requesting again.")
    except httpx.HTTPError:
        raise WalletError("Faucet response unavailable. Check the balance before requesting again.") from None
    try:
        body = json.loads(content)
    except (ValueError, RecursionError):
        body = None
    if rejected:
        raise WalletError(_faucet_rejection(body))
    deploy_id = body.get("deploy_id") if isinstance(body, dict) else None
    if not isinstance(deploy_id, str) or not re.fullmatch(r"[0-9a-fA-F]{16,160}", deploy_id):
        raise WalletError("Faucet returned no valid deploy ID. Check the balance before requesting again.")
    return deploy_id
