"""OmegaHive signer management. Only public metadata leaves the host wallet."""
import asyncio
import base64
import binascii
import json
import re
from functools import wraps
from threading import Lock

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from omega_chain_wallet.balances import SFI_PAGE_SECONDS, SIGNERS_PER_PAGE, balance_page, balance_page_size, native_address, request_faucet
from omega_chain_wallet.faucets import basic_login, faucet_endpoint, faucet_uses_https
from omega_chain_wallet.networks import PERSONAL_PREFIX, NetworkProfile, resolve_network
from omega_chain_wallet import NO_ASSIGNMENT, Wallet, WalletChanged, WalletError, network_revision, wallet_revision
from omega_chain_wallet.validation import WalletPartlyChanged


# Only the host process holds the import recipient's private key. Reloading the app rotates it.
_recipient = None
_recipient_lock = Lock()
_OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


_FAUCET_OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(),
                            label=b"omega-chain-wallet/faucet-login/v1")


def _import_recipient():
    global _recipient
    with _recipient_lock:
        if _recipient is None:
            _recipient = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        return _recipient


def describe():
    name = {"type": "string", "title": "Signer name"}
    return {"contract": "0.1", "actions": [
                {"id": "generate", "label": "Generate key", "applies_to": [], "params": {"name": name}},
                {"id": "import", "label": "Import key", "applies_to": [],
                 "params": {"name": name, "envelope": "Encrypted signer from the ASI:chain Wallet interface"}},
                {"id": "rename", "label": "Rename signer", "applies_to": ["public-key"], "params": {"name": name}},
                {"id": "save-network", "label": "Save network", "applies_to": [],
                 "params": {"profile": "Saved network to edit, or empty to add", "name": "Network name",
                            "chain": "Chain ID", "shard": "Shard ID", "observer": "Observer URL", "validator": "Validator URL",
                            "faucet_url": "Faucet URL, empty to disable, or inherit the network default",
                            "faucet_envelope": "Encrypted faucet login, or empty for anonymous requests"}},
                {"id": "remove-network", "label": "Remove network", "applies_to": [],
                 "params": {"profile": "Unused saved network"}},
                {"id": "request-faucet", "label": "Request faucet funds", "applies_to": [],
                 "params": {"profile": "Saved network with a faucet", "signer": "Registered public key"}},
                {"id": "assign", "label": "Set wallet assignment", "applies_to": [],
                 "params": {"mind": "Target mind in this swarm, or empty for the swarm default",
                            "network": "Saved network, or empty to inherit",
                            "signer": "Registered public key, 'none' to disable signing, or empty to inherit"}}],
            "relations": [],
            "kinds": [{"id": "wallet", "label": "Wallet", "role": "other"},
                      {"id": "public-key", "label": "Public key", "role": "other"}]}


def _operator(identity, kind):
    return (isinstance(identity, dict) and identity.get("kind") == kind
            and identity.get("local_operator") is True and identity.get("route") == "operator")


def _member(identity, swarm):
    if (not swarm or not isinstance(identity, dict) or identity.get("swarm_id") != swarm
            or identity.get("kind") != "person" or identity.get("local_operator") is not False
            or identity.get("route") != "operator" or identity.get("role") not in ("member", "admin")):
        return None
    principal = identity.get("principal")
    if isinstance(principal, str) and principal.startswith("user:") and principal not in ("user:", "user:operator"):
        return principal
    return None


def _owns_swarm(ctx, principal):
    return principal is not None and (getattr(ctx, "swarm", None) or {}).get("owner") == principal


def _off_loop(fn):
    """Hive awaits program results. Its standalone checker also calls view synchronously."""
    @wraps(fn)
    def run(*args, **kwargs):
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return fn(*args, **kwargs)
        return asyncio.to_thread(fn, *args, **kwargs)
    return run


@_off_loop
def view(ctx, focus, stage):
    match = re.fullmatch(r"page-([1-9][0-9]{0,8})", focus or "")
    balances = re.fullmatch(r"balances-([1-9][0-9]{0,8})-(host|(?:net|personal)-[0-9a-f]{24})", focus or "")
    viewer = getattr(ctx, "viewer", None)
    swarm = getattr(ctx, "swarm_id", None)
    operator = _operator(viewer, "operator")
    principal = _member(viewer, swarm)
    assignments = None
    profiles = None
    named_keys = set()
    try:
        wallet = Wallet.from_env(principal=principal)
        if operator or principal:
            profiles = wallet.networks()
        if operator:
            host_network = NetworkProfile.host().fields()
        if swarm and (operator or _owns_swarm(ctx, principal)) and viewer.get("swarm_id") == swarm:
            settings = wallet.assignments(swarm)
            minds = [{"id": m["id"], "name": m["name"], "signer": settings.minds.get(m["id"]),
                      "network": settings.mind_networks.get(m["id"])}
                     for m in ctx.agents()]
            assignments = {"swarm": swarm, "name": ctx.swarm["name"], "default": settings.default,
                           "network": settings.network, "minds": minds, "can_edit_default": operator}
            named_keys.update(m["signer"] for m in minds if m["signer"])
            if settings.default:
                named_keys.add(settings.default)
            named_keys.discard(NO_ASSIGNMENT)
        number = int(match[1]) if match else 1
        selected = balances[2] if balances and profiles and balances[2] in profiles else None
        page = wallet.signer_page(int(balances[1]) if selected else number,
                                  size=balance_page_size(profiles[selected]) if selected else SIGNERS_PER_PAGE,
                                  focus=None if match or balances else focus, named_keys=named_keys)
    except (WalletError, OSError, RuntimeError) as exc:
        summary = str(exc) if isinstance(exc, WalletError) else "The host could not read the public key list."
        return {"title": "ASI:chain Wallet", "revision": "unavailable", "focus": "wallet",
                "items": [{"id": "wallet", "kind": "wallet", "label": "Wallet unavailable",
                           "summary": summary}], "links": []}

    root = {"id": "wallet", "kind": "wallet", "label": "Signers", "page": page.number,
            "pages": page.pages, "count": page.count}
    if principal:
        root["personal_wallet"] = True
    if operator or principal:
        der = _import_recipient().public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        root["import_recipient"] = base64.b64encode(der).decode("ascii")
    revision = f"{page.revision}/{page.number}"
    if profiles is not None:
        if operator:
            root["host_network"] = host_network
        root["networks"] = []
        for key, profile in profiles.items():
            editable = operator or key.startswith(PERSONAL_PREFIX)
            fields = profile.fields() if editable else {"name": profile.name, "chain": profile.chain, "shard": profile.shard}
            if editable:
                fields.update(faucet_url=profile.faucet_url, has_faucet_login=bool(profile.faucet_auth))
            if profile.is_sfi:
                # Include headroom for connecting to the observer and returning the view through Hive.
                fields["balance_view_timeout_ms"] = (SFI_PAGE_SECONDS + 15) * 1000
            root["networks"].append({"id": key, "editable": editable, **fields})
        revision += f"/{network_revision(profiles)}"
        if selected:
            root["balances"] = balance_page(page, profiles, selected)
    if assignments is not None:
        assignments["signer_names"] = page.extra_names
        root["assignments"] = assignments
        revision += f"/{settings.revision}/{wallet_revision(assignments)[:20]}"
    if "balances" in root:
        revision += f"/balances-{wallet_revision(root['balances'])}"
    items = [root]
    for key, name in page.entries:
        items.append({"id": key, "kind": "public-key", "label": name or key, "name": name,
                      "public_key": key, "address": native_address(key)})
    return {"title": "ASI:chain Wallet", "revision": revision, "focus": "wallet",
            "items": items, "links": []}


def _open_envelope(envelope):
    if not isinstance(envelope, str) or len(envelope) != 344:
        raise WalletError("Use the Import key form to encrypt the signer.")
    try:
        ciphertext = base64.b64decode(envelope, validate=True)
        return _import_recipient().decrypt(ciphertext, _OAEP)
    except (binascii.Error, ValueError):
        raise WalletError("Could not open the import. Refresh the wallet and enter the key again.") from None


def _faucet_options(fields, revision, profile_id):
    options = {}
    if "faucet_url" in fields:
        url = fields.pop("faucet_url")
        if url == "inherit":
            options["faucet_url"] = None
        else:
            options["faucet_url"] = faucet_endpoint(url, allow_http=True) if url != "" else ""
    if "faucet_envelope" not in fields:
        return options
    envelope = fields.pop("faucet_envelope")
    if envelope == "":
        options["faucet_login"] = None
        return options
    if not options.get("faucet_url") or not isinstance(envelope, str) or len(envelope) > 4096:
        raise WalletError("Use the network editor to set a faucet login.")
    if not faucet_uses_https(options["faucet_url"]):
        raise WalletError("Faucet login requires an HTTPS URL.")
    try:
        wrapped, payload = (base64.b64decode(part, validate=True) for part in envelope.split("."))
        aes_key = _import_recipient().decrypt(wrapped, _FAUCET_OAEP)
        binding = f"{revision}\n{profile_id}\n{url}".encode()
        login = json.loads(AESGCM(aes_key).decrypt(payload[:12], payload[12:], binding))
        if not isinstance(login, list) or len(login) != 2:
            raise ValueError
        options["faucet_login"] = basic_login(*login)
    except (ValueError, InvalidTag, RecursionError):
        raise WalletError("Could not open the faucet login. Refresh and re-enter both fields.") from None
    return options


@_off_loop
def act(ctx, action, items, params):
    actor = getattr(ctx, "actor", None)
    swarm = getattr(ctx, "swarm_id", None)
    operator = _operator(actor, "person")
    principal = _member(actor, swarm)
    if getattr(ctx, "read_only", False) or not (operator or principal):
        return {"status": "refused", "message": "Sign in to manage your wallet."}
    if action == "assign" and not operator and not _owns_swarm(ctx, principal):
        return {"status": "refused", "message": "Open a swarm you own to assign your signer to a mind."}
    revision = params.get("base_revision")
    pattern = r"([0-9a-f]{64})/[1-9][0-9]*(?:/([0-9a-f]{64})(?:/([0-9a-f]{64})/[0-9a-f]{20})?)?(?:/balances-[0-9a-f]{64})?"
    match = re.fullmatch(pattern, revision) if isinstance(revision, str) else None
    if not match:
        return {"status": "stale", "message": "Refresh the wallet before editing signers."}
    revision = match[1]
    name = params.get("name", "")
    detail = {}
    try:
        wallet = Wallet.from_env(principal=principal)
        if action == "request-faucet" and not items:
            if set(params) != {"base_revision", "profile", "signer"}:
                raise WalletError("Choose a saved signer and testnet network.")
            profiles = wallet.networks()
            key = params["signer"]
            if not isinstance(key, str) or not re.fullmatch(r"04[0-9a-f]{128}", key):
                raise WalletError("Choose a registered signer.")
            page = wallet.signer_page(focus=key)
            if revision != page.revision or match[2] != network_revision(profiles):
                raise WalletChanged("The signer or network list changed. Refresh balances before requesting funds.")
            if key not in dict(page.entries):
                raise WalletError("Choose a registered signer.")
            profile = params["profile"]
            if not isinstance(profile, str) or profile not in profiles:
                raise WalletError("Choose a saved network.")
            selected = resolve_network(profiles, profile)
            deploy_id = request_faucet(selected, key, principal=principal, login=wallet.faucet_login(profile, selected),
                                       personal_url=profile.startswith(PERSONAL_PREFIX))
            return {"status": "done", "detail": {"deploy_id": deploy_id}}
        if action in ("save-network", "remove-network") and not items:
            if not match[2]:
                raise WalletChanged("Refresh the network list before editing.")
            fields = {k: v for k, v in params.items() if k not in ("base_revision", "profile")}
            if action == "remove-network":
                if fields:
                    raise WalletError("Choose a saved network to remove.")
                stale = {}
                if principal and swarm and ctx.actor.get("swarm_id") == swarm and _owns_swarm(ctx, principal):
                    # The owner can detach references to their own profile from minds no longer in this swarm.
                    # Hive's member list includes minds hidden from the owner, so a hidden live mind still counts.
                    members = (getattr(ctx, "swarm", None) or {}).get("member_ids")
                    if isinstance(members, list):
                        stale = {"swarm": swarm, "members": members}
                wallet.remove_network(params.get("profile"), revision=match[2], **stale)
                return {"status": "done", "message": "Network removed."}
            profile = params.get("profile") or ""
            options = _faucet_options(fields, params["base_revision"], profile)
            key = wallet.save_network(profile or None, fields, revision=match[2], **options)
            return {"status": "done", "detail": {"profile": key}, "message": "Network saved."}
        if action == "assign" and not items:
            if not swarm or ctx.actor.get("swarm_id") != swarm or not match[3]:
                raise WalletError("Open the wallet in the swarm you want to configure.")
            if set(params) - {"base_revision", "mind", "signer", "network"} or not isinstance(params.get("signer"), str):
                raise WalletError("Choose a signer, No assignment, or the inheritance option.")
            mind = params.get("mind", "")
            if not isinstance(mind, str) or (mind and not any(m["id"] == mind for m in ctx.agents())):
                raise WalletError("Choose a visible mind in this swarm.")
            options = {}
            if "network" in params:
                if not isinstance(params["network"], str):
                    raise WalletError("Choose a network or the inheritance option.")
                options.update(network=params["network"] or None, networks_revision=match[2])
            wallet.assign(swarm, mind or None, params["signer"] or None, revision=match[3],
                          catalog_revision=revision, **options)
            return {"status": "done", "message": "Wallet assignment saved."}
        if action == "generate" and not items:
            public = wallet.generate(name, revision=revision)
        elif action == "import" and not items:
            public, detail["import_outcome"] = wallet.import_signer(
                _open_envelope(params.get("envelope")), name, revision=revision)
        elif action == "rename" and len(items) == 1 and "name" in params:
            public = wallet.rename(items[0], name, revision=revision)
        else:
            raise WalletError("Choose a supported action and signer.")
    except WalletChanged as exc:
        return {"status": "stale", "message": str(exc)}
    except WalletPartlyChanged as exc:
        # The detach was saved, so the page's assignment revision is outdated: tell the UI to reload.
        return {"status": "refused", "message": str(exc), "detail": {"refresh": True}}
    except WalletError as exc:
        return {"status": "refused", "message": str(exc)}
    except OSError:
        return {"status": "error", "message": "Could not access wallet storage. Check the host wallet."}
    detail["public_key"] = public
    return {"status": "done", "detail": detail}
