"""OmegaHive signer management. Only public metadata leaves the host wallet.

Owner-only person app: placement "person" with person_privacy "owner" (plugin.json). The hive gives each person who
opens the wallet their own private swarm, made on first open, and the wallet answers only that swarm's owner: the local
operator, minds, admins looking into someone else's space and every other person are refused before any store is read
(the hive returns 403 program_refused). Inside, the owner is the sole keeper of a wallet of their own: its own vault
and wrapping key under <wallet roots>/people/<hash>/, driven through the host-keeper paths. With the hive's minds:own
capability the owner also gets a Chain tools switch for each of their own minds, and can assign one of their own
signers to one of their own minds, with a fee allowance. That mind then signs through apps in the
swarm it is in only when the owner owns that swarm: the wallet resolves the acting swarm owner's own wallet and that
mind's entry, nothing else. Minds never reach this app, so they can never see, manage or export a key.
"""
import asyncio
import base64
from pathlib import Path
import binascii
import json
import re
from functools import wraps
from threading import Lock

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from omega_chain_wallet.balances import BATCH, SIGNERS_PER_PAGE, balance_page, native_address, request_faucet
from omega_chain_wallet.faucets import basic_login, faucet_endpoint, faucet_uses_https
from omega_chain_wallet.networks import HOST, PERSONAL_PREFIX, NetworkProfile, check_personal_connection, resolve_network
from omega_chain_wallet import (FEE_CAP_MAX, NO_ASSIGNMENT, Wallet, WalletChanged, WalletError, network_revision,
                                wallet_revision)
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
                {"id": "chain-tools", "label": "Chain tools for a mind", "applies_to": [],
                 "params": {"mind": "One of your own minds", "on": "Switch read-only chain tools on or off"}},
                {"id": "assign-mind", "label": "Assign a signer to one of your minds", "applies_to": [],
                 "params": {"mind": "One of your own minds", "signer": "One of your signers, or empty to remove",
                            "network": "Saved network, or empty for the wallet default",
                            "fee_cap": "Fee allowance in the chain's smallest unit"}},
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


PRIVATE = "This wallet is private to its owner."


def _owner_only_manifest():
    """Owner-only is opt-in: on when this release's plugin.json declares placement "person" with person_privacy
    "owner" (the host enforces the same declaration). Otherwise the upstream operator and member model, with swarm and
    mind assignments, runs unchanged."""
    try:
        manifest = json.loads(Path(__file__).with_name("plugin.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return (isinstance(manifest, dict) and manifest.get("placement") == "person"
            and manifest.get("person_privacy") == "owner")


OWNER_ONLY = _owner_only_manifest()
_PRINCIPAL = re.compile(r"user:[A-Za-z0-9_.@-]{1,128}")


def _owner(ctx, identity):
    """The signed-in person whose own private, unshared, open swarm this is, or None. The identity is the hive's
    (viewer for reads, actor for actions); the swarm row is the host's."""
    if not isinstance(identity, dict) or identity.get("kind") != "person" or identity.get("local_operator") is not False:
        return None
    principal = identity.get("principal")
    swarm = getattr(ctx, "swarm", None) or {}
    sid = getattr(ctx, "swarm_id", None)
    if (not isinstance(principal, str) or not _PRINCIPAL.fullmatch(principal) or principal == "user:operator"
            or not sid or identity.get("swarm_id") != sid or swarm.get("id") != sid
            or swarm.get("owner") != principal or swarm.get("visibility") != "private"
            or swarm.get("shared_with") not in (None, "", "[]", []) or swarm.get("archived_at")):
        return None
    return principal


_ready = set()


def _personal_wallet(owner):
    """The owner's own wallet: its own vault and wrapping key, found from their principal (a hash, so a listing names
    nobody). Zero setup: made on the owner's first use; initialize() keeps an existing one as it is."""
    wallet = Wallet.for_person(owner, create=True)
    key = str(wallet.vault)
    if key not in _ready:
        wallet.initialize()
        _ready.add(key)
    return wallet


def _own_minds(ctx):
    """The owner's own minds ({id, name, swarm_id, chain_tools}) from the hive, or None where it offers no minds:own."""
    own = getattr(ctx, "own_minds", None)
    if not callable(own):
        return None
    try:
        return [{"id": m["id"], "name": m["name"], "swarm_id": m.get("swarm_id"), "chain_tools": m.get("chain_tools")}
                for m in own()]
    except Exception:  # noqa: BLE001  (an older hive or a refused read: no switch shown)
        return None


def _chain_minds(ctx, minds=None):
    """The owner's own minds with their Chain tools switch, or None where the hive offers no minds:own."""
    minds = _own_minds(ctx) if minds is None else minds
    if minds is None:
        return None
    return [{"id": m["id"], "name": m["name"], "on": bool(m["chain_tools"])} for m in minds]


_SWARM_ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}")


def _mind_assignments(wallet, minds):
    """Owner mode: each of the owner's minds with the signer, network and fee allowance assigned from this wallet.
    Returns the block for the page, its revision part and the signers it names."""
    record, spend, revision = wallet.delegations()
    rows = []
    for m in minds:
        swarm = m["swarm_id"] if isinstance(m["swarm_id"], str) and _SWARM_ID.fullmatch(m["swarm_id"]) else None
        entry = record.get(swarm, {}).get(m["id"]) if swarm else None
        row = {"id": m["id"], "name": m["name"], "swarm_id": swarm, "signer": None, "network": None, "fee_cap": None,
               "spent": None}
        if entry:
            charged = spend.get(swarm, {}).get(m["id"])
            row.update(signer=entry["signer"], network=entry["network"], fee_cap=str(entry["fee_cap"]),
                       spent=str(charged["spent"] if charged and charged["generation"] == entry["generation"] else 0))
        rows.append(row)
    stable = [{k: v for k, v in row.items() if k != "spent"} for row in rows]
    return {"minds": rows, "fee_decimals": 8}, f"{revision}/{wallet_revision(stable)[:20]}", \
        {row["signer"] for row in rows if row["signer"]}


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
    owner = _owner(ctx, viewer) if OWNER_ONLY else None
    if OWNER_ONLY and owner is None and viewer is None:
        # no identity at all (the standalone contract checker): the empty private card, no store read
        return {"title": "ASI:chain Wallet", "revision": "private", "focus": "wallet",
                "items": [{"id": "wallet", "kind": "wallet", "label": "Private wallet", "summary": PRIVATE}], "links": []}
    if OWNER_ONLY and owner is None:
        raise PermissionError(PRIVATE)   # before any store is read: nothing about any wallet reaches a non-owner
    if OWNER_ONLY:
        operator = True  # the owner keeps their own wallet: upstream's keeper paths, in their own vault only
        principal = None
    else:
        operator = _operator(viewer, "operator")
        principal = _member(viewer, swarm)
    assignments = None
    profiles = None
    named_keys = set()
    own_minds = mind_block = None
    try:
        wallet = _personal_wallet(owner) if OWNER_ONLY else Wallet.from_env(principal=principal)
        if operator or principal:
            profiles = wallet.networks()
        if operator:
            host_network = NetworkProfile.host().fields()
        if OWNER_ONLY:
            own_minds = _own_minds(ctx)
            if own_minds is not None:
                mind_block, mind_revision, keys = _mind_assignments(wallet, own_minds)
                named_keys.update(keys)
        elif swarm and (operator or _owns_swarm(ctx, principal)) and viewer.get("swarm_id") == swarm:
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
                                  size=BATCH if selected else SIGNERS_PER_PAGE,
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
    if owner:
        root["personal_wallet"] = True
        if own_minds is not None:
            root["chain_tools"] = _chain_minds(ctx, own_minds)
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
            root["networks"].append({"id": key, "editable": editable, **fields})
        revision += f"/{network_revision(profiles)}"
        if selected:
            root["balances"] = balance_page(page, profiles, selected)
    if assignments is not None:
        assignments["signer_names"] = page.extra_names
        root["assignments"] = assignments
        revision += f"/{settings.revision}/{wallet_revision(assignments)[:20]}"
    if mind_block is not None and profiles is not None:
        mind_block["signer_names"] = page.extra_names
        root["mind_assignments"] = mind_block
        revision += f"/{mind_revision}"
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


def _fee_cap(value):
    if isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,18}", value):
        value = int(value)
    if type(value) is not int or not 0 < value <= FEE_CAP_MAX:
        raise WalletError("Set a fee allowance for this mind.")
    return value


def _assign_mind(ctx, wallet, params, revision, match):
    """Owner mode: one of the owner's signers to one of the owner's own minds, in the swarm that mind is in."""
    if not match[2] or not match[3]:
        raise WalletChanged("Refresh the wallet before assigning a signer.")
    if (set(params) - {"base_revision", "mind", "signer", "network", "fee_cap"}
            or not isinstance(params.get("mind"), str) or not isinstance(params.get("signer"), str)
            or not isinstance(params.get("network", ""), str)):
        raise WalletError("Choose one of your minds and one of your signers.")
    minds = _own_minds(ctx)
    mind = next((m for m in minds or () if m["id"] == params["mind"]), None)
    if mind is None:
        raise WalletError("Choose one of your own minds.")
    swarm = mind["swarm_id"]
    if not isinstance(swarm, str) or not _SWARM_ID.fullmatch(swarm):
        raise WalletError("This mind is not in a swarm yet.")
    # The page revision's third part is the assignment record's own revision.
    current = wallet.delegations()[2]
    if match[3] != current:
        raise WalletChanged("Your mind assignments changed. Refresh and try again.")
    signer = params["signer"] or None
    wallet.delegate(swarm, mind["id"], signer, revision=current, shared=Wallet.from_env(),
                    network=params.get("network") or None,
                    fee_cap=_fee_cap(params.get("fee_cap")) if signer else None,
                    catalog_revision=revision, networks_revision=match[2])
    if signer is None:
        return {"status": "done", "message": f"{mind['name']} no longer signs with your wallet."}
    return {"status": "done", "detail": {"mind": mind["id"], "swarm": swarm},
            "message": f"{mind['name']} can sign with your signer in its swarm, within the fee allowance you set."}


@_off_loop
def act(ctx, action, items, params):
    actor = getattr(ctx, "actor", None)
    swarm = getattr(ctx, "swarm_id", None)
    if OWNER_ONLY:
        owner = _owner(ctx, actor)
        if getattr(ctx, "read_only", False) or owner is None:
            return {"status": "refused", "message": PRIVATE + " Open it from your own Apps to manage it."}
        operator = True  # the owner keeps their own wallet: upstream's keeper paths, in their own vault only
        principal = None
    else:
        owner = None
        operator = _operator(actor, "person")
        principal = _member(actor, swarm)
        if getattr(ctx, "read_only", False) or not (operator or principal):
            return {"status": "refused", "message": "Sign in to manage your wallet."}
    if action == "chain-tools" and not owner:
        return {"status": "refused", "message": "Chain tools switches are in your own private wallet."}
    if action == "chain-tools" and not items:
        mind, on = params.get("mind"), params.get("on")
        if set(params) - {"base_revision", "mind", "on"} or not isinstance(mind, str) or type(on) is not bool:
            return {"status": "refused", "message": "Choose one of your minds and on or off."}
        minds = _chain_minds(ctx)
        if minds is None:
            return {"status": "refused", "message": "This hive has no per-mind Chain tools switch."}
        if not any(m["id"] == mind for m in minds):
            return {"status": "refused", "message": "Choose one of your own minds."}
        try:
            restart = ctx.set_chain_tools(mind, on).get("restart") or []
        except Exception as exc:  # noqa: BLE001  (the hive's own refusal, in its words)
            return {"status": "refused", "message": getattr(exc, "detail", None) or str(exc) or "The hive refused."}
        name = next(m["name"] for m in minds if m["id"] == mind)
        return {"status": "done", "detail": {"mind": mind, "on": on, "restart": restart},
                "message": f"Chain tools {'on' if on else 'off'} for {name}"
                           + (". They load at its next start." if restart else ".")}
    if action == "assign-mind" and not owner:
        return {"status": "refused", "message": "Mind assignments are in your own private wallet."}
    if action == "assign" and OWNER_ONLY:
        return {"status": "refused", "message": "Assign your signers to your minds from your own wallet's Assignments."}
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
        wallet = _personal_wallet(owner) if OWNER_ONLY else Wallet.from_env(principal=principal)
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
                                       # an owner-only wallet's every faucet URL is person-supplied: pin it public
                                       personal_url=OWNER_ONLY or profile.startswith(PERSONAL_PREFIX))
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
            if OWNER_ONLY:
                # The owner keeps their vault through the keeper paths, but every URL here is person-supplied and the
                # host contacts it: allow only the local shard preset, the ASI public testnet or the hive's own connection.
                check_personal_connection(NetworkProfile.parse(fields), {HOST: NetworkProfile.host()})
            key = wallet.save_network(profile or None, fields, revision=match[2], **options)
            return {"status": "done", "detail": {"profile": key}, "message": "Network saved."}
        if action == "assign-mind" and not items:
            return _assign_mind(ctx, wallet, params, revision, match)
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
