"""Host-held F1R3node signing keys with separate operator and personal catalogs."""
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
import base64
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
import time

from coincurve import PrivateKey, PublicKey
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .faucets import SFI_FAUCET, basic_login, faucet_endpoint, faucet_uses_https
from .networks import (HOST, PERSONAL_PREFIX, NetworkProfile, check_personal_connection,
                       owner_network_profiles, profile_id, resolve_network)
from .validation import WalletChanged, WalletError, WalletPartlyChanged, _name


def wallet_revision(entries):
    return hashlib.sha256(json.dumps(entries, separators=(",", ":")).encode("ascii")).hexdigest()


@dataclass(frozen=True)
class SignerPage:
    entries: list[tuple[str, str]]
    count: int
    number: int
    pages: int
    revision: str
    extra_names: dict[str, str] = field(default_factory=dict)


def _scope_id(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", value):
        raise WalletError("Expected a Hive swarm or mind ID.")
    return value


# A persisted choice distinct from both a public key and the inherited (null) setting.
NO_ASSIGNMENT = "none"


def _signer_choice(value):
    return NO_ASSIGNMENT if value == NO_ASSIGNMENT else _public_bytes(value).hex()


@dataclass
class SwarmSigners:
    swarm: str
    default: str | None
    minds: dict[str, str]
    network: str | None = None
    mind_networks: dict[str, str] = field(default_factory=dict)
    # Owner-mode pointers (read-only, never written back or counted in the revision): the public key a swarm
    # owner assigned to one of their minds from their own private wallet. Signing re-checks the owner's vault.
    delegated: dict[str, str] = field(default_factory=dict, compare=False)

    @property
    def revision(self):
        values = [self.swarm, self.default, sorted(self.minds.items())]
        if self.network or self.mind_networks:
            values.extend([self.network, sorted(self.mind_networks.items())])
        return wallet_revision(values)

    def selected(self, mind=None):
        """Return a signing key or None for the app fallback. An explicit opt-out refuses signing."""
        if mind in self.minds:
            choice = self.minds[mind]
        elif mind is not None and mind in self.delegated:
            choice = self.delegated[mind]
        else:
            choice = self.default
        if choice == NO_ASSIGNMENT:
            raise WalletError("Signing is disabled by the No assignment setting.")
        return choice


_ASSIGNMENT_LIMIT = 1024 * 1024


def _assignment_file(swarm):
    return "swarm-" + hashlib.sha256(_scope_id(swarm).encode("ascii")).hexdigest() + ".json"


def _assignments(vault, swarm):
    try:
        return _read_assignments(vault, _assignment_file(swarm))
    except FileNotFoundError:
        return SwarmSigners(swarm, None, {})


def _read_assignments(vault, filename):
    raw = _read(vault, filename, _ASSIGNMENT_LIMIT, exact=False)
    try:
        data = json.loads(raw)
        if (not {"swarm", "default", "minds"} <= set(data) <= {"swarm", "default", "minds", "network", "mind_networks"}
                or _assignment_file(data["swarm"]) != filename
                or not isinstance(data["minds"], dict) or not isinstance(data.get("mind_networks", {}), dict)):
            raise ValueError
        default = None if data["default"] is None else _signer_choice(data["default"])
        minds = {_scope_id(m): _signer_choice(key) for m, key in data["minds"].items()}
        network = profile_id(data["network"]) if data.get("network") is not None else None
        mind_networks = {_scope_id(m): profile_id(n) for m, n in data.get("mind_networks", {}).items()}
    except (TypeError, ValueError, UnicodeError):
        raise WalletError("Could not read the wallet assignments for this swarm.") from None
    return SwarmSigners(data["swarm"], default, minds, network, mind_networks)


def _write_assignments(vault, settings):
    record = {"swarm": settings.swarm, "default": settings.default, "minds": settings.minds}
    if settings.network or settings.mind_networks:
        record.update(network=settings.network, mind_networks=settings.mind_networks)
    data = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii")
    if len(data) > _ASSIGNMENT_LIMIT:
        raise WalletError("The swarm's signer configuration is full.")
    _publish(vault, _assignment_file(settings.swarm), data, replace=True)


# The host deploy adapter opens its own Wallet while preparing a transaction.
# Pass precisely the signer resolved for the current Hive action through that call.
_assigned_signer = ContextVar("omega_chain_wallet_assigned_signer", default=None)


@contextmanager
def _signing_assignment(public, grant=None):
    token = _assigned_signer.set(public)
    granted = _signing_grant.set(grant)
    try:
        yield
    finally:
        _signing_grant.reset(granted)
        _assigned_signer.reset(token)


# Owner mode. A person's own wallet lives at people/<person_folder(principal)>/ beside the shared
# vault. From it the owner may assign one of their signers to one of their minds, keyed by the swarm that mind is in.
# When a mind signs through an app, the shared wallet resolves only the vault of the acting swarm's owner (from the
# host's swarm row), only an entry naming exactly this swarm and mind, and signs only within that resolution.
_signing_grant = ContextVar("omega_chain_wallet_signing_grant", default=None)
_PERSON_DOMAIN = "omega-chain-wallet/person/"
_PERSON = re.compile(r"user:[A-Za-z0-9_.@-]{1,128}")
_DELEGATIONS = "delegations.json"
_DELEGATION_SPEND = "delegation-spend.json"
_GENERATION = re.compile(r"[0-9a-f]{32}")
# The largest fee allowance an owner can set, in the chain's smallest native unit (phlo price units).
FEE_CAP_MAX = 10 ** 18


def person_folder(principal):
    """The folder of a person's own wallet: a hash, so a listing names nobody."""
    if not isinstance(principal, str) or not _PERSON.fullmatch(principal) or principal == "user:operator":
        raise WalletError("Expected a signed-in person.")
    return hashlib.sha256((_PERSON_DOMAIN + principal).encode()).hexdigest()[:32]


def _pointer_file(swarm):
    return "delegated-" + hashlib.sha256(_scope_id(swarm).encode("ascii")).hexdigest() + ".json"


def _read_pointer(vault, swarm):
    """Public pointers in the shared vault: {mind: public key} for one swarm. Hints for readers without a context."""
    try:
        raw = _read(vault, _pointer_file(swarm), _ASSIGNMENT_LIMIT, exact=False)
    except FileNotFoundError:
        return {}
    try:
        data = json.loads(raw)
        if set(data) != {"swarm", "minds"} or data["swarm"] != swarm or not isinstance(data["minds"], dict):
            raise ValueError
        return {_scope_id(m): _public_bytes(k).hex() for m, k in data["minds"].items()}
    except (TypeError, ValueError, UnicodeError, WalletError):
        raise WalletError("Could not read the wallet assignments for this swarm.") from None


def _read_delegations(vault):
    """The owner's own mind assignments: {swarm: {mind: {signer, network, fee_cap}}}."""
    try:
        raw = _read(vault, _DELEGATIONS, _ASSIGNMENT_LIMIT, exact=False)
    except FileNotFoundError:
        return {}
    try:
        data = json.loads(raw)
        if set(data) != {"swarms"} or not isinstance(data["swarms"], dict):
            raise ValueError
        record = {}
        for swarm, minds in data["swarms"].items():
            if not isinstance(minds, dict) or not minds:
                raise ValueError
            record[_scope_id(swarm)] = rows = {}
            for mind, entry in minds.items():
                if not isinstance(entry, dict) or set(entry) != {"signer", "network", "fee_cap", "generation"}:
                    raise ValueError
                cap = entry["fee_cap"]
                if type(cap) is not int or not 0 < cap <= FEE_CAP_MAX or not _GENERATION.fullmatch(entry["generation"]):
                    raise ValueError
                rows[_scope_id(mind)] = {"signer": _public_bytes(entry["signer"]).hex(), "fee_cap": cap,
                                         "network": None if entry["network"] is None else profile_id(entry["network"]),
                                         "generation": entry["generation"]}
    except (TypeError, ValueError, UnicodeError, WalletError):
        raise WalletError("Could not read your mind assignments.") from None
    return record


def _read_spend(vault):
    """Fees charged per assignment generation: {swarm: {mind: {generation, spent}}}."""
    try:
        raw = _read(vault, _DELEGATION_SPEND, _ASSIGNMENT_LIMIT, exact=False)
    except FileNotFoundError:
        return {}
    try:
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError
        spend = {}
        for swarm, minds in data.items():
            spend[_scope_id(swarm)] = rows = {}
            for mind, entry in minds.items():
                if (set(entry) != {"generation", "spent"} or type(entry["spent"]) is not int or entry["spent"] < 0
                        or not _GENERATION.fullmatch(entry["generation"])):
                    raise ValueError
                rows[_scope_id(mind)] = {"generation": entry["generation"], "spent": entry["spent"]}
    except (TypeError, ValueError, UnicodeError, AttributeError, WalletError):
        raise WalletError("Could not read the fees charged to your mind assignments.") from None
    return spend


def _write_record(vault, filename, data):
    raw = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("ascii")
    if len(raw) > _ASSIGNMENT_LIMIT:
        raise WalletError("Your mind assignments are full.")
    _publish(vault, filename, raw, replace=True)


def _spent(spend, swarm, mind, generation):
    """Fees counted for one assignment generation. A new generation (any save or remove) starts at zero."""
    entry = spend.get(swarm, {}).get(mind)
    return entry["spent"] if entry and entry["generation"] == generation else 0


def _effective_network(vault, entry):
    """The connection an assignment signs on, read from its owner's wallet now."""
    if entry["network"] is None:
        profile = _saved_default_network(vault, connection_only=True)
        if profile is None:
            return None
        return resolve_network(owner_network_profiles({HOST: profile}), HOST)
    return resolve_network(owner_network_profiles(_networks(vault, None)), entry["network"])


def _network_binding(network, profile):
    """Revision of an assignment's effective network: its id and the connection fields it resolves to."""
    fields = None if profile is None else [profile.chain, profile.shard, profile.observer, profile.validator]
    return wallet_revision([network, fields])


@dataclass(frozen=True)
class _Grant:
    """One owner-made assignment resolved for one signing action. Never handed to apps."""
    wallet: "Wallet"
    swarm: str
    mind: str
    public: str
    profile: object
    fee_cap: int
    generation: str        # immutable per save: any save or remove of this mind's assignment makes a new one
    network_binding: str   # the effective network revision when the action resolved

    def _entry(self, vault):
        """Recheck under the caller's lock: the same assignment generation, signer, allowance and effective network."""
        entry = _read_delegations(vault).get(self.swarm, {}).get(self.mind)
        if (entry is None or entry["generation"] != self.generation or entry["signer"] != self.public
                or entry["fee_cap"] != self.fee_cap):
            raise WalletError("The owner changed this mind's wallet assignment. Try again.")
        try:
            current = _network_binding(entry["network"], _effective_network(vault, entry))
        except WalletError:
            current = None
        if current != self.network_binding:
            raise WalletError("The owner changed this mind's wallet network. Try again.")
        return entry

    def check_allowance(self):
        with _directory(self.wallet.vault) as vault:
            _lock(vault, fcntl.LOCK_SH, bounded=True)
            self._entry(vault)
            if _spent(_read_spend(vault), self.swarm, self.mind, self.generation) >= self.fee_cap:
                raise WalletError("This mind has used the fee allowance its owner set. The owner can raise it in "
                                  "ASI:chain Wallet.")

    def charge(self, signed):
        """Count the deploy's maximum fee (phloLimit x phloPrice) against the allowance, or refuse it unsigned-for:
        the caller gets no signed deploy back, so nothing reaches the chain."""
        try:
            data = signed["data"]
            fee = int(data["phloLimit"]) * int(data["phloPrice"])
            deployer = signed["deployer"].lower()
        except (KeyError, TypeError, ValueError, AttributeError):
            raise WalletError("The signed deploy has no readable fee.") from None
        if fee < 0 or deployer != self.public:
            raise WalletError("The signed deploy differs from this mind's assignment.")
        with _directory(self.wallet.vault) as vault:
            _lock(vault, fcntl.LOCK_EX, bounded=True)
            self._entry(vault)
            spend = _read_spend(vault)
            spent = _spent(spend, self.swarm, self.mind, self.generation)
            if spent + fee > self.fee_cap:
                raise WalletError("This deploy would pass the fee allowance its owner set for this mind. The owner "
                                  "can raise it in ASI:chain Wallet.")
            spend.setdefault(self.swarm, {})[self.mind] = {"generation": self.generation, "spent": spent + fee}
            _write_record(vault, _DELEGATION_SPEND, spend)


DOMAIN = b"omega-chain-wallet/v1/"
KEY_NAME = re.compile(r"(04[0-9a-f]{128})\.owk")


def _check_access(info, expected_type):
    if (not expected_type(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o077):
        raise WalletError("Wallet storage must belong to the service account and allow owner access only.")


@contextmanager
def _directory(path, *, create=False):
    if create:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        _check_access(os.fstat(fd), stat.S_ISDIR)
        yield fd
    finally:
        os.close(fd)


def _read(directory, name, size, *, exact=True):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    try:
        _check_access(os.fstat(fd), stat.S_ISREG)
        with os.fdopen(fd, "rb", closefd=False) as handle:
            data = handle.read(size + 1)
    finally:
        os.close(fd)
    if len(data) > size or (exact and len(data) != size):
        raise WalletError("Wallet file has an invalid size.")
    return data


def _publish(directory, name, data, *, replace=False):
    """Publish a complete file atomically. Only mutable metadata may be replaced."""
    tmp = "." + secrets.token_hex(16) + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(fd, 0o600)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if replace:
            os.replace(tmp, name, src_dir_fd=directory, dst_dir_fd=directory)
            return True
        try:
            os.link(tmp, name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
        except FileExistsError:
            return False
        return True
    finally:
        try:
            os.unlink(tmp, dir_fd=directory)
        except FileNotFoundError:
            pass
        os.fsync(directory)


def _read_name(vault, public):
    # A name is optional display metadata. Keep the same ownership and no-follow checks
    # as other wallet files, but let the operator replace an unreadable name via Rename.
    try:
        return _name(_read(vault, public + ".name", 320, exact=False).decode("utf-8"))
    except (OSError, UnicodeError, WalletError):
        return ""


def _exists(vault, filename):
    try:
        os.stat(filename, dir_fd=vault, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def _lock(vault, mode, *, bounded):
    if not bounded:
        fcntl.flock(vault, mode)
        return
    deadline = time.monotonic() + 0.5
    while True:
        try:
            fcntl.flock(vault, mode | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise WalletError("The wallet is busy. Try again.") from None
            time.sleep(0.01)


def _public_bytes(value):
    if isinstance(value, str) and re.fullmatch(r"04[0-9a-fA-F]{128}", value):
        encoded = bytes.fromhex(value)
        try:
            PublicKey(encoded)
            return encoded
        except ValueError:
            pass
    raise WalletError("Expected an uncompressed secp256k1 public key.")


def _principal_tag(principal):
    return hashlib.sha256(principal.encode("utf-8")).digest()


def _key_owner(vault, public):
    if _exists(vault, public + ".owner"):
        return _read(vault, public + ".owner", 32)
    return None  # Existing host signers have no owner marker.


def _binding(master):
    return hmac.digest(master, DOMAIN + b"keyring", "sha256")


_DEFAULT_NETWORK_FILE = "network-default.json"


def _saved_default_network(vault, *, connection_only=False):
    try:
        raw = _read(vault, _DEFAULT_NETWORK_FILE, 8192, exact=False)
    except FileNotFoundError:
        return None
    try:
        fields = json.loads(raw)
        if isinstance(fields, dict) and fields.keys() <= {"name", "faucet_url", "faucet_auth"}:
            host = NetworkProfile.host()
            if fields.get("faucet_url") == SFI_FAUCET and not host.is_sfi and not fields.get("faucet_auth"):
                # The host can switch networks while this site remains specific to SFI.
                fields["faucet_url"] = None
            profile = NetworkProfile.from_record(host.fields() | fields)
            return None if connection_only else profile
        return NetworkProfile.from_record(fields)
    except (TypeError, ValueError):
        raise WalletError("Could not read the wallet default network.") from None


def _network_file(owner):
    return "networks.json" if owner is None else f"networks-{owner.hex()}.json"


def _saved_networks(vault, owner):
    try:
        raw = _read(vault, _network_file(owner), 256 * 1024, exact=False)
    except FileNotFoundError:
        return {}
    try:
        records = json.loads(raw)
        prefix = PERSONAL_PREFIX if owner is not None else "net-"
        if not isinstance(records, dict) or any(not key.startswith(prefix) for key in records):
            raise ValueError
        return {profile_id(key): NetworkProfile.from_record(data) for key, data in records.items()}
    except (TypeError, ValueError):
        raise WalletError("Could not read the wallet network profiles.") from None


def _networks(vault, owner=None):
    default = _saved_default_network(vault) if vault is not None else None
    profiles = {HOST: default or NetworkProfile.host()}
    if vault is not None:
        profiles.update(_saved_networks(vault, None))
        if owner is not None:
            profiles.update(_saved_networks(vault, owner))
    return profiles


def _write_networks(vault, profiles, owner):
    prefix = PERSONAL_PREFIX if owner is not None else "net-"
    data = {k: p.stored_fields() for k, p in profiles.items() if k.startswith(prefix)}
    _publish(vault, _network_file(owner), json.dumps(data, sort_keys=True).encode("ascii"), replace=True)


def network_revision(profiles):
    return wallet_revision([(key, profile.stored_fields()) for key, profile in sorted(profiles.items())])


_KEEP = object()

# Each member's catalog read scans the shared vault, so personal signers have a cap per owner.
# Host signers (no owner) stay with the operator and are not counted.
PERSONAL_SIGNER_LIMIT = 32


class Wallet:
    def __init__(self, vault, config, *, principal=None, pin_networks=False):
        self.owner = _principal_tag(principal) if principal is not None else None
        self.pin_networks = pin_networks
        self.vault = Path(vault).expanduser().absolute()
        self.config = Path(config).expanduser().absolute()
        config_root = self.config.resolve()
        vault_root = self.vault.resolve()
        if config_root.is_relative_to(vault_root) or vault_root.is_relative_to(config_root):
            raise WalletError("Use separate directories for the encrypted records and the wrapping key.")

    @classmethod
    def from_env(cls, *, principal=None):
        data = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share")
        config = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
        return cls(os.environ.get("OMEGA_CHAIN_WALLET_DIR") or data / "omega-chain-wallet",
                   os.environ.get("OMEGA_CHAIN_WALLET_CONFIG_DIR") or config / "omega-chain-wallet", principal=principal)

    @classmethod
    def for_person(cls, principal, *, base=None, create=False):
        """A person's own wallet beside the shared vault (owner mode). With create, the shared roots and their
        people/ folders are made owner-only first, so no listing of them is readable by other accounts."""
        base = base or cls.from_env()
        folder = person_folder(principal)
        if create:
            for root in (base.vault, base.config):
                root.mkdir(mode=0o700, parents=True, exist_ok=True)
                (root / "people").mkdir(mode=0o700, exist_ok=True)
        return cls(base.vault / "people" / folder, base.config / "people" / folder, pin_networks=True)

    def initialize(self):
        with _directory(self.vault, create=True) as vault:
            fcntl.flock(vault, fcntl.LOCK_EX)
            existing = os.listdir(vault)
            with _directory(self.config, create=True) as config:
                try:
                    master = _read(config, "wrapping.key", 32)
                except FileNotFoundError:
                    if "wallet.id" in existing or any(k.endswith(".owk") for k in existing):
                        raise WalletError("Restore the original wrapping key for this wallet.") from None
                    _publish(config, "wrapping.key", secrets.token_bytes(32))
                    master = _read(config, "wrapping.key", 32)
            if "wallet.id" not in existing:
                if any(k.endswith(".owk") for k in existing):
                    raise WalletError("Restore the wallet identity file from backup.")
                _publish(vault, "wallet.id", _binding(master))
            self._check_binding(vault, master)

    @staticmethod
    def _check_binding(vault, master):
        if not hmac.compare_digest(_read(vault, "wallet.id", 32), _binding(master)):
            raise WalletError("The wrapping key does not match this wallet.")

    def _master(self, vault):
        try:
            with _directory(self.config) as config:
                master = _read(config, "wrapping.key", 32)
            self._check_binding(vault, master)
        except FileNotFoundError:
            raise WalletError("Wallet configuration is missing. Initialize a new wallet or restore its backup.") from None
        return master

    def _catalog(self, vault):
        # All wallet name writes replace the inode. ctime also detects in-place edits
        # and permission changes on restore. Only the visible page opens label files.
        keys = []
        names = {}
        with os.scandir(vault) as files:
            for entry in files:
                match = KEY_NAME.fullmatch(entry.name)
                if match:
                    keys.append(_public_bytes(match[1]).hex())
                elif entry.name.endswith(".name"):
                    try:
                        info = entry.stat(follow_symlinks=False)
                        stamp = (info.st_ino, info.st_ctime_ns, info.st_mtime_ns, info.st_size)
                    except OSError:
                        stamp = "unreadable"
                    names[entry.name[:-5]] = stamp
        keys = sorted(k for k in keys if _key_owner(vault, k) == self.owner)
        stamps = [(key, names.get(key)) for key in keys]
        return keys, names, self._catalog_revision(stamps)

    def _catalog_revision(self, stamps):
        return wallet_revision([self.owner.hex(), stamps] if self.owner is not None else stamps)

    def public_keys(self):
        try:
            with _directory(self.vault) as vault:
                return self._catalog(vault)[0]
        except FileNotFoundError:
            return []

    def signer_page(self, number=1, *, size=32, focus=None, named_keys=()):
        try:
            with _directory(self.vault) as vault:
                _lock(vault, fcntl.LOCK_SH, bounded=True)
                keys, names, revision = self._catalog(vault)
                count = len(keys)
                size = max(1, count) if size is None else size
                if size < 1:
                    raise ValueError("Page size must be positive.")
                pages = max(1, (count + size - 1) // size)
                number = max(1, min(number, pages))
                if focus and focus in keys:
                    number = keys.index(focus) // size + 1
                entries = [(key, _read_name(vault, key) if key in names else "")
                           for key in keys[(number - 1) * size:number * size]]
                off_page = set(named_keys).intersection(keys) - dict(entries).keys()
                extra_names = {key: _read_name(vault, key) if key in names else "" for key in sorted(off_page)}
                return SignerPage(entries, count, number, pages, revision, extra_names)
        except FileNotFoundError:
            return SignerPage([], 0, 1, 1, self._catalog_revision([]))

    def entries(self):
        return self.signer_page(size=None).entries

    @contextmanager
    def _edit(self, revision):
        try:
            with _directory(self.vault) as vault:
                _lock(vault, fcntl.LOCK_EX, bounded=revision is not None)
                if revision is not None and self._catalog(vault)[2] != revision:
                    raise WalletChanged("The wallet changed. Refresh and try again.")
                yield vault
        except FileNotFoundError:
            raise WalletError("Initialize the wallet before editing signers.") from None

    def rename(self, public, name, *, revision=None):
        public = _public_bytes(public).hex()
        name = _name(name)
        with self._edit(revision) as vault:
            if not _exists(vault, public + ".owk") or _key_owner(vault, public) != self.owner:
                raise WalletError("The selected signer is absent from the wallet.")
            _publish(vault, public + ".name", name.encode("utf-8"), replace=True)
        return public

    @staticmethod
    def _unlock(vault, master, public):
        try:
            record = _read(vault, public.hex() + ".owk", 12 + 32 + 16)
        except FileNotFoundError:
            raise WalletError("The selected public key is absent from the wallet.") from None
        try:
            owner = _key_owner(vault, public.hex())
            secret = AESGCM(master).decrypt(record[:12], record[12:], DOMAIN + public + (owner or b""))
            key = PrivateKey(secret)
        except (InvalidTag, ValueError):
            raise WalletError("Signing key record failed authentication.") from None
        if key.public_key.format(compressed=False) != public:
            raise WalletError("Signing key record does not match its public key.")
        return key

    def _store(self, key, name, revision):
        public = key.public_key.format(compressed=False)
        filename = public.hex() + ".owk"
        name = _name(name)
        with self._edit(revision) as vault:
            master = self._master(vault)
            outcome = "imported"
            exists = _exists(vault, filename)
            owner = _key_owner(vault, public.hex())
            if (exists or owner is not None) and owner != self.owner:
                raise WalletError("This signer already belongs to a different wallet.")
            if exists:
                self._unlock(vault, master, public)
                outcome = "present"
                if name and name != _read_name(vault, public.hex()):
                    _publish(vault, public.hex() + ".name", name.encode("utf-8"), replace=True)
                    outcome = "renamed"
            else:
                if self.owner is not None and len(self._catalog(vault)[0]) >= PERSONAL_SIGNER_LIMIT:
                    raise WalletError(f"A personal wallet holds up to {PERSONAL_SIGNER_LIMIT} signers.")
                nonce = secrets.token_bytes(12)
                record = nonce + AESGCM(master).encrypt(nonce, key.secret, DOMAIN + public + (self.owner or b""))
                # Publish immutable ownership before the discoverable record under the same vault lock.
                if self.owner is not None and owner is None:
                    _publish(vault, public.hex() + ".owner", self.owner)
                # Publish the name first. Readers only discover keys with a complete record.
                sidecar = public.hex() + ".name"
                if name or _exists(vault, sidecar):
                    _publish(vault, sidecar, name.encode("utf-8"), replace=True)
                if not _publish(vault, filename, record):
                    self._unlock(vault, master, public)
                    outcome = "renamed" if name else "present"
        return public.hex(), outcome

    def generate(self, name="", *, revision=None):
        return self._store(PrivateKey(), name, revision)[0]

    def import_secret(self, secret, name="", *, revision=None):
        return self.import_signer(secret, name, revision=revision)[0]

    def import_signer(self, secret, name="", *, revision=None):
        """Return the public key and whether the import added, found, or renamed it."""
        if not isinstance(secret, bytes) or len(secret) != 32:
            raise WalletError("Expected a 32-byte secp256k1 private key.")
        try:
            key = PrivateKey(secret)
        except ValueError:
            raise WalletError("Invalid secp256k1 private key.") from None
        return self._store(key, name, revision)

    def networks(self):
        try:
            with _directory(self.vault) as vault:
                _lock(vault, fcntl.LOCK_SH, bounded=True)
                profiles = _networks(vault, self.owner)
                return owner_network_profiles(profiles) if self.pin_networks else profiles
        except FileNotFoundError:
            profiles = _networks(None)
            return owner_network_profiles(profiles) if self.pin_networks else profiles

    def _faucet_binding(self, key, url):
        owner = self.owner if key.startswith(PERSONAL_PREFIX) else None
        return DOMAIN + b"faucet/" + (owner or b"") + key.encode("ascii") + b"/" + url.encode("ascii")

    def faucet_login(self, key, profile):
        if not profile.faucet_auth:
            return None
        with _directory(self.vault) as vault:
            master = self._master(vault)
            try:
                data = base64.b64decode(profile.faucet_auth, validate=True)
                payload = AESGCM(master).decrypt(data[:12], data[12:], self._faucet_binding(key, profile.faucet_url))
                return basic_login(*json.loads(payload))
            except (InvalidTag, ValueError, TypeError):
                raise WalletError("Could not read the saved faucet login. Set it again in Networks.") from None

    def save_network(self, key, fields, *, revision, faucet_url=_KEEP, faucet_login=_KEEP):
        profile = NetworkProfile.parse(fields)
        with _directory(self.vault, create=True) as vault:
            _lock(vault, fcntl.LOCK_EX, bounded=True)
            profiles = _networks(vault, self.owner)
            if revision != network_revision(profiles):
                raise WalletChanged("Networks changed. Refresh and try again.")
            prefix = PERSONAL_PREFIX if self.owner is not None else "net-"
            if key is None:
                if sum(k.startswith(prefix) for k in profiles) >= 32:
                    raise WalletError("The wallet supports up to 32 saved networks per catalog.")
                key = prefix + secrets.token_hex(12)
            elif profile_id(key) not in profiles or (self.owner is not None and not key.startswith(PERSONAL_PREFIX)):
                raise WalletError("Choose an editable saved network.")
            if self.pin_networks:
                check_personal_connection(profile, {HOST: NetworkProfile.host()})
            elif self.owner is not None:
                check_personal_connection(profile, profiles)
            if any(p.name.casefold() == profile.name.casefold() for k, p in profiles.items() if k != key):
                raise WalletError("A network already uses this name.")
            previous = profiles.get(key)
            url = previous.faucet_url if previous else None
            if faucet_url is not _KEEP:
                url = faucet_url
            if url not in (None, ""):
                url = faucet_endpoint(url, allow_http=profile.chain.casefold().startswith("sfi"))
            sealed = previous.faucet_auth if previous and url == previous.faucet_url else ""
            if faucet_login is None:
                sealed = ""
            elif faucet_login is not _KEEP:
                if not url:
                    raise WalletError("Set a custom faucet URL before adding a login.")
                if not faucet_uses_https(url):
                    raise WalletError("Faucet login requires an HTTPS URL.")
                credentials = basic_login(*faucet_login)
                nonce = secrets.token_bytes(12)
                ciphertext = AESGCM(self._master(vault)).encrypt(
                    nonce, json.dumps(credentials, ensure_ascii=False).encode(), self._faucet_binding(key, url))
                sealed = base64.b64encode(nonce + ciphertext).decode("ascii")
            profile = replace(profile, faucet_url=url, faucet_auth=sealed)
            host = NetworkProfile.host()
            if key == HOST:
                if profile != host:
                    fields = profile.stored_fields()
                    # Name and faucet overrides can follow the live Hive RPC settings.
                    if profile.fields() == (host.fields() | {"name": profile.name}):
                        fields = {k: v for k, v in fields.items() if k in ("name", "faucet_url", "faucet_auth")}
                    _publish(vault, _DEFAULT_NETWORK_FILE, json.dumps(fields).encode("ascii"), replace=True)
                elif _exists(vault, _DEFAULT_NETWORK_FILE):
                    os.unlink(_DEFAULT_NETWORK_FILE, dir_fd=vault)
                    os.fsync(vault)
            else:
                if profile.name.casefold() == host.name.casefold():
                    raise WalletError("The Hive network name is reserved for the wallet default.")
                profiles[key] = profile
                _write_networks(vault, profiles, self.owner)
            return key

    def remove_network(self, key, *, revision, swarm=None, members=None):
        """Remove an unassigned profile.

        A member may pass the swarm they own and its current minds (Hive's full member list, not
        the visibility-filtered one, so a hidden live mind still counts as present). References
        there from minds that left the swarm to the member's own profile are then detached: the
        mind's network is cleared and its signer set to No assignment, so it cannot fall back to
        another signer if it returns. A departed mind holding another owner's signer is left as it
        is. The detach is saved even when another reference keeps the profile, so the owner can
        clear one swarm at a time; the profile is removed once no reference remains.
        """
        key = profile_id(key)
        stale_file = None
        if swarm is not None and self.owner is not None and members is not None:
            stale_file = _assignment_file(swarm)
            members = set(members)
        if self.owner is not None and not key.startswith(PERSONAL_PREFIX):
            raise WalletError("Only the Hive local operator can remove shared networks.")
        if key == HOST:
            raise WalletError("The default network can be edited or restored to the Hive settings.")
        with _directory(self.vault) as vault:
            _lock(vault, fcntl.LOCK_EX, bounded=True)
            profiles = _networks(vault, self.owner)
            if revision != network_revision(profiles) or key not in profiles:
                raise WalletChanged("Networks changed. Refresh and try again.")
            # Read every swarm file before saving anything: an unreadable one refuses with nothing changed.
            swarms = [_read_assignments(vault, filename) for filename in sorted(os.listdir(vault))
                      if re.fullmatch(r"swarm-[0-9a-f]{64}\.json", filename)]
            detached = False
            assigned = False
            for settings in swarms:
                if _assignment_file(settings.swarm) == stale_file:
                    stale = [m for m, n in settings.mind_networks.items() if n == key and m not in members
                             and (settings.minds.get(m) in (None, NO_ASSIGNMENT)
                                  or _key_owner(vault, settings.minds[m]) == self.owner)]
                    for mind in stale:
                        del settings.mind_networks[mind]
                        settings.minds[mind] = NO_ASSIGNMENT
                    if stale:
                        _write_assignments(vault, settings)
                        detached = True
                if key == settings.network or key in settings.mind_networks.values():
                    assigned = True
            if assigned:
                if detached:
                    raise WalletPartlyChanged("Minds that left this swarm no longer use this network, but it is still "
                                      "assigned. Clear its other assignments before removing it.")
                raise WalletError("This network is assigned. Clear its assignments before removing it.")
            del profiles[key]
            _write_networks(vault, profiles, self.owner)

    def assignments(self, swarm):
        """Public signer preferences for one swarm. An older wallet starts with none."""
        _scope_id(swarm)
        try:
            with _directory(self.vault) as vault:
                _lock(vault, fcntl.LOCK_SH, bounded=True)
                settings = _assignments(vault, swarm)
                settings.delegated = _read_pointer(vault, swarm)
                return settings
        except FileNotFoundError:
            return SwarmSigners(swarm, None, {})

    # ---- owner mode: a person's own wallet assigns its signers to the person's own minds ----------------------

    def delegations(self):
        """This person wallet's mind assignments, the fees charged to them, and the record's revision."""
        try:
            with _directory(self.vault) as vault:
                _lock(vault, fcntl.LOCK_SH, bounded=True)
                record = _read_delegations(vault)
                return record, _read_spend(vault), wallet_revision(record)
        except FileNotFoundError:
            return {}, {}, wallet_revision({})

    def delegate(self, swarm, mind, public, *, revision, shared, network=None, fee_cap=None, catalog_revision=None,
                 networks_revision=None):
        """Assign one of this wallet's signers to the owner's mind in the swarm it is in (public None removes it),
        with a fee allowance in the chain's smallest unit. The caller has checked that the mind is the owner's.
        Saving resets the fees counted for that mind. `shared` is the shared wallet that keeps public pointers."""
        if self.owner is not None or shared.owner is not None or shared.vault == self.vault:
            raise WalletError("Mind assignments are kept in a person's own wallet.")
        _scope_id(swarm)
        _scope_id(mind)
        if public is not None:
            public = _public_bytes(public).hex()
            if type(fee_cap) is not int or not 0 < fee_cap <= FEE_CAP_MAX:
                raise WalletError("Set a fee allowance for this mind.")
            if network is not None:
                network = profile_id(network)
        try:
            previous = self._delegate(swarm, mind, public, revision, network, fee_cap, catalog_revision,
                                      networks_revision)
        except FileNotFoundError:
            raise WalletError("Add a signer before assigning one to a mind.") from None
        # Outside the person lock (signing reads shared then person): public pointers for app reads only.
        for s in previous:
            if s != swarm or public is None:
                shared._point(s, mind, None)
        if public is not None:
            shared._point(swarm, mind, public)

    def _delegate(self, swarm, mind, public, revision, network, fee_cap, catalog_revision, networks_revision):
        with _directory(self.vault) as vault:
            _lock(vault, fcntl.LOCK_EX, bounded=True)
            record = _read_delegations(vault)
            if revision != wallet_revision(record):
                raise WalletChanged("Your mind assignments changed. Refresh and try again.")
            if catalog_revision is not None and self._catalog(vault)[2] != catalog_revision:
                raise WalletChanged("The signer list changed. Refresh and try again.")
            if public is not None:
                if not _exists(vault, public + ".owk") or _key_owner(vault, public) is not None:
                    raise WalletError("The selected signer is absent from the wallet.")
                profiles = _networks(vault, None)
                if networks_revision is not None and networks_revision != network_revision(profiles):
                    raise WalletChanged("Networks changed. Refresh and try again.")
                if network is not None:
                    resolve_network(owner_network_profiles(profiles) if self.pin_networks else profiles, network)
            # A mind is in one swarm: its assignment follows it, and only one entry ever names it.
            previous = sorted(s for s, minds in record.items() if mind in minds)
            for s in previous:
                del record[s][mind]
            if public is not None:
                record.setdefault(swarm, {})[mind] = {"signer": public, "network": network, "fee_cap": fee_cap,
                                                      "generation": secrets.token_hex(16)}
            record = {s: minds for s, minds in record.items() if minds}
            spend = _read_spend(vault)
            for s in spend:
                spend[s].pop(mind, None)
            spend = {s: minds for s, minds in spend.items() if minds}
            _write_record(vault, _DELEGATIONS, {"swarms": record})
            _write_record(vault, _DELEGATION_SPEND, spend)
        return previous

    def _point(self, swarm, mind, public):
        with _directory(self.vault, create=True) as vault:
            _lock(vault, fcntl.LOCK_EX, bounded=True)
            minds = _read_pointer(vault, swarm)
            if public is None:
                if minds.pop(mind, None) is None:
                    return
            else:
                minds[mind] = public
            if minds:
                _write_record(vault, _pointer_file(swarm), {"swarm": swarm, "minds": minds})
            elif _exists(vault, _pointer_file(swarm)):
                os.unlink(_pointer_file(swarm), dir_fd=vault)
                os.fsync(vault)

    def _person_grant(self, ctx, swarm, mind):
        """The assignment the acting swarm's owner made, in their own wallet, for exactly this mind, or None."""
        if self.owner is not None:
            return None
        row = getattr(ctx, "swarm", None)
        owner = row.get("owner") if isinstance(row, dict) else None
        if (not isinstance(owner, str) or not _PERSON.fullmatch(owner) or owner == "user:operator"
                or row.get("id") != swarm):
            return None
        person = Wallet.for_person(owner, base=self)
        try:
            with _directory(person.vault) as vault:
                _lock(vault, fcntl.LOCK_SH, bounded=True)
                entry = _read_delegations(vault).get(swarm, {}).get(mind)
                if entry is None:
                    return None
                if not _exists(vault, entry["signer"] + ".owk") or _key_owner(vault, entry["signer"]) is not None:
                    raise WalletError("The signer assigned to this mind is no longer in its owner's wallet.")
                profile = _effective_network(vault, entry)
        except FileNotFoundError:
            return None
        return _Grant(person, swarm, mind, entry["signer"], profile, entry["fee_cap"], entry["generation"],
                      _network_binding(entry["network"], profile))

    def assign(self, swarm, mind, public, *, revision, catalog_revision=None, network=_KEEP, networks_revision=None):
        """Store a public key, NO_ASSIGNMENT to disable signing, or None to inherit."""
        if self.owner is not None and (mind is None or public is None):
            raise WalletError("Choose a mind and a personal signer or No assignment.")
        _scope_id(swarm)
        if mind is not None:
            _scope_id(mind)
        if public is not None:
            public = _signer_choice(public)
        with _directory(self.vault, create=public == NO_ASSIGNMENT or network is not _KEEP) as vault:
            _lock(vault, fcntl.LOCK_EX, bounded=True)
            settings = _assignments(vault, swarm)
            if catalog_revision is not None and self._catalog(vault)[2] != catalog_revision:
                raise WalletChanged("The signer list changed. Refresh and try again.")
            if revision != settings.revision:
                raise WalletChanged("Wallet assignments changed. Refresh and try again.")
            if public not in (None, NO_ASSIGNMENT) and (not _exists(vault, public + ".owk")
                                                       or _key_owner(vault, public) != self.owner):
                raise WalletError("The selected signer is absent from the wallet.")
            # No assignment never signs, so it never needs a working connection: a retired or
            # previous owner's network must not keep the owner from disabling signing.
            if network is _KEEP:
                previous = settings.mind_networks.get(mind, settings.network)
                if public != NO_ASSIGNMENT and previous and previous.startswith(PERSONAL_PREFIX):
                    resolve_network(_networks(vault, self.owner), previous)
            else:
                profiles = _networks(vault, self.owner)
                if networks_revision is not None and networks_revision != network_revision(profiles):
                    raise WalletChanged("Networks changed. Refresh and try again.")
                if network is not None and public == NO_ASSIGNMENT:
                    if profile_id(network) not in profiles:
                        raise WalletError("Choose a saved network.")
                elif network is not None:
                    resolve_network(profiles, network)
                if mind is None:
                    settings.network = network
                elif network is None:
                    settings.mind_networks.pop(mind, None)
                else:
                    settings.mind_networks[mind] = network
            if mind is None:
                settings.default = public
            elif public is None:
                settings.minds.pop(mind, None)
            else:
                settings.minds[mind] = public
            _write_assignments(vault, settings)

    def selection_for_context(self, ctx):
        """Resolve only the actor and swarm supplied by Hive for this host-side action."""
        return self._selection(ctx)[:2]

    def selection_with_grant(self, ctx):
        """(signer, network profile, owner grant or None) for this host-side action: the owner-made assignment's grant
        carries its signer, fee allowance and generation, checked again under the vault lock when the deploy is signed."""
        return self._selection(ctx)

    def _selection(self, ctx):
        swarm = _scope_id(getattr(ctx, "swarm_id", None))
        actor = getattr(ctx, "actor", None) or {}
        if getattr(ctx, "read_only", False) or actor.get("swarm_id") != swarm:
            raise WalletError("Signing requires a Hive action in the actor's current swarm.")
        if actor.get("kind") == "mind" and actor.get("route") == "agent":
            mind = _scope_id(actor.get("id"))
        elif actor.get("kind") == "person" and actor.get("route") == "operator":
            mind = None
        else:
            raise WalletError("Signing requires an authenticated Hive actor.")
        # Owner mode first, outside the shared lock: only the acting swarm owner's own wallet, only this mind's entry.
        grant = self._person_grant(ctx, swarm, mind) if mind else None
        try:
            with _directory(self.vault) as vault:
                _lock(vault, fcntl.LOCK_SH, bounded=True)
                settings = _assignments(vault, swarm)
                if grant is not None:
                    if mind in settings.minds:
                        raise WalletError("This mind has two wallet assignments. Clear one of them.")
                    return grant.public, grant.profile, grant
                if mind and mind not in settings.minds and _read_pointer(vault, swarm).get(mind):
                    raise WalletError("The signer assigned to this mind can sign only in a swarm its owner owns.")
                signer = settings.selected(mind)
                owner = _key_owner(vault, signer) if signer else None
                if owner is not None:
                    swarm_owner = (getattr(ctx, "swarm", None) or {}).get("owner")
                    if not mind or not isinstance(swarm_owner, str) or _principal_tag(swarm_owner) != owner:
                        raise WalletError("The personal signer is no longer authorized for this mind's swarm.")
                network = settings.mind_networks.get(mind, settings.network)
                if network is None:
                    return signer, _saved_default_network(vault, connection_only=True), None
                return signer, resolve_network(_networks(vault, owner if network.startswith(PERSONAL_PREFIX) else None), network), None
        except FileNotFoundError:
            if grant is not None:
                return grant.public, grant.profile, grant
            return None, None, None

    def signer_for_context(self, ctx):
        return self.selection_for_context(ctx)[0]

    def sign_digest(self, public_key, digest):
        """Host-only DER signature over an already hashed F1R3node deploy."""
        if not isinstance(digest, bytes) or len(digest) != 32:
            raise WalletError("Expected a 32-byte deploy digest.")
        public = _public_bytes(public_key)
        grant = _signing_grant.get()
        if (grant is not None and self.owner is None and grant.public == public.hex()
                and grant.wallet.vault != self.vault):
            # Owner mode: the signer resolved for this action lives in its owner's own wallet.
            return grant.wallet.sign_digest(public.hex(), digest)
        with _directory(self.vault) as vault:
            owner = _key_owner(vault, public.hex())
            if owner != self.owner and (self.owner is not None or _assigned_signer.get() != public.hex()):
                raise WalletError("The selected signer is unavailable for this action.")
            key = self._unlock(vault, self._master(vault), public)
        return key.sign(digest, hasher=None)
