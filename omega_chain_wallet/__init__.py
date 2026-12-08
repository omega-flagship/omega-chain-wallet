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
from .networks import HOST, PERSONAL_PREFIX, NetworkProfile, check_personal_connection, profile_id, resolve_network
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

    @property
    def revision(self):
        values = [self.swarm, self.default, sorted(self.minds.items())]
        if self.network or self.mind_networks:
            values.extend([self.network, sorted(self.mind_networks.items())])
        return wallet_revision(values)

    def selected(self, mind=None):
        """Return a signing key or None for the app fallback. An explicit opt-out refuses signing."""
        choice = self.minds.get(mind, self.default)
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
def _signing_assignment(public):
    token = _assigned_signer.set(public)
    try:
        yield
    finally:
        _assigned_signer.reset(token)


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
    def __init__(self, vault, config, *, principal=None):
        self.owner = _principal_tag(principal) if principal is not None else None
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
                return _networks(vault, self.owner)
        except FileNotFoundError:
            return _networks(None)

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
            if self.owner is not None:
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
                return _assignments(vault, swarm)
        except FileNotFoundError:
            return SwarmSigners(swarm, None, {})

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
        try:
            with _directory(self.vault) as vault:
                _lock(vault, fcntl.LOCK_SH, bounded=True)
                settings = _assignments(vault, swarm)
                signer = settings.selected(mind)
                owner = _key_owner(vault, signer) if signer else None
                if owner is not None:
                    swarm_owner = (getattr(ctx, "swarm", None) or {}).get("owner")
                    if not mind or not isinstance(swarm_owner, str) or _principal_tag(swarm_owner) != owner:
                        raise WalletError("The personal signer is no longer authorized for this mind's swarm.")
                network = settings.mind_networks.get(mind, settings.network)
                if network is None:
                    return signer, _saved_default_network(vault, connection_only=True)
                return signer, resolve_network(_networks(vault, owner if network.startswith(PERSONAL_PREFIX) else None), network)
        except FileNotFoundError:
            return None, None

    def signer_for_context(self, ctx):
        return self.selection_for_context(ctx)[0]

    def sign_digest(self, public_key, digest):
        """Host-only DER signature over an already hashed F1R3node deploy."""
        if not isinstance(digest, bytes) or len(digest) != 32:
            raise WalletError("Expected a 32-byte deploy digest.")
        public = _public_bytes(public_key)
        with _directory(self.vault) as vault:
            owner = _key_owner(vault, public.hex())
            if owner != self.owner and (self.owner is not None or _assigned_signer.get() != public.hex()):
                raise WalletError("The selected signer is unavailable for this action.")
            key = self._unlock(vault, self._master(vault), public)
        return key.sign(digest, hasher=None)
