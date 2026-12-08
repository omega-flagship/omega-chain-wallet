"""Signer selection for policy-checked Hive actions using the chain-tools deployer."""

from . import Wallet, WalletError, _signing_assignment
from .networks import resolve_network


def _select(wallet, ctx):
    """(signer, profile, owner grant): a wallet without owner mode (an older or stand-in wallet) has no grant to give."""
    if hasattr(wallet, "selection_with_grant"):
        return wallet.selection_with_grant(ctx)
    return (*wallet.selection_for_context(ctx), None)


def _matches_writer(profile, writer):
    matches = (getattr(writer, "network", None), getattr(writer, "shard", None),
               getattr(getattr(writer, "observer", None), "observer", None), getattr(writer, "base", None)) == (
                   profile.chain, profile.shard, profile.observer, profile.validator)
    return matches and (not profile.pin_endpoints or getattr(writer, "pinned_wallet_profile", False))


def prepare_deploy(ctx, writer, term, *, fallback=None, required=None, owner_only=False):
    """Prepare a signed deploy from a trusted ProgramContext. Submission belongs to the caller.

    A required signer identifies a contract with an on-chain signer restriction.
    Inheritance can use the caller's existing wallet or host file configuration.
    An effective No assignment setting raises WalletError before the writer is called.
    """
    assigned, profile, grant = _select(Wallet.from_env(), ctx)
    if profile is not None and not _matches_writer(profile, writer):
        raise WalletError("The assigned network differs from this app's configured network. Check the swarm or mind assignment.")
    return _prepare(assigned, writer, term, fallback, required, owner_only, grant)


def prepare_operator_deploy(ctx, writer, term, *, network, fallback=None, required=None, owner_only=False):
    """Prepare a local operator's confirmed deployment on an explicitly selected saved network."""
    actor = getattr(ctx, "actor", None) or {}
    if (actor.get("kind") != "person" or actor.get("route") != "operator"
            or actor.get("local_operator") is not True):
        raise WalletError("Only the local Hive operator can select a deployment network.")
    wallet = Wallet.from_env()
    # Keep swarm membership, signer ownership and explicit signing opt-outs in force.
    assigned, _ = wallet.selection_for_context(ctx)
    profile = resolve_network(wallet.networks(), network)
    if not _matches_writer(profile, writer):
        raise WalletError("The selected wallet network changed. Refresh before confirming deployment.")
    return _prepare(assigned, writer, term, fallback, required, owner_only)


def prepare_assigned_deploy(ctx, term, *, fallback=None, required=None, owner_only=False):
    """For network-independent terms, return the resolved writer and its signed deploy together."""
    from omega_chain_deploy import Deployer

    assigned, profile, grant = _select(Wallet.from_env(), ctx)
    if profile is None:
        writer = Deployer()
    else:
        writer = Deployer(wallet_profile=profile)
        if profile.pin_endpoints and getattr(writer, "pinned_wallet_profile", False) is not True:
            raise WalletError("Personal network deploys require DNS-pinned chain-tools support.")
    return writer, _prepare(assigned, writer, term, fallback, required, owner_only, grant)


def _prepare(assigned, writer, term, fallback, required, owner_only, grant=None):
    if assigned and owner_only and not required:
        raise WalletError("The installing signer must be identified before using an assigned wallet for this contract.")
    signer = assigned or fallback
    if required and signer and signer.lower() != required.lower():
        raise WalletError("The assigned wallet differs from the signer required by this contract.")
    if grant is not None:
        # An owner-made assignment: its owner's signer only, within the fee allowance they set.
        if signer != grant.public:
            raise WalletError("The signer differs from this mind's wallet assignment.")
        grant.check_allowance()
    with _signing_assignment(assigned, grant):
        signed = writer.prepare(term, wallet_public_key=signer) if signer else writer.prepare(term)
    if required and signed["deployer"].lower() != required.lower():
        raise WalletError("The host signer differs from the signer required by this contract.")
    if grant is not None:
        grant.charge(signed)   # over the allowance: refused, and the signed deploy is never returned
    return signed
