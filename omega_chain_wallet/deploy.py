"""Signer selection for policy-checked Hive actions using the chain-tools deployer."""

from . import Wallet, WalletError, _signing_assignment


def prepare_deploy(ctx, writer, term, *, fallback=None, required=None, owner_only=False):
    """Prepare a signed deploy from a trusted ProgramContext. Submission belongs to the caller.

    A required signer identifies a contract with an on-chain signer restriction.
    Inheritance can use the caller's existing wallet or host file configuration.
    An effective No assignment setting raises WalletError before the writer is called.
    """
    assigned, profile = Wallet.from_env().selection_for_context(ctx)
    if profile is not None:
        # The caller owns this writer and may have already resolved a contract URI on it.
        bound = (getattr(writer, "network", None), getattr(writer, "shard", None),
                 getattr(getattr(writer, "observer", None), "observer", None), getattr(writer, "base", None))
        if bound != (profile.chain, profile.shard, profile.observer, profile.validator):
            raise WalletError("The assigned network differs from this app's configured network. Check the swarm or mind assignment.")
    return _prepare(assigned, writer, term, fallback, required, owner_only)


def prepare_assigned_deploy(ctx, term, *, fallback=None, required=None, owner_only=False):
    """For network-independent terms, return the resolved writer and its signed deploy together."""
    from omega_chain_deploy import Deployer

    assigned, profile = Wallet.from_env().selection_for_context(ctx)
    if profile is None:
        writer = Deployer()
    else:
        writer = Deployer(network=profile.chain, shard=profile.shard,
                          observer_url=profile.observer, deploy_url=profile.validator)
    return writer, _prepare(assigned, writer, term, fallback, required, owner_only)


def _prepare(assigned, writer, term, fallback, required, owner_only):
    if assigned and owner_only and not required:
        raise WalletError("The installing signer must be identified before using an assigned wallet for this contract.")
    signer = assigned or fallback
    if required and signer and signer.lower() != required.lower():
        raise WalletError("The assigned wallet differs from the signer required by this contract.")
    with _signing_assignment(assigned):
        signed = writer.prepare(term, wallet_public_key=signer) if signer else writer.prepare(term)
    if required and signed["deployer"].lower() != required.lower():
        raise WalletError("The host signer differs from the signer required by this contract.")
    return signed
