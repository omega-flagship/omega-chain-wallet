import base64
import os
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from coincurve import PrivateKey, PublicKey
from cryptography.hazmat.primitives import serialization
from app import program
from omega_chain_wallet import NO_ASSIGNMENT, PERSONAL_SIGNER_LIMIT, Wallet, WalletError, network_revision
from omega_chain_wallet.deploy import prepare_deploy
from omega_chain_wallet.networks import NetworkProfile, PUBLIC_RPC


def person(principal, owner="user:alice"):
    identity = {"kind": "person", "role": "member", "route": "operator", "local_operator": False,
                "principal": principal, "swarm_id": "alpha"}
    return SimpleNamespace(viewer=identity, actor=identity.copy(), swarm_id="alpha",
                           swarm={"owner": owner, "name": "Trading", "member_ids": ["trader"]},
                           agents=lambda: [{"id": "trader", "name": "Trader"}])


def depart(ctx):
    """The mind left the swarm: Hive's member list and the visible list both lose it."""
    ctx.swarm["member_ids"] = []
    ctx.agents = lambda: []


def in_swarm(ctx, swarm):
    for identity in (ctx.viewer, ctx.actor):
        identity["swarm_id"] = swarm
    ctx.swarm_id = swarm
    return ctx


def graph(ctx):
    return program.view(ctx, "page-1", "unfold")


def act(ctx, action, items=(), **params):
    return program.act(ctx, action, list(items), {"base_revision": graph(ctx)["revision"], **params})


class PersonalWalletTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        env = patch.dict(os.environ, {"OMEGA_CHAIN_WALLET_DIR": temp.name + "/keys",
                                      "OMEGA_CHAIN_WALLET_CONFIG_DIR": temp.name + "/config"})
        env.start()
        self.addCleanup(env.stop)
        self.host = Wallet.from_env()
        self.host.initialize()
        self.host_key = self.host.generate("Treasury")
        self.alice = person("user:alice")
        self.bob = person("user:bob")
        self.key = act(self.alice, "generate", name="Trader")["detail"]["public_key"]

    def test_scoped_catalog_import_rename_and_host_compatibility(self):
        a, b = graph(self.alice), graph(self.bob)
        self.assertEqual([(i["public_key"], i["name"]) for i in a["items"][1:]], [(self.key, "Trader")])
        self.assertEqual(b["items"][0]["count"], 0)
        self.assertNotEqual(a["revision"], b["revision"])
        self.assertEqual(act(self.alice, "rename", [self.key], name="My signer")["status"], "done")
        self.assertEqual(act(self.bob, "rename", [self.key], name="Other")["status"], "refused")
        self.assertEqual(act(self.alice, "rename", [self.host_key], name="Other")["status"], "refused")
        self.assertEqual(self.host.entries(), [(self.host_key, "Treasury")])
        private = PrivateKey()
        recipient = serialization.load_der_public_key(base64.b64decode(a["items"][0]["import_recipient"]))
        envelope = base64.b64encode(recipient.encrypt(private.secret, program._OAEP)).decode()
        imported = act(self.alice, "import", name="Savings", envelope=envelope)
        self.assertEqual(imported["detail"]["public_key"], private.public_key.format(False).hex())
        self.assertEqual(act(self.bob, "import", name="Other", envelope=envelope)["status"], "refused")
        self.assertEqual(Wallet.from_env(principal="user:alice").entries(),
                         sorted([(self.key, "My signer"), (private.public_key.format(False).hex(), "Savings")]))
        self.assertEqual(Wallet.from_env(principal="user:bob").public_keys(), [])

    def test_personal_signers_are_capped_per_owner_on_generate_and_import(self):
        own = Wallet.from_env(principal="user:alice")
        held = PrivateKey()
        own.import_signer(held.secret, "Held")
        for _ in range(PERSONAL_SIGNER_LIMIT - 2):
            own.generate()
        self.assertEqual(len(own.public_keys()), PERSONAL_SIGNER_LIMIT)
        refused = act(self.alice, "generate", name="One too many")
        self.assertEqual(refused["status"], "refused")
        self.assertIn(str(PERSONAL_SIGNER_LIMIT), refused["message"])
        recipient = serialization.load_der_public_key(
            base64.b64decode(graph(self.alice)["items"][0]["import_recipient"]))
        def envelope(secret):
            return base64.b64encode(recipient.encrypt(secret, program._OAEP)).decode()
        self.assertEqual(act(self.alice, "import", envelope=envelope(PrivateKey().secret))["status"], "refused")
        self.assertEqual(len(own.public_keys()), PERSONAL_SIGNER_LIMIT)
        # Re-importing a signer the owner already holds adds nothing and stays allowed.
        again = act(self.alice, "import", name="Held again", envelope=envelope(held.secret))
        self.assertEqual((again["status"], again["detail"]["import_outcome"]), ("done", "renamed"))
        self.assertEqual(act(self.bob, "generate")["status"], "done")
        self.assertTrue(self.host.generate("Operator"))

    def test_assignment_requires_own_swarm_visible_mind_and_own_signer(self):
        self.assertNotIn("assignments", graph(self.bob)["items"][0])
        self.assertNotIn("host_network", graph(self.alice)["items"][0])
        self.assertFalse(graph(self.alice)["items"][0]["assignments"]["can_edit_default"])
        for request in ({"mind": "", "signer": self.key}, {"mind": "hidden", "signer": self.key},
                        {"mind": "trader", "signer": self.host_key}, {"mind": "trader", "signer": ""}):
            self.assertEqual(act(self.alice, "assign", network="host", **request)["status"], "refused")
        self.assertEqual(act(self.bob, "assign", mind="trader", signer=NO_ASSIGNMENT)["status"], "refused")
        for action in ("save-network", "remove-network"):
            self.assertEqual(act(self.alice, action, profile="host")["status"], "refused")
        self.assertEqual(self.host.assignments("alpha").minds, {})
        self.assertEqual(act(self.alice, "assign", mind="trader", signer=self.key, network="host")["status"], "done")
        saved = Wallet.from_env().assignments("alpha")
        self.assertEqual((saved.minds["trader"], saved.mind_networks["trader"]), (self.key, "host"))
        self.assertEqual(act(self.alice, "assign", mind="trader", signer=NO_ASSIGNMENT)["status"], "done")
        self.assertEqual(self.host.assignments("alpha").minds["trader"], NO_ASSIGNMENT)

    def test_assigned_mind_can_sign_until_swarm_ownership_changes(self):
        ctx = SimpleNamespace(swarm_id="alpha", swarm=self.alice.swarm,
                              actor={"kind": "mind", "id": "trader", "route": "agent", "swarm_id": "alpha"})
        digest = bytes(range(32))

        def prepare(term, *, wallet_public_key):
            signature = Wallet.from_env().sign_digest(wallet_public_key, digest)
            self.assertTrue(PublicKey(bytes.fromhex(wallet_public_key)).verify(signature, digest, hasher=None))
            return {"deployer": wallet_public_key}
        writer = SimpleNamespace(prepare=prepare)
        self.assertEqual(act(self.alice, "assign", mind="trader", signer=self.key)["status"], "done")
        self.assertEqual(prepare_deploy(ctx, writer, "Nil")["deployer"], self.key)
        with self.assertRaises(WalletError):
            self.host.sign_digest(self.key, digest)
        ctx.actor["id"] = "other"
        with self.assertRaises(WalletError):
            prepare_deploy(ctx, writer, "Nil", fallback=self.key)
        ctx.actor["id"] = "trader"
        ctx.swarm = {"owner": "user:bob"}
        with self.assertRaises(WalletError):
            prepare_deploy(ctx, writer, "Nil")
        self.assertTrue(self.host.sign_digest(self.host_key, digest))

    def test_personal_network_lifecycle_and_account_isolation(self):
        fields = dict(name="Research", chain="ASItestnet", shard="testnet",
                      observer=PUBLIC_RPC, validator=PUBLIC_RPC + "/validator")
        key = act(self.alice, "save-network", **fields)["detail"]["profile"]
        own = Wallet.from_env(principal="user:alice")
        self.assertEqual(own.networks()[key], NetworkProfile.parse(fields))
        self.assertNotIn(key, self.host.networks())
        self.assertNotIn(key, Wallet.from_env(principal="user:bob").networks())
        visible = {p["id"]: p for p in graph(self.alice)["items"][0]["networks"]}
        self.assertTrue(visible[key]["editable"])
        self.assertEqual(visible[key]["observer"], PUBLIC_RPC)
        self.assertFalse(visible["host"]["editable"])
        self.assertNotIn("observer", visible["host"])
        bob_key = act(self.bob, "save-network", **fields)["detail"]["profile"]
        self.assertNotEqual(bob_key, key)
        self.assertEqual(act(self.bob, "save-network", profile=key, **fields)["status"], "refused")
        self.assertNotEqual(act(self.bob, "remove-network", profile=key)["status"], "done")
        self.assertEqual(act(self.alice, "save-network", profile="host", **fields)["status"], "refused")
        self.assertEqual(act(self.alice, "assign", mind="trader", signer=self.key, network=bob_key)["status"], "refused")
        stale = graph(self.alice)["revision"]
        renamed = fields | {"name": "Trading"}
        self.assertEqual(act(self.alice, "save-network", profile=key, **renamed)["status"], "done")
        self.assertEqual(program.act(self.alice, "save-network", [], fields | {
            "profile": key, "base_revision": stale})["status"], "stale")
        self.assertEqual(act(self.alice, "assign", mind="trader", signer=self.key, network=key)["status"], "done")
        ctx = SimpleNamespace(swarm_id="alpha", swarm=self.alice.swarm,
                              actor={"kind": "mind", "id": "trader", "route": "agent", "swarm_id": "alpha"})
        self.assertEqual(Wallet.from_env().selection_for_context(ctx), (self.key, NetworkProfile.parse(renamed)))
        self.assertEqual(act(self.alice, "remove-network", profile=key)["status"], "refused")
        self.assertEqual(act(self.alice, "assign", mind="trader", signer=self.key, network="")["status"], "done")
        self.assertEqual(act(self.alice, "remove-network", profile=key)["status"], "done")
        self.assertNotIn(key, own.networks())
        self.assertIn(bob_key, Wallet.from_env(principal="user:bob").networks())

    def test_owner_can_remove_a_profile_still_named_by_a_removed_mind(self):
        fields = dict(name="Research", chain="ASItestnet", shard="testnet",
                      observer=PUBLIC_RPC, validator=PUBLIC_RPC + "/validator")
        key = act(self.alice, "save-network", **fields)["detail"]["profile"]
        self.assertEqual(act(self.alice, "assign", mind="trader", signer=self.key, network=key)["status"], "done")
        # A live assignment still blocks removal.
        self.assertEqual(act(self.alice, "remove-network", profile=key)["status"], "refused")
        # A swarm member who does not own the swarm cannot detach anything.
        stranger = person("user:alice", owner="user:bob")
        depart(stranger)
        self.assertEqual(act(stranger, "remove-network", profile=key)["status"], "refused")
        depart(self.alice)
        self.assertEqual(act(self.alice, "remove-network", profile=key)["status"], "done")
        self.assertNotIn(key, Wallet.from_env(principal="user:alice").networks())
        saved = self.host.assignments("alpha")
        self.assertEqual((saved.minds, saved.mind_networks), ({"trader": NO_ASSIGNMENT}, {}))
        ctx = SimpleNamespace(swarm_id="alpha", swarm=self.alice.swarm,
                              actor={"kind": "mind", "id": "trader", "route": "agent", "swarm_id": "alpha"})
        with self.assertRaisesRegex(WalletError, "No assignment"):
            self.host.selection_for_context(ctx)  # A returning mind does not fall back to another signer.

    def test_stale_reference_in_another_swarm_still_blocks_removal(self):
        fields = dict(name="Research", chain="ASItestnet", shard="testnet",
                      observer=PUBLIC_RPC, validator=PUBLIC_RPC + "/validator")
        key = act(self.alice, "save-network", **fields)["detail"]["profile"]
        beta = in_swarm(person("user:alice"), "beta")
        self.assertEqual(act(beta, "assign", mind="trader", signer=self.key, network=key)["status"], "done")
        depart(self.alice)
        self.assertEqual(act(self.alice, "remove-network", profile=key)["status"], "refused")
        self.assertEqual(self.host.assignments("beta").mind_networks, {"trader": key})
        depart(beta)
        self.assertEqual(act(beta, "remove-network", profile=key)["status"], "done")

    def test_owner_clears_stale_references_one_swarm_at_a_time(self):
        fields = dict(name="Research", chain="ASItestnet", shard="testnet",
                      observer=PUBLIC_RPC, validator=PUBLIC_RPC + "/validator")
        key = act(self.alice, "save-network", **fields)["detail"]["profile"]
        beta = in_swarm(person("user:alice"), "beta")
        for ctx in (self.alice, beta):
            self.assertEqual(act(ctx, "assign", mind="trader", signer=self.key, network=key)["status"], "done")
            depart(ctx)  # A stale reference in both swarms before any cleanup.
        self.alice.swarm["member_ids"] = ["scout"]  # Another mind stays in alpha.
        self.alice.agents = lambda: [{"id": "scout", "name": "Scout"}]
        before = graph(self.alice)["revision"]
        result = act(self.alice, "remove-network", profile=key)
        self.assertEqual(result["status"], "refused")
        self.assertIn("still assigned", result["message"])
        # The detach was saved, so the page the owner holds is outdated: the refusal asks the UI to reload.
        self.assertEqual(result["detail"], {"refresh": True})
        scout = {"base_revision": before, "mind": "scout", "signer": self.key}
        self.assertEqual(program.act(self.alice, "assign", [], scout)["status"], "stale")
        self.assertEqual(act(self.alice, "assign", mind="scout", signer=self.key)["status"], "done")  # After a reload.
        alpha = self.host.assignments("alpha")
        self.assertEqual((alpha.minds, alpha.mind_networks), ({"trader": NO_ASSIGNMENT, "scout": self.key}, {}))
        self.assertEqual(self.host.assignments("beta").mind_networks, {"trader": key})
        self.assertIn(key, Wallet.from_env(principal="user:alice").networks())  # Kept while beta names it.
        self.assertEqual(act(beta, "remove-network", profile=key)["status"], "done")
        self.assertNotIn(key, Wallet.from_env(principal="user:alice").networks())
        for swarm in ("alpha", "beta"):
            saved = self.host.assignments(swarm)
            self.assertEqual((saved.minds.get("trader"), saved.mind_networks), (NO_ASSIGNMENT, {}))

    def test_unreadable_swarm_file_saves_no_detach(self):
        import omega_chain_wallet as wallet_module
        fields = dict(name="Research", chain="ASItestnet", shard="testnet",
                      observer=PUBLIC_RPC, validator=PUBLIC_RPC + "/validator")
        key = act(self.alice, "save-network", **fields)["detail"]["profile"]
        self.assertEqual(act(self.alice, "assign", mind="trader", signer=self.key, network=key)["status"], "done")
        depart(self.alice)
        keys = os.environ["OMEGA_CHAIN_WALLET_DIR"]
        alpha, broken = wallet_module._assignment_file("alpha"), wallet_module._assignment_file("beta")
        descriptor = os.open(os.path.join(keys, broken), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(b"{not json")
        listdir = os.listdir
        # The open swarm's file is read first, so a detach would already be in hand when the broken file is reached.
        first = lambda path: sorted(listdir(path), key=lambda name: (name != alpha, name))
        with patch.object(wallet_module.os, "listdir", first):
            result = act(self.alice, "remove-network", profile=key)
        self.assertEqual(result["status"], "refused")
        self.assertNotIn("detail", result)  # Nothing was saved, so the page stays current.
        saved = self.host.assignments("alpha")
        self.assertEqual((saved.minds, saved.mind_networks), ({"trader": self.key}, {"trader": key}))
        self.assertIn(key, Wallet.from_env(principal="user:alice").networks())

    def test_departed_foreign_signer_is_left_as_is(self):
        import omega_chain_wallet as wallet_module
        fields = dict(name="Research", chain="ASItestnet", shard="testnet",
                      observer=PUBLIC_RPC, validator=PUBLIC_RPC + "/validator")
        key = act(self.alice, "save-network", **fields)["detail"]["profile"]
        bob_key = act(self.bob, "generate", name="Scout")["detail"]["public_key"]
        # The app refuses bob's signer on alice's network, so only an old or hand-edited file holds both.
        with wallet_module._directory(self.host.vault) as vault:
            wallet_module._write_assignments(vault, wallet_module.SwarmSigners(
                "alpha", None, {"trader": self.key, "scout": bob_key}, None, {"trader": key, "scout": key}))
        depart(self.alice)
        result = act(self.alice, "remove-network", profile=key)
        self.assertEqual(result["status"], "refused")
        self.assertEqual(result["detail"], {"refresh": True})  # Alice's own detach was saved.
        saved = self.host.assignments("alpha")
        self.assertEqual((saved.minds, saved.mind_networks), ({"trader": NO_ASSIGNMENT, "scout": bob_key}, {"scout": key}))
        self.assertIn(key, Wallet.from_env(principal="user:alice").networks())
        result = act(self.alice, "remove-network", profile=key)
        self.assertEqual(result["status"], "refused")
        self.assertNotIn("detail", result)  # Bob's signer is not alice's to detach: nothing more is saved.

    def test_hidden_live_mind_still_blocks_removal(self):
        fields = dict(name="Research", chain="ASItestnet", shard="testnet",
                      observer=PUBLIC_RPC, validator=PUBLIC_RPC + "/validator")
        key = act(self.alice, "save-network", **fields)["detail"]["profile"]
        self.assertEqual(act(self.alice, "assign", mind="trader", signer=self.key, network=key)["status"], "done")
        self.alice.agents = lambda: []  # Hidden from the owner, still a member of the swarm.
        result = act(self.alice, "remove-network", profile=key)
        self.assertEqual(result["status"], "refused")
        self.assertNotIn("detail", result)  # Nothing was saved, so the page stays current.
        del self.alice.swarm["member_ids"]  # A Hive without a member list detaches nothing.
        self.assertEqual(act(self.alice, "remove-network", profile=key)["status"], "refused")
        saved = self.host.assignments("alpha")
        self.assertEqual((saved.minds, saved.mind_networks), ({"trader": self.key}, {"trader": key}))
        ctx = SimpleNamespace(swarm_id="alpha", swarm=self.alice.swarm,
                              actor={"kind": "mind", "id": "trader", "route": "agent", "swarm_id": "alpha"})
        self.assertEqual(self.host.selection_for_context(ctx)[0], self.key)

    def test_no_assignment_skips_network_resolution(self):
        local = dict(name="Lab", chain="lab", shard="root", observer="http://127.0.0.1:40953",
                     validator="http://127.0.0.1:40913")
        shared = self.host.save_network(None, local | {"name": "Shared lab"},
                                        revision=network_revision(self.host.networks()))
        key = act(self.alice, "save-network", **local)["detail"]["profile"]
        self.assertEqual(act(self.alice, "assign", mind="trader", signer=self.key, network=key)["status"], "done")
        self.host.remove_network(shared, revision=network_revision(self.host.networks()))  # Connection retired.
        self.assertEqual(act(self.alice, "assign", mind="trader", signer=self.key)["status"], "refused")
        self.assertEqual(act(self.alice, "assign", mind="trader", signer="none")["status"], "done")
        self.assertEqual(act(self.alice, "assign", mind="trader", signer="none", network=key)["status"], "done")
        self.assertEqual(act(self.alice, "assign", mind="trader", signer="none",
                             network="personal-" + "0" * 24)["status"], "refused")
        self.assertEqual(self.host.assignments("alpha").minds, {"trader": NO_ASSIGNMENT})

    def test_new_owner_can_disable_a_mind_on_the_previous_owners_network(self):
        fields = dict(name="Research", chain="ASItestnet", shard="testnet",
                      observer=PUBLIC_RPC, validator=PUBLIC_RPC + "/validator")
        key = act(self.alice, "save-network", **fields)["detail"]["profile"]
        self.assertEqual(act(self.alice, "assign", mind="trader", signer=self.key, network=key)["status"], "done")
        bob = person("user:bob", owner="user:bob")  # The swarm changed hands.
        self.assertEqual(act(bob, "assign", mind="trader", signer="none")["status"], "done")
        self.assertEqual(act(bob, "assign", mind="trader", signer="none", network=key)["status"], "refused")
        saved = self.host.assignments("alpha")
        self.assertEqual((saved.minds, saved.mind_networks), ({"trader": NO_ASSIGNMENT}, {"trader": key}))

    def test_personal_local_connection_must_be_supported_when_used(self):
        local = dict(name="Local shard", chain="lab", shard="root", observer="http://127.0.0.1:40453",
                     validator="http://127.0.0.1:40413")
        self.assertEqual(act(self.alice, "save-network", **local)["status"], "done")
        extra = local | {"name": "Other shard", "observer": "http://127.0.0.1:40953",
                         "validator": "http://127.0.0.1:40913"}
        self.assertEqual(act(self.alice, "save-network", **extra)["status"], "refused")
        shared = self.host.save_network(None, extra, revision=network_revision(self.host.networks()))
        mine = extra | {"name": "Trader shard"}
        self.assertEqual(act(self.alice, "save-network", profile=shared, **mine)["status"], "refused")
        self.assertEqual(act(self.alice, "remove-network", profile=shared)["status"], "refused")
        key = act(self.alice, "save-network", **mine)["detail"]["profile"]
        self.assertEqual(act(self.alice, "assign", mind="trader", signer=self.key, network=key)["status"], "done")
        ctx = SimpleNamespace(swarm_id="alpha", swarm=self.alice.swarm,
                              actor={"kind": "mind", "id": "trader", "route": "agent", "swarm_id": "alpha"})
        self.assertEqual(self.host.selection_for_context(ctx)[1], NetworkProfile.parse(mine))
        self.host.remove_network(shared, revision=network_revision(self.host.networks()))
        with self.assertRaisesRegex(WalletError, "configured by the Hive operator"):
            self.host.selection_for_context(ctx)
        with patch("omega_chain_wallet.balances._read_observer") as read:
            batch = program.view(self.alice, "balances-1", "unfold")["items"][0]["balances"]
        row = next(r for r in batch["rows"] if r["network"] == key)
        self.assertIn("configured by the Hive operator", row["error"])
        self.assertNotIn(extra["observer"], [call.args[1] for call in read.call_args_list])
        self.assertEqual(act(self.alice, "save-network", profile=key, **(local | {"name": "Repaired"}))["status"], "done")
        self.assertEqual(self.host.selection_for_context(ctx)[1].observer, local["observer"])

    def test_actor_context_must_identify_a_signed_in_member(self):
        for updates in ({"principal": None}, {"principal": "user:operator"}, {"swarm_id": "other"},
                        {"kind": "mind"}, {"role": None}):
            with patch.dict(self.alice.actor, updates):
                self.assertEqual(act(self.alice, "generate")["status"], "refused")
        self.alice.read_only = True
        self.assertEqual(act(self.alice, "generate")["status"], "refused")
