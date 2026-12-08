"""Owner mode: the owner assigns one of their own signers to one of their own minds, and that mind
signs through an app only in a swarm the owner owns, from the owner's own wallet, within a fee allowance. Synthetic
only: temp stores, invented principals and swarms, throwaway keys made here, a fake writer; no network."""
import hashlib
import json
import os
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from coincurve import PublicKey

from app import program
from omega_chain_wallet import SwarmSigners, Wallet, WalletError, _signing_assignment, network_revision
from omega_chain_wallet.deploy import prepare_deploy
from test_owner_only import act, ctx, view

FEE = 5_000_000  # phloLimit 5,000,000 x phloPrice 1, as the chain-tools deployer prepares on a minimum-price shard


def mind_ctx(mind, swarm, owner):
    return SimpleNamespace(swarm_id=swarm, read_only=False,
                           actor={"kind": "mind", "route": "agent", "swarm_id": swarm, "id": mind},
                           swarm={"id": swarm, "owner": owner, "visibility": "public", "shared_with": None,
                                  "archived_at": None})


class FakeWriter:
    """Signs exactly as omega_chain_deploy.Deployer does: through Wallet.from_env().sign_digest. Never submits."""
    pinned_wallet_profile = True
    network = shard = base = None
    observer = None

    def __init__(self, profile=None, during=None):
        self.signed = []
        self.during = during   # runs while the action is in flight, after the digest is signed
        if profile is not None:
            self.network, self.shard, self.base = profile.chain, profile.shard, profile.validator
            self.observer = SimpleNamespace(observer=profile.observer)

    def prepare(self, term, *, wallet_public_key=None):
        if wallet_public_key is None:
            raise ValueError("no host signer in this test")
        digest = hashlib.sha256(term.encode()).digest()
        signature = Wallet.from_env().sign_digest(wallet_public_key, digest)
        self.signed.append((wallet_public_key, digest, signature))
        if self.during:
            self.during()
        return {"data": {"term": term, "phloLimit": FEE, "phloPrice": "1"}, "deployer": wallet_public_key,
                "signature": signature.hex()}


class OwnerAssignments(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        env = patch.dict(os.environ, {"OMEGA_CHAIN_WALLET_DIR": temp.name + "/keys",
                                      "OMEGA_CHAIN_WALLET_CONFIG_DIR": temp.name + "/config"})
        env.start()
        self.addCleanup(env.stop)
        self.alice = ctx("user:alice", "user:alice", minds=[
            {"id": "a_m1", "name": "Alice's trader", "swarm_id": "s_defi"},
            {"id": "a_m2", "name": "Alice's second trader", "swarm_id": "s_defi"},
            {"id": "a_m3", "name": "Alice's visitor", "swarm_id": "s_carol"}])
        self.bob = ctx("user:bob", "user:bob", swarm="s_bob", minds=[
            {"id": "b_m1", "name": "Bob's trader", "swarm_id": "s_defi"},
            {"id": "b_m2", "name": "Bob's own trader", "swarm_id": "s_bobs"}])
        self.key = act(self.alice, "generate", name="Alice DeFi signer")["detail"]["public_key"]
        self.bob_key = act(self.bob, "generate", name="Bob signer")["detail"]["public_key"]

    def assign(self, c, mind, signer, fee_cap="12000000", **extra):
        params = {"mind": mind, "signer": signer, **extra}
        if fee_cap is not None:
            params["fee_cap"] = fee_cap
        return act(c, "assign-mind", **params)

    def row(self, c, mind):
        return next(m for m in view(c)["items"][0]["mind_assignments"]["minds"] if m["id"] == mind)

    # ---- positive path --------------------------------------------------------------------------------------

    def test_owner_assigns_and_the_mind_signs_in_the_owners_swarm_within_its_allowance(self):
        r = self.assign(self.alice, "a_m1", self.key)
        self.assertEqual(r["status"], "done", r)
        row = self.row(self.alice, "a_m1")
        self.assertEqual((row["swarm_id"], row["signer"], row["network"], row["fee_cap"], row["spent"]),
                         ("s_defi", self.key, None, "12000000", "0"))
        self.assertIsNone(self.row(self.alice, "a_m2")["signer"])

        # what DeFi reads (installation.wallet().assignments(swarm).selected(mind)) and what signing resolves
        shared = Wallet.from_env()
        self.assertEqual(shared.assignments("s_defi").selected("a_m1"), self.key)
        self.assertEqual(shared.assignments("s_defi").minds, {})          # member-mode table unchanged
        m1 = mind_ctx("a_m1", "s_defi", "user:alice")
        self.assertEqual(shared.selection_for_context(m1), (self.key, None))

        writer = FakeWriter()
        signed = prepare_deploy(m1, writer, "new x in { x!(1) }", required=self.key)
        public, digest, signature = writer.signed[0]
        self.assertEqual(signed["deployer"], self.key)
        self.assertTrue(PublicKey(bytes.fromhex(public)).verify(signature, digest, hasher=None))
        self.assertEqual(self.row(self.alice, "a_m1")["spent"], str(FEE))

        # the second deploy fits (10,000,000 of 12,000,000); the third would pass the allowance and is refused
        prepare_deploy(m1, writer, "second", required=self.key)
        with self.assertRaisesRegex(WalletError, "fee allowance"):
            prepare_deploy(m1, writer, "third", required=self.key)
        self.assertEqual(self.row(self.alice, "a_m1")["spent"], str(2 * FEE))
        # saving the assignment again gives a fresh allowance
        self.assertEqual(self.assign(self.alice, "a_m1", self.key, fee_cap="100000000")["status"], "done")
        self.assertEqual(self.row(self.alice, "a_m1")["spent"], "0")
        self.assertEqual(prepare_deploy(m1, writer, "fourth", required=self.key)["deployer"], self.key)

    def test_removing_an_assignment_stops_signing_and_clears_the_pointer(self):
        self.assign(self.alice, "a_m1", self.key)
        r = self.assign(self.alice, "a_m1", "", fee_cap=None)
        self.assertEqual(r["status"], "done", r)
        self.assertIsNone(self.row(self.alice, "a_m1")["signer"])
        self.assertIsNone(Wallet.from_env().assignments("s_defi").selected("a_m1"))
        self.assertEqual(Wallet.from_env().selection_for_context(mind_ctx("a_m1", "s_defi", "user:alice")), (None, None))
        self.assertFalse(list((self.root / "keys").glob("delegated-*.json")))

    # ---- in-flight changes (review P1): a grant is bound to one assignment generation and network revision --

    def local_network(self, observer="http://127.0.0.1:40453", validator="http://127.0.0.1:40413", key=None):
        person = Wallet.for_person("user:alice")
        fields = {"name": "Local shard", "chain": "local", "shard": "root", "observer": observer, "validator": validator}
        return person.save_network(key, fields, revision=network_revision(person.networks()))

    def public_network(self):
        person = Wallet.for_person("user:alice")
        fields = {"name": "Owner test RPC", "chain": "labnet", "shard": "root",
                  "observer": "http://rpc.example:8080", "validator": "http://rpc.example:8081"}
        return person.save_network(None, fields, revision=network_revision(person.networks()))

    def test_owner_network_is_pinned_and_dns_is_rechecked_before_deploy(self):
        public = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 8080))]
        private = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 8080))]
        with patch("socket.getaddrinfo", return_value=public):
            key = self.public_network()
        self.assertTrue(Wallet.for_person("user:alice").networks()[key].pin_endpoints)
        with patch("socket.getaddrinfo", return_value=public):
            self.assertEqual(self.assign(self.alice, "a_m1", self.key, network=key)["status"], "done")
        m1 = mind_ctx("a_m1", "s_defi", "user:alice")

        with patch("socket.getaddrinfo", return_value=public):
            _, profile, _ = Wallet.from_env().selection_with_grant(m1)
            self.assertTrue(profile.pin_endpoints)
            writer = FakeWriter(profile)
            prepare_deploy(m1, writer, "public endpoint", required=self.key)
        self.assertEqual(writer.signed[0][0], self.key)

        writer = FakeWriter(profile)
        with patch("socket.getaddrinfo", return_value=private), self.assertRaisesRegex(
                WalletError, "must resolve to public addresses"):
            prepare_deploy(m1, writer, "rebound endpoint", required=self.key)
        self.assertEqual(writer.signed, [])

    def test_in_flight_action_rejected_when_the_assignment_is_removed_and_recreated(self):
        self.assign(self.alice, "a_m1", self.key)
        m1 = mind_ctx("a_m1", "s_defi", "user:alice")
        recreate = lambda: (self.assign(self.alice, "a_m1", "", fee_cap=None),
                            self.assign(self.alice, "a_m1", self.key))      # same signer, same allowance
        with self.assertRaisesRegex(WalletError, "changed this mind's wallet assignment"):
            prepare_deploy(m1, FakeWriter(during=recreate), "t", required=self.key)
        self.assertEqual(self.row(self.alice, "a_m1")["spent"], "0")        # nothing charged to the new allowance
        prepare_deploy(m1, FakeWriter(), "t", required=self.key)            # a fresh action under the new one works
        self.assertEqual(self.row(self.alice, "a_m1")["spent"], str(FEE))

    def test_in_flight_action_rejected_when_the_owner_resaves_or_changes_the_network(self):
        self.assign(self.alice, "a_m1", self.key)
        m1 = mind_ctx("a_m1", "s_defi", "user:alice")
        key = self.local_network()
        with self.assertRaisesRegex(WalletError, "changed this mind's wallet assignment"):
            prepare_deploy(m1, FakeWriter(during=lambda: self.assign(self.alice, "a_m1", self.key, network=key)),
                           "t", required=self.key)
        self.assertEqual(self.row(self.alice, "a_m1")["spent"], "0")

    def test_in_flight_action_rejected_when_the_effective_network_changes(self):
        key = self.local_network()
        self.assign(self.alice, "a_m1", self.key, network=key)
        m1 = mind_ctx("a_m1", "s_defi", "user:alice")
        _, profile, grant = Wallet.from_env().selection_with_grant(m1)
        self.assertEqual(profile.observer, "http://127.0.0.1:40453")
        # the same saved network, edited to another connection while the action is in flight
        moved = lambda: self.local_network("http://localhost:40453", "http://localhost:40413", key=key)
        with self.assertRaisesRegex(WalletError, "changed this mind's wallet network"):
            prepare_deploy(m1, FakeWriter(profile, during=moved), "t", required=self.key)
        self.assertEqual(self.row(self.alice, "a_m1")["spent"], "0")
        # the allowance precheck refuses an old grant too, before anything is signed
        with self.assertRaisesRegex(WalletError, "changed this mind's wallet network"):
            grant.check_allowance()

    # ---- refusals -------------------------------------------------------------------------------------------

    def test_cross_person_refused(self):
        self.assign(self.alice, "a_m1", self.key)
        # the same swarm ID with another owner: only that owner's own wallet is consulted, and it has no entry
        as_bob = mind_ctx("a_m1", "s_defi", "user:bob")
        with self.assertRaisesRegex(WalletError, "only in a swarm its owner owns"):
            Wallet.from_env().selection_for_context(as_bob)
        with self.assertRaisesRegex(WalletError, "only in a swarm its owner owns"):
            prepare_deploy(as_bob, FakeWriter(), "t", required=self.key)
        # Bob assigns his signer to his mind in Alice's swarm: Alice's wallet has no such entry, Bob's is never read
        self.assertEqual(self.assign(self.bob, "b_m1", self.bob_key)["status"], "done")
        with self.assertRaisesRegex(WalletError, "only in a swarm its owner owns"):
            prepare_deploy(mind_ctx("b_m1", "s_defi", "user:alice"), FakeWriter(), "t", required=self.bob_key)
        # Bob cannot assign Alice's signer: it is not in his wallet
        r = self.assign(self.bob, "b_m2", self.key)
        self.assertEqual(r["status"], "refused")
        # no signing of a person's key outside a resolved assignment, nor with another mind's resolution
        Wallet.from_env().initialize()
        with self.assertRaisesRegex(WalletError, "absent"):
            Wallet.from_env().sign_digest(self.key, bytes(32))
        self.assertEqual(self.assign(self.bob, "b_m2", self.bob_key)["status"], "done")
        bob_grant = Wallet.from_env().selection_with_grant(mind_ctx("b_m2", "s_bobs", "user:bob"))[2]
        self.assertIsNotNone(bob_grant)
        with _signing_assignment(bob_grant.public, bob_grant), self.assertRaisesRegex(WalletError, "absent"):
            Wallet.from_env().sign_digest(self.key, bytes(32))

    def test_unassigned_mind_refused(self):
        self.assign(self.alice, "a_m1", self.key)
        m2 = mind_ctx("a_m2", "s_defi", "user:alice")
        self.assertIsNone(Wallet.from_env().assignments("s_defi").selected("a_m2"))
        self.assertEqual(Wallet.from_env().selection_for_context(m2), (None, None))
        with self.assertRaises((WalletError, ValueError)):
            prepare_deploy(m2, FakeWriter(), "t", required=self.key)
        # a person actor in the swarm (not a mind) never resolves an owner-made assignment
        person = SimpleNamespace(**{**vars(m2), "actor": {"kind": "person", "route": "operator", "swarm_id": "s_defi"}})
        self.assertEqual(Wallet.from_env().selection_for_context(person), (None, None))

    def test_non_owner_swarm_refused(self):
        # Alice's mind is in Carol's swarm. The assignment saves (the app cannot see who owns that swarm), but it
        # never signs there: the acting swarm's owner is Carol, whose wallet has no such entry.
        self.assertEqual(self.assign(self.alice, "a_m3", self.key)["status"], "done")
        with self.assertRaisesRegex(WalletError, "only in a swarm its owner owns"):
            prepare_deploy(mind_ctx("a_m3", "s_carol", "user:carol"), FakeWriter(), "t", required=self.key)
        # the operator-owned or ownerless swarm rows never resolve a person's wallet either
        for owner in ("user:operator", None, "agent:x"):
            with self.assertRaises(WalletError):
                Wallet.from_env().selection_for_context(mind_ctx("a_m3", "s_carol", owner))

    def test_only_the_owner_can_see_or_manage_assignments(self):
        self.assign(self.alice, "a_m1", self.key)
        revision = view(self.alice)["revision"]
        for who in (ctx("user:root", "user:alice", role="admin"), ctx("user:bob", "user:alice"),
                    ctx("user:operator", "user:alice", local_operator=True), ctx("agent:a_m1", "user:alice", kind="mind")):
            with self.assertRaises(PermissionError):
                view(who)
            r = program.act(who, "assign-mind", [], {"base_revision": revision, "mind": "a_m1", "signer": "",
                                                     "fee_cap": "1"})
            self.assertEqual(r["status"], "refused")
        self.assertNotIn("Alice", str(view(self.bob)))
        self.assertEqual(self.row(self.alice, "a_m1")["signer"], self.key)
        # the shared vault's pointer holds public metadata only: no principal, no person folder
        pointer = "".join(p.read_text() for p in (self.root / "keys").glob("delegated-*.json"))
        self.assertIn(self.key, pointer)
        self.assertNotIn("alice", pointer)
        self.assertFalse(any(f in pointer for f in os.listdir(self.root / "keys" / "people")))
        # the people/ roots are owner-only
        for d in (self.root / "keys", self.root / "keys" / "people", self.root / "config" / "people"):
            self.assertEqual(d.stat().st_mode & 0o077, 0, d)

    def test_owner_mode_input_checks(self):
        self.assertEqual(self.assign(self.alice, "a_m1", self.key, fee_cap=None)["status"], "refused")
        self.assertEqual(self.assign(self.alice, "a_m1", self.key, fee_cap="0")["status"], "refused")
        self.assertEqual(self.assign(self.alice, "b_m1", self.key)["status"], "refused")       # not her mind
        self.assertEqual(self.assign(self.alice, "a_m1", self.key, network="net-nope")["status"], "refused")
        self.assertEqual(self.assign(self.alice, "a_m1", self.key, extra="x")["status"], "refused")
        # The swarm assignment form belongs to the member model; the owner uses Assign to a mind
        r = act(self.alice, "assign", mind="", signer=self.key)
        self.assertEqual(r["status"], "refused")
        self.assertNotIn("assignments", view(self.alice)["items"][0])
        # an old page revision is stale once the record changed
        old = view(self.alice)["revision"]
        self.assign(self.alice, "a_m1", self.key)
        r = program.act(self.alice, "assign-mind", [], {"base_revision": old, "mind": "a_m2", "signer": self.key,
                                                        "fee_cap": "1"})
        self.assertEqual(r["status"], "stale", r)

    def test_no_action_exports_a_key_and_minds_never_reach_the_app(self):
        actions = [a["id"] for a in program.describe()["actions"]]
        self.assertFalse([a for a in actions if "export" in a or "reveal" in a or "secret" in a])
        mind = ctx("agent:a_m1", "user:alice", kind="mind")
        for action in actions:
            self.assertEqual(program.act(mind, action, [], {"base_revision": "x"})["status"], "refused")
        # the resolution handed to signing is never part of what apps read
        self.assertEqual(len(Wallet.from_env().selection_for_context(mind_ctx("a_m1", "s_defi", "user:alice"))), 2)

    def test_member_mode_assignment_beside_an_owner_assignment_refuses(self):
        self.assign(self.alice, "a_m1", self.key)
        shared = Wallet.from_env()
        shared.initialize()
        host = shared.generate()
        shared.assign("s_defi", "a_m1", host, revision=SwarmSigners("s_defi", None, {}).revision)
        with self.assertRaisesRegex(WalletError, "two wallet assignments"):
            shared.selection_for_context(mind_ctx("a_m1", "s_defi", "user:alice"))
        # the member-mode entry still decides what assignments() reports for that mind
        self.assertEqual(shared.assignments("s_defi").selected("a_m1"), host)


if __name__ == "__main__":
    unittest.main()
