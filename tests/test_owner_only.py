"""Owner-only wallet: only the owner of their own private, unshared, open swarm reaches the wallet, which is a
wallet of their own; Chain tools switch for the owner's own minds. Synthetic only: temp stores, invented principals,
throwaway keys made here; no network."""
import base64
import json
import os
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app import program
from omega_chain_wallet import Wallet, WalletError
from omega_chain_wallet.networks import resolve_network


def ctx(principal, swarm_owner, *, swarm="s_own", visibility="private", role="member", local_operator=False,
        kind="person", minds=None, shared_with=None):
    identity = {"kind": kind, "role": role, "route": "operator", "local_operator": local_operator,
                "principal": principal, "swarm_id": swarm}
    switched = {}
    mine = minds if minds is not None else []
    def own_minds():
        if principal != swarm_owner:
            raise PermissionError("owner_only")
        return [{**m, "chain_tools": switched.get(m["id"], False)} for m in mine]
    def set_chain_tools(mind, on):
        switched[mind] = on
        return {"restart": [mind] if on else []}
    return SimpleNamespace(viewer=identity, actor=dict(identity), swarm_id=swarm, read_only=False,
                           swarm={"id": swarm, "owner": swarm_owner, "name": "ASI:chain Wallet", "visibility": visibility,
                                  "shared_with": shared_with, "archived_at": None, "member_ids": []},
                           agents=lambda: [], own_minds=own_minds, set_chain_tools=set_chain_tools, switched=switched)


def view(c):
    return program.view(c, "page-1", "unfold")


def act(c, action, base=None, **params):
    return program.act(c, action, [], {"base_revision": base or view(c)["revision"], **params})


class OwnerOnly(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        env = patch.dict(os.environ, {"OMEGA_CHAIN_WALLET_DIR": temp.name + "/keys",
                                      "OMEGA_CHAIN_WALLET_CONFIG_DIR": temp.name + "/config"})
        env.start()
        self.addCleanup(env.stop)
        self.alice = ctx("user:alice", "user:alice", minds=[{"id": "a_m1", "name": "Alice's trader", "swarm_id": "s_x"}])
        r = act(self.alice, "generate", name="Alice test signer")
        self.assertEqual(r["status"], "done", r)
        self.key = r["detail"]["public_key"]

    def test_owner_sees_and_manages_their_own_wallet(self):
        g = view(self.alice)
        root = g["items"][0]
        self.assertEqual(root["count"], 1)
        self.assertTrue(root["personal_wallet"])
        self.assertIn(self.key, [i["id"] for i in g["items"]])
        self.assertEqual(root["chain_tools"], [{"id": "a_m1", "name": "Alice's trader", "on": False}])
        self.assertIn("networks", root)

    def test_admin_operator_mind_and_other_people_get_nothing(self):
        for who in (ctx("user:root", "user:alice", role="admin"),                  # an admin looking in
                    ctx("user:operator", "user:alice", local_operator=True, kind="operator"),
                    ctx("user:bob", "user:alice"),                                 # another member
                    ctx("agent:m1", "user:alice", kind="mind")):
            with self.assertRaises(PermissionError):
                view(who)
            r = program.act(who, "generate", [], {"base_revision": "x", "name": "n"})
            self.assertEqual(r["status"], "refused")
            self.assertIn("private to its owner", r["message"])
        # the actor form of the operator (kind person, local_operator True) too
        op = ctx("user:operator", "user:alice", local_operator=True)
        with self.assertRaises(PermissionError):
            view(op)

    def test_the_owner_outside_their_own_private_unshared_swarm_gets_nothing(self):
        for c in (ctx("user:alice", "user:alice", visibility="public"),
                  ctx("user:alice", "user:alice", shared_with='["user:bob"]'),
                  ctx("user:alice", "user:root")):
            with self.assertRaises(PermissionError):
                view(c)

    def test_a_second_person_in_their_own_wallet_sees_only_their_own(self):
        bob = ctx("user:bob", "user:bob", swarm="s_bob")
        g = view(bob)
        self.assertEqual(g["items"][0]["count"], 0)
        self.assertNotIn(self.key, str(g))
        act(bob, "generate", name="Bob test signer")
        self.assertEqual(view(bob)["items"][0]["count"], 1)
        self.assertEqual(view(self.alice)["items"][0]["count"], 1)
        self.assertNotIn("Bob test signer", str(view(self.alice)))

    def test_chain_tools_switch_for_the_owners_own_minds_only(self):
        r = act(self.alice, "chain-tools", mind="a_m1", on=True)
        self.assertEqual(r["status"], "done", r)
        self.assertEqual(self.alice.switched, {"a_m1": True})
        self.assertEqual(view(self.alice)["items"][0]["chain_tools"][0]["on"], True)
        self.assertEqual(act(self.alice, "chain-tools", mind="b_m9", on=True)["status"], "refused")
        self.assertEqual(act(self.alice, "chain-tools", mind="a_m1", on="yes")["status"], "refused")
        r = act(self.alice, "chain-tools", mind="a_m1", on=False)
        self.assertEqual(r["status"], "done")
        self.assertEqual(self.alice.switched, {"a_m1": False})

    def test_owner_only_is_opt_in_through_the_manifest(self):
        manifest = json.loads(Path(program.__file__).with_name("plugin.json").read_text())
        self.assertEqual(program._owner_only_manifest(),
                         manifest.get("placement") == "person" and manifest.get("person_privacy") == "owner")
        other = TemporaryDirectory()
        self.addCleanup(other.cleanup)
        with patch.object(program, "OWNER_ONLY", False), \
             patch.dict(os.environ, {"OMEGA_CHAIN_WALLET_DIR": other.name + "/keys",
                                     "OMEGA_CHAIN_WALLET_CONFIG_DIR": other.name + "/config"}):
            # upstream's member model: Bob, a member of a shared swarm, gets his own personal catalog, not Alice's
            bob = ctx("user:bob", "user:alice", visibility="public")
            g = view(bob)
            self.assertTrue(g["items"][0]["personal_wallet"])
            self.assertNotIn(self.key, str(g))
            self.assertEqual(act(bob, "chain-tools", mind="a_m1", on=True)["status"], "refused")

    def _save(self, c, key="host", **changes):
        g = view(c)
        net = next(n for n in g["items"][0]["networks"] if n["id"] == key)
        fields = {k: net[k] for k in ("name", "chain", "shard", "observer", "validator")} | changes
        return g, program.act(c, "save-network", [], dict(fields, profile=key, base_revision=g["revision"]))

    def _save_new_network(self, c, **changes):
        g = view(c)
        net = next(n for n in g["items"][0]["networks"] if n["id"] == "host")
        fields = {k: net[k] for k in ("name", "chain", "shard", "observer", "validator")} | changes
        return g, program.act(c, "save-network", [], dict(fields, profile="", base_revision=g["revision"]))

    def test_owner_faucet_login_is_sealed_and_never_shown(self):
        g = view(self.alice)
        url, login = "https://faucet.example", ["fixture-user", "fixture-password"]
        public = serialization.load_der_public_key(base64.b64decode(g["items"][0]["import_recipient"]))
        aes, nonce = os.urandom(32), os.urandom(12)
        payload = nonce + AESGCM(aes).encrypt(nonce, json.dumps(login).encode(),
                                               "\n".join((g["revision"], "host", url)).encode())
        envelope = ".".join(base64.b64encode(x).decode() for x in (public.encrypt(aes, program._FAUCET_OAEP), payload))
        _, r = self._save(self.alice, faucet_url=url, faucet_envelope=envelope)
        self.assertEqual(r["status"], "done", r)
        shown = view(self.alice)
        net = shown["items"][0]["networks"][0]
        self.assertEqual(net["faucet_url"], url + "/api/transfer")
        self.assertTrue(net["has_faucet_login"])
        stored = "".join(p.read_text(errors="replace") for p in Path(os.environ["OMEGA_CHAIN_WALLET_DIR"]).rglob("*")
                         if p.is_file())
        for value in login:
            self.assertNotIn(value, json.dumps(shown))
            self.assertNotIn(value, stored)
        # nobody else can set or read it: the gate refuses before any store is read
        for who in (ctx("agent:m1", "user:alice", kind="mind"), ctx("user:operator", "user:alice", local_operator=True),
                    ctx("user:root", "user:alice", role="admin")):
            r = program.act(who, "save-network", [], {"base_revision": shown["revision"], "profile": "host",
                                                     "faucet_url": "https://evil.example"})
            self.assertEqual(r["status"], "refused")

    def test_owner_faucet_urls_are_pinned_public_even_on_the_default_row(self):
        _, r = self._save(self.alice, faucet_url="https://faucet.example")
        self.assertEqual(r["status"], "done", r)
        g = view(self.alice)
        with patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]), \
             patch("omega_chain_wallet.balances._status", return_value={}), \
             patch("omega_chain_wallet.balances._decimals", return_value=0), \
             patch("httpx.Client.stream", side_effect=AssertionError("must not connect")):
            r = act(self.alice, "request-faucet", base=g["revision"], profile="host", signer=self.key)
        self.assertEqual(r["status"], "refused")
        self.assertIn("must resolve to a public address", r["message"])

    def test_owner_cannot_point_the_host_at_an_arbitrary_observer(self):
        # parse() already refuses non-loopback hosts; loopback is narrowed to the supported presets and the operator's connection
        _, r = self._save(self.alice, observer="https://intranet.example", validator="https://intranet.example/v")
        self.assertEqual(r["status"], "refused")
        _, r = self._save(self.alice, chain="local", shard="root",
                          observer="http://127.0.0.1:8700", validator="http://127.0.0.1:8701")
        self.assertEqual(r["status"], "refused", r)
        self.assertRegex(r["message"], "supported network preset|must resolve to public addresses")
        _, r = self._save(self.alice, name="My testnet")
        self.assertEqual(r["status"], "done", r)

    def test_owner_networks_are_revalidated_and_marked_for_pinning(self):
        public = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 8080))]
        private = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 8080))]
        with patch("socket.getaddrinfo", return_value=public):
            _, result = self._save_new_network(
                self.alice, name="Owner test RPC", chain="labnet", shard="root",
                observer="http://rpc.example:8080", validator="http://rpc.example:8081")
        self.assertEqual(result["status"], "done", result)
        key = result["detail"]["profile"]
        wallet = Wallet.for_person("user:alice")
        profiles = wallet.networks()
        self.assertTrue(profiles[key].pin_endpoints)

        with patch("socket.getaddrinfo", return_value=public):
            profile = resolve_network(profiles, key)
        self.assertTrue(profile.pin_endpoints)
        with patch("socket.getaddrinfo", return_value=private), self.assertRaisesRegex(
                WalletError, "must resolve to public addresses"):
            resolve_network(profiles, key)

    def test_owner_network_operator_and_local_pairs_remain_exceptions(self):
        wallet = Wallet.for_person("user:alice")
        profiles = wallet.networks()
        self.assertFalse(profiles["host"].pin_endpoints)
        with patch("socket.getaddrinfo", side_effect=AssertionError("exception should not resolve DNS")):
            _, result = self._save_new_network(
                self.alice, name="Local shard", chain="local", shard="root",
                observer="http://127.0.0.1:40453", validator="http://127.0.0.1:40413")
            self.assertEqual(result["status"], "done", result)
        local_key = result["detail"]["profile"]
        self.assertFalse(Wallet.for_person("user:alice").networks()[local_key].pin_endpoints)


if __name__ == "__main__":
    unittest.main()
