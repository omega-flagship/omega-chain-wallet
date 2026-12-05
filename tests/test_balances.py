import os
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import httpx
from app import program
from coincurve import PrivateKey
from omega_chain_wallet import Wallet, network_revision
from omega_chain_wallet import balances
from omega_chain_wallet.networks import PUBLIC_RPC

ENV = {"TESTNET_FAUCET_URL": "https://faucet.invalid/", "TESTNET_FAUCET_USER": "unit-user",
       "TESTNET_FAUCET_PASS": "unit-pass", "CHAIN_NETWORK_ID": "ASItestnet", "CHAIN_SHARD_ID": "testnet",
       "CHAIN_OBSERVER_URL": PUBLIC_RPC, "CHAIN_DEPLOY_URL": PUBLIC_RPC + "/validator"}


class BalanceTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        env = patch.dict(os.environ, ENV | {"OMEGA_CHAIN_WALLET_DIR": temp.name + "/wallet",
                                           "OMEGA_CHAIN_WALLET_CONFIG_DIR": temp.name + "/config"})
        env.start()
        self.addCleanup(env.stop)
        self.wallet = Wallet.from_env()
        self.wallet.initialize()
        self.key = self.wallet.import_secret((1).to_bytes(32, 'big'))
        self.ctx = SimpleNamespace(viewer={"kind": "operator", "route": "operator", "local_operator": True},
                                   actor={"kind": "person", "route": "operator", "local_operator": True})
        self.calls = []
        self.transfer_status = 200
        self.amount = "100000000000000000000000000123"
        self.shard = "testnet"
        self.decimals = 18
        self.transfer_json = {"deploy_id": "aa" * 64}
        client = httpx.Client
        mock = patch.object(balances.httpx, "Client", side_effect=lambda **kw: client(
            transport=httpx.MockTransport(self.server), **kw))
        mock.start()
        self.addCleanup(mock.stop)
        self.addCleanup(balances._claims.clear)

    def server(self, req):
        self.calls.append(req)
        if req.url.host == "127.0.0.1":
            return httpx.Response(503)
        if req.url.path == "/api/status":
            return httpx.Response(200, json={"networkId": "ASItestnet", "shardId": self.shard,
                                             "isReady": True, "nativeTokenDecimals": self.decimals})
        if req.url.path.startswith("/api/balance/"):
            return httpx.Response(200, json={"address": req.url.path.split("/")[-1], "balance": self.amount})
        if req.url.path == "/api/transfer":
            return httpx.Response(self.transfer_status, json=self.transfer_json,
                                  headers={"Location": "https://redirect.invalid/"})
        self.fail(req.url.path)

    def view(self, number=1):
        return program.view(self.ctx, "balances-" + str(number), "unfold")

    def claim(self, revision, **changes):
        return program.act(self.ctx, "request-faucet", [], {"base_revision": revision,
                           "profile": "host", "signer": self.key} | changes)

    def test_exact_balance_address_and_isolated_network_failure(self):
        self.wallet.save_network(None, {"name": "Local", "chain": "local", "shard": "root",
                                 "observer": "http://127.0.0.1:40453", "validator": "http://127.0.0.1:40413"},
                                 revision=network_revision(self.wallet.networks()))
        rows = self.view()["items"][0]["balances"]["rows"]
        self.assertEqual(len(rows), 2)
        good, bad = rows
        self.assertEqual(good["address"], "1111PXDQTDEd4XNuX4YWoB6XeL7ssWvhePGD2XmkENkG5sHfAMW9Q")
        self.assertEqual((good["amount"], good["decimals"], good["faucet"]), (self.amount, 18, True))
        self.assertTrue(bad["error"])
        self.assertNotIn("amount", bad)
        self.assertFalse(bad["faucet"])
        self.assertFalse(any("Authorization" in r.headers for r in self.calls))
        self.amount = "0"
        self.decimals = None
        row = self.view()["items"][0]["balances"]["rows"][0]
        self.assertEqual((row["amount"], row["decimals"]), ("0", None))
        self.amount = "-1"
        self.assertTrue(self.view()["items"][0]["balances"]["rows"][0]["error"])

    def test_missing_credentials_and_environment_precedence(self):
        for key in ("TESTNET_FAUCET_URL", "TESTNET_FAUCET_USER", "TESTNET_FAUCET_PASS"):
            del os.environ[key]
        with patch.object(balances, "dotenv_values", return_value={}) as local:
            row = self.view()["items"][0]["balances"]["rows"][0]
            self.assertEqual(row["amount"], self.amount)
            self.assertFalse(row["faucet"])
            self.assertEqual(row["faucet_hint"], "Faucet not configured")
            self.assertEqual(local.call_args.args[0].name, ".env")
        with patch.object(balances, "dotenv_values", return_value=ENV), patch.dict(
                os.environ, {"TESTNET_FAUCET_PASS": "override"}):
            self.assertEqual(balances._faucet_settings(), ("https://faucet.invalid/api", "unit-user", "override"))

    def test_only_balance_view_contacts_the_network(self):
        regular = program.view(self.ctx, "page-1", "unfold")
        self.assertNotIn("balances", regular["items"][0])
        self.assertFalse(self.calls)
        balances = self.view()
        self.assertEqual(regular["items"][1]["address"], balances["items"][0]["balances"]["rows"][0]["address"])
        revision = balances["revision"]
        self.amount = "0"
        self.assertNotEqual(self.view()["revision"], revision)

    def test_pages_span_the_signer_catalog(self):
        fields = self.wallet.networks()["host"].fields() | {"name": "Alias"}
        self.wallet.save_network(None, fields, revision=network_revision(self.wallet.networks()))
        for i in range(2, 35):
            self.wallet.import_secret(i.to_bytes(32, "big"))
        batches = [self.view(n)["items"][0]["balances"] for n in range(1, 10)]
        self.assertEqual(len({(r["key"], r["network"]) for b in batches for r in b["rows"]}), 68)
        self.assertEqual(self.view(999)["items"][0]["balances"], batches[-1])
        self.assertEqual(len(batches[-1]["rows"]), 4)

    def test_claim_authority_revision_and_target(self):
        revision = self.view()["revision"]
        self.calls.clear()
        rejected = [self.claim(revision, signer=PrivateKey().public_key.format(False).hex()),
                    self.claim(revision, profile="unknown"), self.claim(revision, address="arbitrary"),
                    self.claim("0" * 64 + revision[64:])]
        self.ctx.read_only = True
        rejected.append(self.claim(revision))
        self.ctx.read_only = False
        self.ctx.actor = None
        rejected.append(self.claim(revision))
        self.assertTrue(all(r["status"] in ("refused", "stale") for r in rejected))
        self.ctx.viewer = None
        self.assertNotIn("balances", self.view()["items"][0])
        self.assertFalse(self.calls)

    def test_faucet_posts_once_and_keeps_credentials_at_the_faucet(self):
        revision = self.view()["revision"]
        self.calls.clear()
        result = self.claim(revision)
        self.assertEqual(result["detail"], self.transfer_json)
        self.assertEqual(self.claim(revision)["status"], "refused")
        (req,) = [r for r in self.calls if r.method == "POST"]
        self.assertEqual(str(req.url), "https://faucet.invalid/api/transfer")
        self.assertEqual(req.content, b'{"to_address":"1111PXDQTDEd4XNuX4YWoB6XeL7ssWvhePGD2XmkENkG5sHfAMW9Q"}')
        self.assertTrue(req.headers["Authorization"].startswith("Basic "))
        self.assertFalse(any("Authorization" in r.headers for r in self.calls if r.method == "GET"))

    def test_member_balances_and_faucet_follow_the_account(self):
        def member(principal):
            identity = {"kind": "person", "local_operator": False, "route": "operator",
                        "role": "member", "principal": principal, "swarm_id": "alpha"}
            self.ctx = SimpleNamespace(viewer=identity, actor=identity.copy(), swarm_id="alpha",
                                       swarm={"name": "Shared", "owner": "user:owner"})
        member("user:alice")
        wallet = Wallet.from_env(principal="user:alice")
        keys = [wallet.generate("A"), wallet.generate("B")]
        a = self.view()
        self.assertEqual({row["key"] for row in a["items"][0]["balances"]["rows"]}, set(keys))
        self.assertNotIn("assignments", a["items"][0])
        self.assertEqual(self.claim(a["revision"])["status"], "refused")  # operator's signer
        self.assertEqual(self.claim(a["revision"], signer=keys[0])["detail"], self.transfer_json)
        self.assertEqual(self.claim(a["revision"], signer=keys[1])["status"], "refused")
        member("user:bob")
        other = Wallet.from_env(principal="user:bob").generate("C")
        b = self.view()
        self.assertEqual([r["key"] for r in b["items"][0]["balances"]["rows"]], [other])
        self.assertEqual(self.claim(b["revision"], signer=keys[0])["status"], "refused")
        self.assertEqual(self.claim(b["revision"], signer=other)["status"], "done")
        self.assertEqual(len([r for r in self.calls if r.method == "POST"]), 2)

    def test_faucet_declines_redirects_and_mismatched_network(self):
        revision = self.view()["revision"]
        self.shard = "other"
        self.assertFalse(self.view()["items"][0]["balances"]["rows"][0]["faucet"])
        self.assertEqual(self.claim(revision)["status"], "refused")
        self.assertFalse(any(r.method == "POST" for r in self.calls))
        self.shard = "testnet"
        self.transfer_status = 307
        self.assertEqual(self.claim(revision)["status"], "refused")
        self.assertFalse(any(r.url.host == "redirect.invalid" for r in self.calls))
        with patch.dict(os.environ, {"TESTNET_FAUCET_URL": "http://unsafe.invalid"}):
            self.assertFalse(self.view()["items"][0]["balances"]["rows"][0]["faucet"])
