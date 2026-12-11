import base64
import json
import os
import re
import socket
from dataclasses import replace
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import httpx
from app import program
from coincurve import PrivateKey
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from omega_chain_wallet import Wallet, WalletError, network_revision
from omega_chain_wallet import balances
from omega_chain_wallet.faucets import SFI_FAUCET, faucet_endpoint, public_destination
from omega_chain_wallet.networks import NetworkProfile, PUBLIC_RPC, SFI_OBSERVER, SFI_VALIDATOR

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
        if str(req.url) == SFI_OBSERVER + "/api/status":
            return httpx.Response(200, json={"networkId": "sfi-testnet", "shardId": "root", "isReady": True,
                                               "nativeTokenSymbol": "SFI", "nativeTokenDecimals": 18})
        if req.url.path == "/api/status":
            return httpx.Response(200, json={"networkId": "ASItestnet", "shardId": self.shard,
                                             "isReady": True, "nativeTokenDecimals": self.decimals})
        if req.url.path == "/api/explore-deploy":
            self.assertEqual(req.method, "POST")
            return self.batch_response(req)
        if req.url.path.startswith("/api/balance/"):
            return httpx.Response(200, json={"address": req.url.path.split("/")[-1], "balance": self.amount})
        if req.url.path == "/api/transfer":
            return httpx.Response(self.transfer_status, json=self.transfer_json,
                                  headers={"Location": "https://redirect.invalid/"})
        self.fail(req.url.path)

    def batch_response(self, req):
        addresses = re.findall(r'read!\("([A-Za-z0-9]+)"\)', json.loads(req.content)["term"])
        exprs = [self.balance_tuple(address, self.amount) for address in reversed(addresses)]
        shard = "root" if str(req.url) == SFI_OBSERVER + "/api/explore-deploy" else self.shard
        return httpx.Response(200, json={"expr": exprs, "block": {"shardId": shard}})

    @staticmethod
    def balance_tuple(address, amount):
        return {"ExprTuple": {"data": [{"ExprString": {"data": address}}, {"ExprBigInt": {"data": amount}}]}}

    def view(self, number=1, profile="host"):
        return program.view(self.ctx, f"balances-{number}-{profile}", "unfold")

    def claim(self, revision, **changes):
        return program.act(self.ctx, "request-faucet", [], {"base_revision": revision,
                           "profile": "host", "signer": self.key} | changes)

    def save_faucet(self, url, *, login=None, clear=False, key="host", change=None, envelope_url=None):
        graph = program.view(self.ctx, None, "unfold")
        fields = self.wallet.networks()["host"].fields() | (change or {})
        params = dict(fields, profile=key, faucet_url=url, base_revision=graph["revision"])
        if clear:
            params["faucet_envelope"] = ""
        if login:
            public = serialization.load_der_public_key(base64.b64decode(graph["items"][0]["import_recipient"]))
            aes, nonce = os.urandom(32), os.urandom(12)
            binding = "\n".join((graph["revision"], key, envelope_url or url)).encode()
            payload = nonce + AESGCM(aes).encrypt(nonce, json.dumps(login).encode(), binding)
            params["faucet_envelope"] = ".".join(base64.b64encode(x).decode() for x in
                                                  (public.encrypt(aes, program._FAUCET_OAEP), payload))
        return program.act(self.ctx, "save-network", [], params)

    def test_custom_login_is_private_persistent_and_bound_to_the_url(self):
        url = "https://private-faucet.invalid"
        login = ["fixture-user", "fixture-password"]
        self.assertEqual(self.save_faucet(url, login=login)["status"], "done")
        visible = self.view()
        profile = visible["items"][0]["networks"][0]
        self.assertEqual(profile["faucet_url"], url + "/api/transfer")
        self.assertTrue(profile["has_faucet_login"])
        record = (self.wallet.vault / "network-default.json").read_text()
        self.assertEqual(set(json.loads(record)), {"name", "faucet_url", "faucet_auth"})
        for value in login:
            self.assertNotIn(value, json.dumps(visible))
            self.assertNotIn(value, record)
        self.assertNotIn("faucet_auth", profile)
        self.assertEqual(self.save_faucet(profile["faucet_url"], change={"name": "Trading"})["status"], "done")
        self.assertEqual(self.claim(self.view()["revision"])["status"], "done")
        req, = (r for r in self.calls if r.method == "POST")
        self.assertEqual(str(req.url), url + "/api/transfer")
        self.assertEqual(req.headers["Authorization"], "Basic " + base64.b64encode(b":".join(s.encode() for s in login)).decode())
        self.assertFalse(any("Authorization" in r.headers for r in self.calls if r.method == "GET"))
        self.assertEqual(self.save_faucet("https://another.invalid", login=login, envelope_url=url)["status"], "refused")
        self.assertEqual(self.save_faucet("https://another.invalid")["status"], "done")
        self.assertFalse(self.view()["items"][0]["networks"][0]["has_faucet_login"])
        balances._claims.clear()
        self.assertEqual(self.claim(self.view()["revision"])["status"], "done")
        self.assertNotIn("Authorization", self.calls[-1].headers)

    def test_anonymous_inherited_and_disabled_faucets(self):
        with patch.dict(os.environ, {"TESTNET_FAUCET_USER": "", "TESTNET_FAUCET_PASS": ""}):
            self.assertTrue(self.view()["items"][0]["balances"]["rows"][0]["faucet"])
            self.assertEqual(self.claim(self.view()["revision"])["status"], "done")
            self.assertNotIn("Authorization", self.calls[-1].headers)
        with patch.dict(os.environ, {"TESTNET_FAUCET_PASS": ""}):
            self.assertFalse(self.view()["items"][0]["balances"]["rows"][0]["faucet"])
        balances._claims.clear()
        self.assertEqual(self.save_faucet("")["status"], "done")
        self.assertFalse(self.view()["items"][0]["balances"]["rows"][0]["faucet"])
        self.assertEqual(self.claim(self.view()["revision"])["status"], "refused")
        self.assertEqual(self.save_faucet("inherit")["status"], "done")
        self.assertEqual(self.claim(self.view()["revision"])["status"], "done")
        self.assertIn("Authorization", self.calls[-1].headers)

    def test_sfi_default_explicit_and_disabled_faucets(self):
        fields = dict(name="SFI", chain="sfi-testnet", shard="root", observer=SFI_OBSERVER, validator=SFI_VALIDATOR)
        profile = self.save_faucet("inherit", key="", change=fields)["detail"]["profile"]
        for setting in ("inherit", "http://3.68.98.65:84/"):
            with self.subTest(setting=setting):
                self.assertEqual(self.save_faucet(setting, key=profile, change=fields)["status"], "done")
                saved = self.wallet.networks()[profile]
                self.assertEqual(saved.faucet_url, None if setting == "inherit" else SFI_FAUCET)
                view = self.view(profile=profile)
                row = next(r for r in view["items"][0]["balances"]["rows"] if r["network"] == profile)
                self.assertTrue(row["faucet"])
                self.assertEqual(row["symbol"], "SFI")
                self.assertEqual(self.claim(view["revision"], profile=profile)["detail"], self.transfer_json)
                req = self.calls[-1]
                self.assertEqual((req.method, str(req.url)), ("POST", "http://3.68.98.65:84/api/transfer"))
                self.assertEqual(json.loads(req.read()), {"to_address": row["address"]})
                self.assertNotIn("Authorization", req.headers)
                balances._claims.clear()
        self.assertEqual(self.save_faucet("", key=profile, change=fields)["status"], "done")
        view = self.view(profile=profile)
        row = next(r for r in view["items"][0]["balances"]["rows"] if r["network"] == profile)
        self.assertFalse(row["faucet"])
        self.assertEqual(self.claim(view["revision"], profile=profile)["status"], "refused")

    def test_sfi_faucet_override_follows_host_network_changes(self):
        env = dict(CHAIN_NETWORK_ID="sfi-testnet", CHAIN_SHARD_ID="root",
                   CHAIN_OBSERVER_URL=SFI_OBSERVER, CHAIN_DEPLOY_URL=SFI_VALIDATOR)
        with patch.dict(os.environ, env):
            self.assertEqual(self.save_faucet(SFI_FAUCET)["status"], "done")
        self.assertIsNone(self.wallet.networks()["host"].faucet_url)
        self.assertEqual(self.claim(self.view()["revision"])["status"], "done")
        self.assertEqual(self.calls[-1].url.host, "faucet.invalid")
        with patch.dict(os.environ, env):
            self.assertEqual(self.wallet.networks()["host"].faucet_url, SFI_FAUCET)

    def test_sfi_http_faucets_allow_custom_hosts_but_require_https_for_login(self):
        fields = dict(name="SFI", chain="sfi-testnet", shard="root", observer=SFI_OBSERVER, validator=SFI_VALIDATOR)
        site = "http://3.68.98.65:84"
        for path in ("", "/", "/api", "/api/", "/api/transfer", "/api/transfer/"):
            self.assertEqual(faucet_endpoint(site + path, allow_http=True), SFI_FAUCET)
        self.assertEqual(faucet_endpoint("http://3.68.98.65:85/", allow_http=True),
                         "http://3.68.98.65:85/api/transfer")
        self.assertEqual(faucet_endpoint("http://example.org:84/", allow_http=True),
                         "http://example.org:84/api/transfer")
        for url in (site + "/?token=x", site + "/#test", "http://user:pw@3.68.98.65:84/"):
            with self.subTest(url=url), self.assertRaises(WalletError):
                faucet_endpoint(url, allow_http=True)
        self.assertEqual(self.save_faucet(site)["status"], "refused")
        self.assertEqual(self.save_faucet(site, key="", change=fields, login=["qa", "test"])["status"], "refused")
        key = self.save_faucet(site, key="", change=fields)["detail"]["profile"]
        with self.assertRaises(WalletError):
            balances.request_faucet(self.wallet.networks()[key], self.key, login=("qa", "test"))
        with self.assertRaises(WalletError):
            self.wallet.save_network(key, self.wallet.networks()["host"].fields(),
                                     revision=network_revision(self.wallet.networks()))
        self.assertFalse(any(req.method == "POST" for req in self.calls))
        alternate = fields | {"name": "SFI alternate"}
        custom = self.save_faucet("http://sfi-faucet.invalid:8080/", key="", change=alternate)
        self.assertEqual(custom["status"], "done")
        self.assertEqual(self.wallet.networks()[custom["detail"]["profile"]].faucet_url,
                         "http://sfi-faucet.invalid:8080/api/transfer")

    def test_network_specific_faucet_and_login_removal(self):
        key = self.save_faucet("https://shard-faucet.invalid/api/transfer", login=["qa", "test"], key="",
                               change={"name": "Second network"})["detail"]["profile"]
        self.assertEqual(self.save_faucet("https://shard-faucet.invalid/api", clear=True, key=key,
                                         change={"name": "Second network"})["status"], "done")
        profiles = self.wallet.networks()
        self.assertFalse(profiles[key].faucet_auth)
        local = profiles[key].fields() | dict(chain="lab", shard="main", observer="http://127.0.0.1:40453",
                                               validator="http://127.0.0.1:40413")
        self.wallet.save_network(key, local, revision=network_revision(profiles))
        with patch.object(balances, "_status", return_value={"networkId": "lab", "shardId": "main"}):
            self.assertEqual(self.claim(self.view()["revision"], profile=key)["status"], "done")
        self.assertEqual(str(self.calls[-1].url), "https://shard-faucet.invalid/api/transfer")
        self.assertNotIn("authorization", self.calls[-1].headers)

    def test_personal_faucets_use_public_tls_destination_and_reject_private_answers(self):
        for addr in ("127.0.0.1", "::1", "10.0.0.2", "::ffff:127.0.0.1"):
            with patch("socket.getaddrinfo", return_value=[(0, 0, 0, "", (addr, 443))]), self.assertRaises(WalletError):
                public_destination("https://faucet.example/api/transfer")
        with patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                                                       ("93.184.216.34", 8443))]):
            target, options = public_destination("https://faucet.example:8443/path/transfer")
        self.assertEqual(str(target), "https://93.184.216.34:8443/path/transfer")
        self.assertEqual(options["headers"]["Host"], "faucet.example:8443")
        self.assertEqual(options["extensions"]["sni_hostname"], "faucet.example")

    def test_personal_observer_reads_pin_the_checked_address(self):
        profile_key = "personal-" + "1" * 24
        fields = dict(name="Remote", chain="ASItestnet", shard="testnet",
                      observer="https://observer.rebind.test:8443",
                      validator="https://validator.public.test:8444")
        profile = NetworkProfile.parse(fields)
        page = SimpleNamespace(entries=[(self.key, "Trader")], number=1, pages=1, count=1)
        observer_lookups = 0

        def rebind_after_pin(host, port, **kwargs):
            nonlocal observer_lookups
            if host == "observer.rebind.test":
                observer_lookups += 1
                address = "93.184.216.34" if observer_lookups <= 2 else "127.0.0.1"
            else:
                address = "8.8.8.8"
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (address, port))]

        with patch("omega_chain_wallet.faucets.socket.getaddrinfo", side_effect=rebind_after_pin):
            batch = balances.balance_page(page, {profile_key: profile}, profile_key)

        self.assertEqual(batch["rows"][0]["amount"], self.amount)
        self.assertEqual(observer_lookups, 2)  # A third lookup would have returned loopback.
        self.assertEqual([req.url.host for req in self.calls], ["93.184.216.34", "93.184.216.34"])
        self.assertTrue(all(req.headers["Host"] == "observer.rebind.test:8443" for req in self.calls))
        self.assertTrue(all(req.extensions["sni_hostname"] == "observer.rebind.test" for req in self.calls))

    def test_personal_observer_rejects_rebinding_to_loopback_before_request(self):
        profile_key = "personal-" + "2" * 24
        fields = dict(name="Remote", chain="ASItestnet", shard="testnet",
                      observer="https://observer.rebind.test:8443",
                      validator="https://validator.public.test:8444")
        profile = NetworkProfile.parse(fields)
        page = SimpleNamespace(entries=[(self.key, "Trader")], number=1, pages=1, count=1)
        observer_lookups = 0

        def rebind_after_check(host, port, **kwargs):
            nonlocal observer_lookups
            if host == "observer.rebind.test":
                observer_lookups += 1
                address = "93.184.216.34" if observer_lookups == 1 else "127.0.0.1"
            else:
                address = "8.8.8.8"
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (address, port))]

        with patch("omega_chain_wallet.faucets.socket.getaddrinfo", side_effect=rebind_after_check):
            batch = balances.balance_page(page, {profile_key: profile}, profile_key)

        self.assertIn("must resolve to public addresses", batch["rows"][0]["error"])
        self.assertEqual(observer_lookups, 2)
        self.assertFalse(self.calls)

    def test_personal_faucet_status_uses_pinned_observer(self):
        fields = dict(name="Remote", chain="ASItestnet", shard="testnet",
                      observer="https://observer.rebind.test:8443",
                      validator="https://validator.public.test:8444")
        profile = replace(NetworkProfile.parse(fields), faucet_url="https://faucet.invalid/api/transfer",
                          pin_endpoints=True)
        lookups = 0

        def rebind_after_pin(host, port, **kwargs):
            nonlocal lookups
            if host == "observer.rebind.test":
                lookups += 1
                address = "93.184.216.34" if lookups == 1 else "127.0.0.1"
            else:
                address = "8.8.8.8"
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (address, port))]

        with patch("omega_chain_wallet.faucets.socket.getaddrinfo", side_effect=rebind_after_pin):
            self.assertEqual(balances.request_faucet(profile, self.key), self.transfer_json["deploy_id"])

        self.assertEqual(lookups, 1)  # The follow-up lookup would have returned loopback.
        self.assertEqual(self.calls[0].url.host, "93.184.216.34")
        self.assertEqual(self.calls[0].headers["Host"], "observer.rebind.test:8443")
        self.assertEqual(self.calls[0].extensions["sni_hostname"], "observer.rebind.test")
        self.assertEqual(self.calls[1].url.host, "faucet.invalid")

    def test_shared_login_stays_on_host_when_members_claim(self):
        self.assertEqual(self.save_faucet("https://shared.invalid", login=["shared-user", "shared-pass"])["status"], "done")
        identity = {"kind": "person", "local_operator": False, "route": "operator", "role": "member",
                    "principal": "user:alice", "swarm_id": "alpha"}
        self.ctx = SimpleNamespace(viewer=identity, actor=identity.copy(), swarm_id="alpha",
                                   swarm={"name": "Shared", "owner": "user:owner"})
        alice_key = Wallet.from_env(principal="user:alice").generate("Personal")
        graph = self.view()
        self.assertNotIn("faucet_url", graph["items"][0]["networks"][0])
        self.assertNotIn("shared-pass", str(graph))
        self.assertEqual(self.claim(graph["revision"], signer=alice_key)["status"], "done")
        self.assertEqual(self.calls[-1].url.host, "shared.invalid")
        self.assertEqual(self.calls[-1].headers["Authorization"], "Basic " + base64.b64encode(b"shared-user:shared-pass").decode())
        self.assertEqual(self.save_faucet("https://another.invalid", clear=True)["status"], "refused")

    def test_invalid_faucet_config_and_environment_endpoint_change(self):
        for url in ("http://example.org", "https://user:pw@example.org", "https://example.org/?token=x"):
            self.assertEqual(self.save_faucet(url)["status"], "refused")
        self.assertEqual(self.save_faucet("https://example.org", login=["missing-pass", ""])["status"], "refused")
        del os.environ["TESTNET_FAUCET_USER"]
        del os.environ["TESTNET_FAUCET_PASS"]
        with patch.object(balances, "dotenv_values", return_value=ENV), patch.dict(
                os.environ, {"TESTNET_FAUCET_URL": "https://changed.invalid"}):
            self.assertEqual(balances._faucet_settings(), ("https://changed.invalid/api", None, None))

    def test_exact_balance_address_and_isolated_network_failure(self):
        local = self.wallet.save_network(None, {"name": "Local", "chain": "local", "shard": "root",
                                 "observer": "http://127.0.0.1:40453", "validator": "http://127.0.0.1:40413"},
                                 revision=network_revision(self.wallet.networks()))
        good, = self.view()["items"][0]["balances"]["rows"]
        self.assertEqual({req.url.host for req in self.calls}, {"rpc.testnet.asichain.io"})
        self.calls.clear()
        bad, = self.view(profile=local)["items"][0]["balances"]["rows"]
        self.assertEqual({req.url.host for req in self.calls}, {"127.0.0.1"})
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
        for focus in ("balances-1", "balances-1-", "balances-1-personal-" + "0" * 24, "balances-1-https://example.org"):
            self.assertNotIn("balances", program.view(self.ctx, focus, "unfold")["items"][0])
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
        batches = [self.view(n)["items"][0]["balances"] for n in range(1, 5)]
        self.assertEqual([b["number"] for b in batches], [1, 2, 3, 4])
        self.assertTrue(all(b["pages"] == 4 and b["total"] == 34 for b in batches))
        self.assertEqual([r.url.path for r in self.calls], ["/api/status", "/api/explore-deploy"] * 4)
        self.assertTrue(all(row["amount"] == self.amount for b in batches for row in b["rows"]))
        self.assertEqual({r["key"] for b in batches for r in b["rows"]}, set(self.wallet.public_keys()))
        self.assertEqual({r["network"] for b in batches for r in b["rows"]}, {"host"})
        self.assertEqual(self.view(999)["items"][0]["balances"], batches[-1])
        self.assertEqual(len(batches[-1]["rows"]), 4)

    def test_batch_matches_addresses_and_preserves_partial_results(self):
        addresses = [balances.native_address(self.key)]
        for i in range(2, 6):
            addresses.append(balances.native_address(self.wallet.import_secret(i.to_bytes(32, "big"))))
        response = {"expr": [self.balance_tuple(addresses[3], "0"), self.balance_tuple(addresses[1], "22"),
                             self.balance_tuple(addresses[0], self.amount), self.balance_tuple(addresses[1], "23"),
                             self.balance_tuple(addresses[2], "-8")], "block": {"shardId": self.shard}}
        with patch.object(self, "batch_response", return_value=httpx.Response(200, json=response)):
            rows = {r["address"]: r for r in self.view()["items"][0]["balances"]["rows"]}
        self.assertEqual(rows[addresses[0]]["amount"], self.amount)
        self.assertEqual(rows[addresses[3]]["amount"], "0")
        for i in (1, 2, 4):
            self.assertIsNone(rows[addresses[i]]["amount"])
            self.assertIn("invalid balance", rows[addresses[i]]["error"])

    def test_sfi_reads_ten_signers_with_one_status_check_and_batch(self):
        fields = dict(name="SFI", chain="sfi-testnet", shard="root", observer=SFI_OBSERVER, validator=SFI_VALIDATOR)
        profile = self.save_faucet("inherit", key="", change=fields)["detail"]["profile"]
        keys = {self.key} | {self.wallet.import_secret(i.to_bytes(32, "big")) for i in range(2, 11)}
        self.calls.clear()
        # A slow status check leaves only the remaining page budget for the query.
        with patch.object(balances, "monotonic", side_effect=[100, 145]):
            root = self.view(1, profile)["items"][0]
        page = root["balances"]
        self.assertEqual(page["pages"], 1)
        self.assertEqual({row["key"] for row in page["rows"]}, keys)
        self.assertTrue(all(row["amount"] == self.amount and row["error"] is None for row in page["rows"]))
        self.assertEqual([r.url.path for r in self.calls], ["/api/status", "/api/explore-deploy"])
        self.assertEqual([r.extensions["timeout"]["read"] for r in self.calls], [60, 75])
        profiles = {p["id"]: p for p in root["networks"]}
        self.assertGreater(profiles[profile]["balance_view_timeout_ms"], balances.SFI_PAGE_SECONDS * 1000)
        self.assertNotIn("balance_view_timeout_ms", profiles["host"])

    def test_sfi_reports_which_observer_read_timed_out(self):
        fields = dict(name="SFI", chain="sfi-testnet", shard="root", observer=SFI_OBSERVER, validator=SFI_VALIDATOR)
        profile = self.save_faucet("inherit", key="", change=fields)["detail"]["profile"]
        self.wallet.import_secret((2).to_bytes(32, "big"))
        with patch.object(balances, "_status", side_effect=httpx.ReadTimeout("slow status")):
            self.calls.clear()
            rows = self.view(1, profile)["items"][0]["balances"]["rows"]
            self.assertTrue(all(r["error"] == "Observer timed out checking network status." for r in rows))
            self.assertFalse(self.calls)
        with patch.object(self, "batch_response", side_effect=httpx.ReadTimeout("slow query")):
            rows = self.view(1, profile)["items"][0]["balances"]["rows"]
            self.assertTrue(all(r["error"] == "Observer timed out reading the balance batch." for r in rows))
            self.assertEqual([r.url.path for r in self.calls], ["/api/status", "/api/explore-deploy"])

    def test_rate_limited_batch_retries_once_without_per_address_requests(self):
        self.wallet.import_secret((2).to_bytes(32, "big"))
        with patch.object(self, "batch_response", return_value=httpx.Response(429)), patch.object(balances, "sleep") as wait:
            rows = self.view()["items"][0]["balances"]["rows"]
        self.assertEqual([r.url.path for r in self.calls], ["/api/status", "/api/explore-deploy", "/api/explore-deploy"])
        wait.assert_called_once_with(1)
        self.assertTrue(all(r["error"] == "Observer busy. Refresh to try again." for r in rows))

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
        transfers = [r for r in self.calls if r.method == "POST" and r.url.path == "/api/transfer"]
        self.assertEqual([json.loads(r.content)["to_address"] for r in transfers],
                         [balances.native_address(keys[0]), balances.native_address(other)])

    def test_faucet_reports_observer_and_eligibility_failures_separately(self):
        fields = dict(name="SFI", chain="sfi-testnet", shard="root", observer=SFI_OBSERVER, validator=SFI_VALIDATOR)
        profile = self.save_faucet("inherit", key="", change=fields)["detail"]["profile"]
        revision = self.view(profile=profile)["revision"]
        self.transfer_status = 400
        diagnostic = "error sending request for url (http://private-node/with-secret)"
        threshold = "Address balance must be strictly below the pre-claim eligibility threshold."
        for error, details, expected in (
                ("FAUCET: Balance retrieval failed", diagnostic, "could not read"),
                ("Validation Error", "FAUCET: Unable to parse existing balance for address", "could not read"),
                ("Validation Error", "Address balance exceeds faucet eligibility threshold", "balance limit"),
                (threshold, threshold, "balance limit"),
                ("FAUCET: Transfer failed", diagnostic, "transfer failure"),
                ("FAUCET: Transfer failed", "Insufficient funds in faucet wallet", "refill"),
                ("Validation Error", "Address must start with 1111", "address format"),
                (["unexpected"], {"details": diagnostic}, "HTTP 400")):
            with self.subTest(error=error, details=details):
                balances._claims.clear()
                self.calls.clear()
                self.transfer_json = {"error": error, "details": details, "deploy_id": "aa" * 64}
                result = self.claim(revision, profile=profile)
                self.assertEqual(result["status"], "refused")
                self.assertIn(expected, result["message"])
                self.assertNotIn("private-node", result["message"])
                self.assertIn("recently", self.claim(revision, profile=profile)["message"])
                self.assertEqual(sum(r.method == "POST" for r in self.calls), 1)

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
