import os
import socket
import sys
from dataclasses import replace
from ipaddress import ip_address
from pathlib import Path
from tempfile import TemporaryDirectory
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import patch

from omega_chain_wallet import NO_ASSIGNMENT, Wallet, WalletChanged, WalletError, network_revision
from omega_chain_wallet.deploy import prepare_assigned_deploy, prepare_deploy, prepare_operator_deploy
from omega_chain_wallet.networks import NetworkProfile, PUBLIC_RPC, resolve_network


class NetworkTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        env = patch.dict(os.environ, {"OMEGA_CHAIN_WALLET_DIR": str(root / "records"),
                                      "OMEGA_CHAIN_WALLET_CONFIG_DIR": str(root / "config")})
        env.start()
        self.addCleanup(env.stop)
        self.wallet = Wallet.from_env()
        self.fields = dict(name="Lab", chain="labnet", shard="root", observer="http://127.0.0.1:40953",
                           validator="http://127.0.0.1:40913")
        self.ctx = SimpleNamespace(swarm_id="alpha", actor={"swarm_id": "alpha", "kind": "mind",
                                                            "route": "agent", "id": "trader"})

    def revision(self):
        return network_revision(self.wallet.networks())

    def assign(self, mind, signer, network):
        self.wallet.assign("alpha", mind, signer, network=network, revision=self.wallet.assignments("alpha").revision)

    def test_inheritance_restart_and_in_use_deletion(self):
        rev = self.revision()
        key = self.wallet.save_network(None, self.fields, revision=rev)
        with self.assertRaises(WalletChanged):
            self.wallet.save_network(key, self.fields, revision=rev)
        self.wallet.initialize()
        signer = self.wallet.generate()
        self.assign(None, None, key)
        self.assign("trader", signer, None)
        self.assertEqual(Wallet.from_env().selection_for_context(self.ctx), (signer, NetworkProfile.parse(self.fields)))
        self.assign("trader", signer, "host")
        self.assertEqual(self.wallet.selection_for_context(self.ctx), (signer, NetworkProfile.host()))
        self.wallet.assign("alpha", "trader", None, revision=self.wallet.assignments("alpha").revision)
        self.assertEqual(self.wallet.selection_for_context(self.ctx), (None, NetworkProfile.host()))
        self.assign("trader", NO_ASSIGNMENT, key)
        self.assign(None, None, None)
        with self.assertRaisesRegex(WalletError, "No assignment"):
            self.wallet.selection_for_context(self.ctx)
        with self.assertRaisesRegex(WalletError, "is assigned"):
            self.wallet.remove_network(key, revision=self.revision())
        self.assign("trader", None, None)
        self.wallet.remove_network(key, revision=self.revision())
        self.assertEqual(list(self.wallet.networks()), ["host"])
        with self.assertRaises(WalletError):
            self.assign(None, signer, key)
        self.assertEqual(self.wallet.selection_for_context(self.ctx), (None, None))

    def test_endpoint_validation_and_stale_assignment(self):
        for updates in ({"observer": "ftp://example.com"}, {"validator": "http://user@localhost"},
                        {"validator": "http://localhost:436/a/../p"}, {"name": ""},
                        {"observer": "http://127.0.0.1/?secret=x"}):
            with self.subTest(updates=updates), self.assertRaises(WalletError):
                self.wallet.save_network(None, self.fields | updates, revision=self.revision())
        key = self.wallet.save_network(None, self.fields, revision=self.revision())
        rev = self.revision()
        self.wallet.save_network(key, self.fields | {"name": "Research"}, revision=rev)
        with self.assertRaises(WalletChanged):
            self.wallet.assign("alpha", None, None, network=key, revision=self.wallet.assignments("alpha").revision,
                               networks_revision=rev)
        with self.assertRaises(WalletError):
            self.wallet.remove_network("host", revision=self.revision())
        self.assertIsNone(self.wallet.assignments("alpha").network)

    def test_custom_connection_is_available_to_personal_and_shared_profiles(self):
        fields = self.fields | {"observer": "https://93.184.216.34:8443/alpha/read/api/",
                                "validator": "https://93.184.216.34:8444/alpha/write/api"}
        member = Wallet.from_env(principal="user:alice")
        personal = member.save_network(None, fields | {"name": "My network"}, revision=network_revision(member.networks()))
        shared = self.wallet.save_network(None, fields, revision=self.revision())
        expected = ("https://93.184.216.34:8443/alpha/read", "https://93.184.216.34:8444/alpha/write")
        for key in (shared, personal):
            p = member.networks()[key]
            self.assertEqual((p.observer, p.validator), expected)
        self.assertEqual(resolve_network(member.networks(), personal), member.networks()[personal])
        mixed = member.save_network(None, fields | {"name": "Mixed pair", "validator": "https://8.8.8.8"},
                                    revision=network_revision(member.networks()))
        self.assertEqual(member.networks()[mixed].validator, "https://8.8.8.8")

    def test_personal_rpc_rejects_nonpublic_addresses_on_save_and_use(self):
        member = Wallet.from_env(principal="user:alice")
        blocked = (
            "http://127.0.0.1:40953",
            "http://10.0.0.5:8080",
            "http://169.254.169.254",
            "http://[::1]:8080",
            "http://0.0.0.0:40453",
            "http://private-rpc.example.test:8080",
        )

        def fake_getaddrinfo(host, port, *args, **kwargs):
            address = "10.0.0.5" if host == "private-rpc.example.test" else host
            parsed = ip_address(address)
            family = socket.AF_INET6 if parsed.version == 6 else socket.AF_INET
            sockaddr = ((str(parsed), port, 0, 0) if family == socket.AF_INET6
                        else (str(parsed), port))
            return [(family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr)]

        for index, endpoint in enumerate(blocked):
            fields = {"name": f"Blocked {index}", "chain": "labnet", "shard": "root",
                      "observer": endpoint, "validator": "http://8.8.8.8:8080"}
            with self.subTest(endpoint=endpoint):
                with patch("omega_chain_wallet.faucets.socket.getaddrinfo", side_effect=fake_getaddrinfo):
                    with self.assertRaisesRegex(WalletError, "must resolve to public addresses"):
                        member.save_network(None, fields, revision=network_revision(member.networks()))

                key = "personal-" + f"{index:024x}"
                profile = NetworkProfile.parse(fields)
                with patch("omega_chain_wallet.faucets.socket.getaddrinfo", side_effect=fake_getaddrinfo):
                    with self.assertRaisesRegex(WalletError, "must resolve to public addresses"):
                        resolve_network({key: profile}, key)

    def test_personal_standard_local_and_operator_shared_pairs_still_save(self):
        member = Wallet.from_env(principal="user:alice")
        local = {"name": "Local shard", "chain": "labnet", "shard": "root",
                 "observer": "http://127.0.0.1:40453", "validator": "http://127.0.0.1:40413"}
        local_key = member.save_network(None, local, revision=network_revision(member.networks()))
        self.assertEqual(resolve_network(member.networks(), local_key), NetworkProfile.parse(local))

        shared = self.fields | {"name": "Operator shared"}
        self.wallet.save_network(None, shared, revision=self.revision())
        personal_shared = shared | {"name": "Member copy"}
        shared_key = member.save_network(None, personal_shared,
                                         revision=network_revision(member.networks()))
        self.assertEqual(resolve_network(member.networks(), shared_key), NetworkProfile.parse(personal_shared))

    def test_assigned_personal_deploy_requires_pinned_chain_tools(self):
        profile = replace(NetworkProfile.parse(self.fields | {
            "observer": "https://observer.example", "validator": "https://validator.example"}),
                          pin_endpoints=True)
        wallet = SimpleNamespace(selection_for_context=lambda ctx: (None, profile))
        old_chain_tools = ModuleType("omega_chain_deploy")
        old_chain_tools.Deployer = lambda **kwargs: SimpleNamespace()
        with patch("omega_chain_wallet.deploy.Wallet.from_env", return_value=wallet), \
                patch.dict(sys.modules, {"omega_chain_deploy": old_chain_tools}):
            with self.assertRaisesRegex(WalletError, "DNS-pinned chain-tools support"):
                prepare_assigned_deploy(self.ctx, "Nil")

    def test_sfi_profile_saves_and_reopens_for_operator_and_member(self):
        fields = dict(name="SFI testnet", chain="sfi-testnet", shard="root",
                      observer="http://3.68.98.65:83", validator="http://3.68.98.65:80/validator")
        for principal in ("user:alice", None):
            wallet = Wallet.from_env(principal=principal)
            key = wallet.save_network(None, fields, revision=network_revision(wallet.networks()))
            saved = Wallet.from_env(principal=principal).networks()[key]
            self.assertEqual(saved.fields(), fields | {"validator": "http://3.68.98.65:80"})
        for changes in ({"chain": "ASItestnet"}, {"shard": "testnet"}):
            with self.subTest(changes=changes), self.assertRaises(WalletError):
                NetworkProfile.parse(fields | changes)
        devnet = dict(name="SFI devnet", chain="sfi-devnet", shard="root",
                      observer="http://3.68.98.65:86", validator="http://3.68.98.65:87")
        member = Wallet.from_env(principal="user:alice")
        key = member.save_network(None, devnet, revision=network_revision(member.networks()))
        self.assertEqual(member.networks()[key].fields(), devnet)

    def test_edit_default_network_and_restore_host_settings(self):
        original = NetworkProfile.host()
        saved = self.wallet.save_network(None, self.fields, revision=self.revision())
        self.assign("trader", None, saved)
        revision = self.revision()
        override = self.fields | {"name": "Swarm connection", "chain": "othernet"}
        self.assertEqual(self.wallet.save_network("host", override, revision=revision), "host")
        fresh = Wallet.from_env()
        self.assertEqual(fresh.networks()["host"], NetworkProfile.parse(override))
        self.assertEqual(fresh.selection_for_context(self.ctx)[1], NetworkProfile.parse(self.fields))
        self.assign("trader", None, None)
        self.assertEqual(fresh.selection_for_context(self.ctx)[1], NetworkProfile.parse(override))
        self.assign("trader", None, "host")
        self.assertEqual(fresh.selection_for_context(self.ctx)[1], NetworkProfile.parse(override))
        with self.assertRaises(WalletChanged):
            self.wallet.save_network("host", original.fields(), revision=revision)
        self.wallet.save_network("host", original.fields(), revision=self.revision())
        self.assertEqual(fresh.selection_for_context(self.ctx)[1], original)
        self.assign("trader", None, None)
        self.assertEqual(fresh.selection_for_context(self.ctx), (None, None))
        self.assertIn(saved, fresh.networks())

    def test_renaming_default_follows_host_connection(self):
        empty_host = {"CHAIN_NETWORK_ID": "", "CHAIN_SHARD_ID": "",
                      "CHAIN_OBSERVER_URL": "", "CHAIN_DEPLOY_URL": ""}
        with patch.dict(os.environ, empty_host):
            self.assertEqual(NetworkProfile.host().fields(), {
                "name": "Hive network", "chain": "ASItestnet", "shard": "testnet",
                "observer": PUBLIC_RPC, "validator": PUBLIC_RPC + "/validator"})
        original = NetworkProfile.host()
        self.wallet.save_network("host", original.fields() | {"name": "Treasury"}, revision=self.revision())
        with patch.dict(os.environ, {"CHAIN_NETWORK_ID": "second", "CHAIN_SHARD_ID": "other",
                                     "CHAIN_OBSERVER_URL": self.fields["observer"],
                                     "CHAIN_DEPLOY_URL": self.fields["validator"]}):
            self.assertEqual(self.wallet.networks()["host"].chain, "second")
            self.assertEqual(self.wallet.networks()["host"].name, "Treasury")
            self.assertEqual(self.wallet.selection_for_context(self.ctx), (None, None))
            self.wallet.save_network("host", NetworkProfile.host().fields(), revision=self.revision())
        self.assertEqual(self.wallet.networks()["host"], original)

    def test_partial_host_config_keeps_legacy_defaults(self):
        with patch.dict(os.environ, {"CHAIN_NETWORK_ID": "labnet"}, clear=True):
            self.assertEqual(NetworkProfile.host().fields(), {
                "name": "Hive network", "chain": "labnet", "shard": "root",
                "observer": "http://127.0.0.1:40453", "validator": "http://127.0.0.1:40413"})
        with patch.dict(os.environ, {"CHAIN_OBSERVER_URL": "http://127.0.0.1:40453",
                                     "CHAIN_DEPLOY_URL": "http://127.0.0.1:40413"}, clear=True):
            self.assertEqual(NetworkProfile.host().fields(), {
                "name": "Hive network", "chain": "testnet", "shard": "root",
                "observer": "http://127.0.0.1:40453", "validator": "http://127.0.0.1:40413"})

    def test_bound_and_routable_deploys(self):
        try:
            from omega_chain_deploy import Deployer
        except ModuleNotFoundError:
            self.skipTest("requires the optional chain-tools host adapter")
        key = self.wallet.save_network(None, self.fields, revision=self.revision())
        self.wallet.initialize()
        signer = self.wallet.generate()
        self.assign(None, signer, key)
        host = Deployer()
        with patch.object(host, "prepare") as prepare, self.assertRaisesRegex(WalletError, "assigned network differs"):
            prepare_deploy(self.ctx, host, "Nil")
        prepare.assert_not_called()
        status = {"networkId": "labnet", "shardId": "root", "isReady": True, "isReadOnly": False, "minPhloPrice": 1}
        with patch.object(Deployer, "request", side_effect=[status, {"blockNumber": 7}]) as http:
            writer, signed = prepare_assigned_deploy(self.ctx, "Nil")
        self.assertEqual([c.args[0] for c in http.call_args_list], ["status", "last-finalized-block?view=summary"])
        self.assertEqual((writer.network, writer.shard, writer.base, writer.observer.observer),
                         ("labnet", "root", self.fields["validator"], self.fields["observer"]))
        self.assertEqual(signed["deployer"], signer)
        self.assertEqual(signed["data"]["validAfterBlockNumber"], 7)
        with patch.object(writer, "prepare", return_value=signed):
            self.assertEqual(prepare_deploy(self.ctx, writer, "Nil", required=signer, owner_only=True), signed)

    def test_operator_deploy_requires_local_actor_saved_connection_and_enabled_signer(self):
        key = self.wallet.save_network(None, self.fields, revision=self.revision())
        operator = SimpleNamespace(swarm_id="alpha", actor={"swarm_id": "alpha", "kind": "person",
                                                           "route": "operator", "local_operator": True})
        writer = SimpleNamespace(network="labnet", shard="root", base=self.fields["validator"],
                                 observer=SimpleNamespace(observer=self.fields["observer"]))
        for ctx in (self.ctx, SimpleNamespace(**(vars(operator) | {"read_only": True})),
                    SimpleNamespace(swarm_id="beta", actor=operator.actor),
                    SimpleNamespace(swarm_id="alpha", actor=operator.actor | {"local_operator": False})):
            with self.subTest(ctx=ctx), self.assertRaises(WalletError):
                prepare_operator_deploy(ctx, writer, "Nil", network=key)
        with self.assertRaisesRegex(WalletError, "saved network"):
            prepare_operator_deploy(operator, writer, "Nil", network=self.fields["observer"])
        self.wallet.save_network(key, self.fields | {"validator": "http://127.0.0.1:41913"}, revision=self.revision())
        with self.assertRaisesRegex(WalletError, "selected wallet network changed"):
            prepare_operator_deploy(operator, writer, "Nil", network=key)
        self.assign(None, NO_ASSIGNMENT, "host")
        with self.assertRaisesRegex(WalletError, "No assignment"):
            prepare_operator_deploy(operator, writer, "Nil", network=key)
