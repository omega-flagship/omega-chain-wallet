# ASI:chain Wallet

ASI:chain Wallet stores the Hive host’s F1R3node secp256k1 deploy signers. In **Apps → ASI:chain Wallet**, the Signers table lists each signer’s name and ASI wallet address. Use the copy button beside the address to copy it. Each signer’s **⋯** menu can show or copy its full uncompressed public key. Sign in with your Hive account to generate, import and rename your own signers. Your signer list follows your account across swarms. The local operator manages the host’s existing signers in a separate list. Deploy signing runs on the host.

## Manage signers in OmegaHive

Open **Apps → ASI:chain Wallet → Signers** after initializing the host wallet.

- **Generate key** creates a new secp256k1 signer on the host. You can enter a name before saving. A new signer starts unfunded.
- **Import key** accepts a 64-digit hex private key in a masked field. The browser encrypts it for the wallet process using Web Crypto RSA-OAEP with SHA-256. Use HTTPS or localhost. A Hive restart rotates the import recipient. Refresh the app if an import was interrupted. For encrypted F1R3node PKCS#8 files, use the host CLI below.
- **Rename** adds, changes or clears a signer’s name in your wallet. The local operator can also rename signers added through the CLI. Importing an existing key preserves its name unless you supply another one. The app reports when a duplicate import changes the name.

Your account sees the names in your personal signer list. The host stores them in owner-only `.name` files alongside the encrypted records. A name identifies a signer in the interface. Chain integrations continue to select it by its public key. A personal signer list holds up to 32 signers. Generate and import refuse a new signer past that limit; re-importing a signer you already hold still works. Host signers are not counted.

## Configure ASI:chain networks

Sign in and open **Networks → Add network** to save a personal network. Choose a preset, enter a name, check the chain and shard IDs, and click **Save network**. Personal networks follow your Hive account across swarms. They appear in **Native Balances** and in the network selector when you assign your signer to a mind. You can edit your own profiles or remove them after clearing their assignments. A mind that has left a swarm you own cannot be cleared from **Assignments**. Remove the profile while that swarm is open: the wallet clears the departed mind's network and sets its signer to **No assignment**, so it cannot sign with another signer if it returns. A mind that is still in the swarm keeps its assignment, even if it is hidden from you. If another swarm still assigns the profile, the wallet keeps the profile and says so. Open that swarm and remove the profile again; it is removed once no assignment names it. Choosing **No assignment** for a mind works even if its network is no longer available.

Personal profiles support the ASI public testnet, the standard local shard ports (observer 40453 and validator 40413), and local observer/validator pairs configured in shared profiles. Local addresses refer to the Hive host. If the operator retires a custom connection, edit your profile to use a current pair.

In **Networks**, the local operator can see the Hive service’s configured chain, shard, observer URL and validator URL. **Add network** starts from a local shard or the ASI public testnet. Give the profile a name and save its connection settings. Local nodes use loopback HTTP. The ASI public preset pairs its HTTPS observer and validator. Adding a profile stores settings without sending a transaction.

Profiles added by the local operator are shared with all accounts. Editing a profile applies to its assignments on their next use. Remove an unused profile from the list. Click **Edit** on a network you manage to change its name or connection settings. The **Wallet default** row starts with the Hive service’s connection. Editing only its name keeps it connected to the Hive service. Saving different connection settings changes the default used by wallet-backed actions across swarms. To follow the Hive service again, click **Edit → Use Hive settings → Save network**.

## Native balances and faucets

Open **Apps → ASI:chain Wallet → Native Balances** while signed in. Each row shows the ASI address and native balance for one of your signers on one configured network. Use **Refresh** to read current balances. Larger wallets have multiple pages. The host checks the observer's network and shard, reads its published token precision, and queries `/api/balance/<address>`. If the observer omits token precision, the wallet shows exact atomic units. An unreachable observer produces an error on its own rows.

In **Networks → Add network** or **Edit**, choose a faucet setting for the profile.

- **Hive default (ASI public testnet)** uses the Hive service’s testnet faucet when the profile points to the ASI public testnet. Existing profiles use this setting.
- **No faucet** disables funding requests for this profile. Native balances are still available.
- **Custom faucet** accepts an HTTPS site, API base, or full transfer URL. A site such as `https://faucet.example` uses `/api/transfer`. Choose **No authentication** for a public faucet or **Set username and password** for HTTP Basic authentication. Personal faucet URLs must resolve to public addresses.

The browser encrypts the login for the wallet host, which stores it encrypted with the wallet’s wrapping key. On a later edit, **Keep saved login** preserves it. To remove the login, choose **No authentication** and save. Changing the faucet URL clears the previous login.

In **Native Balances**, **Faucet** requests funds for the address on that network row. The host posts `{"to_address":"…"}` to the transfer endpoint and shows the returned `deploy_id`. Requests have a one-minute cooldown per account and address. Refresh after finalization to read the new balance.

To configure the Hive default, set `TESTNET_FAUCET_URL` on the Hive service or in the wallet checkout’s ignored `.env` file for an editable installation. If the faucet requires a login, also set `TESTNET_FAUCET_USER` and `TESTNET_FAUCET_PASS`. Service variables take precedence. Custom network profiles use their own authentication settings.

## Choose a signer and network for a swarm or mind

Open **Apps → ASI:chain Wallet → Assignments** in a swarm you own. Switch swarms using **Ω → Works in**. Click **Assign** beside a visible mind to give it one of your personal signers or choose **No assignment**. If ownership of the swarm changes, the mind loses access to the previous owner’s signer. The local operator can assign host signers and edit the **Swarm default** row. Choose the signer and network in the dialog, then click **Save assignment**. **Cancel** or **Escape** discards your edits.

The **Current assignments** table shows each effective signer and network, with the source under each value. A mind can override either field independently. **App fallback** keeps the calling app’s signer, and **Use wallet default** inherits the connection shown on the default network row.

Choose **No assignment** to disable new wallet-backed signing requests. On a mind, this also blocks its swarm and app fallbacks. On a swarm, it applies to minds inheriting that default. A mind with its own assigned signer can still use it. The table shows **No assignment** for each affected row.

Each new deploy prepared through the wallet uses the mind’s assignment first, then its swarm’s default, then the calling app’s existing signer. The local operator can choose **Use swarm default** to clear a mind’s override or **Use app fallback** to clear the swarm default. Changes persist across restarts and apply on the next signing request. A deploy already signed keeps its signer. Other swarms have independent settings.

Hive lists the minds visible to the signed-in person in that swarm. Open the wallet in a specific swarm using `/#/program/omega-chain-wallet/<swarm-id>`. To list that swarm as an app home, include its ID under `omega-chain-wallet` in `HIVE_APP_HOMES`.

### Use the assignment when preparing a deploy

For a network-independent operation, resolve the signer and connection together in the Hive program’s authorized action handler. The caller submits through the same writer.

```python
from omega_chain_wallet.deploy import prepare_assigned_deploy

writer, signed = prepare_assigned_deploy(ctx, term)
writer.submit(signed)
```

For an installed contract tied to a particular chain, pass its existing writer to `prepare_deploy(ctx, writer, term)`. An explicit network assignment must match that writer’s chain, shard and both endpoints. DeFi Benchmark uses this path so its installed contract stays on its original network. Install the sibling `chain-tools[deploy]` host adapter with support for per-instance network settings.

Pass `fallback=public_key` for an app-specific default, or omit it to use the deployer’s host configuration. For an owner-restricted contract, pass `owner_only=True, required=installing_public_key`. The DeFi Benchmark enforces this restriction. Assign its installing signer to minds that need to transact with it. An incompatible choice produces an error before submission.

## Set up a wallet

Run these commands as the Unix service account that runs Hive. The examples assume sibling checkouts.

```sh
cd ~/work/takopi/omega-flagship/omega-chain-wallet
hive=../omegahive
uv pip install --python "$hive/.venv/bin/python" .
wallet="$hive/.venv/bin/omega-chain-wallet"
"$wallet" init
```

Choose the command that matches the signer you want. Import preserves its public key, chain identity and existing balances. A newly generated key starts unfunded.

| Command | Purpose |
| --- | --- |
| `"$wallet" import-pem /path/to/f1r3fly.key` | Import the encrypted PKCS#8 file from F1R3node’s `keygen`. Enter its passphrase at the hidden terminal prompt. |
| `"$wallet" import-hex` | Import a 64-digit hex private key at a hidden terminal prompt. |
| `"$wallet" import-hex --stdin < /path/to/signer.hex` | Migrate a hex key file already used by the deploy adapter. |
| `"$wallet" generate` | Generate a fresh key directly in the wallet. |
| `"$wallet" list` | Print one public key per line. |

Generation and import print the public key. Compare it to `f1r3fly.pub.hex` when migrating a node-generated signer. The wallet uses lowercase hex. Reimporting the same key verifies the existing record.

## Open the OmegaHive app

Run this from the wallet checkout when configuring the Hive host environment. It preserves existing plugin directories and release pins.

```sh
wallet_app="$PWD/app"
export HIVE_PLUGIN_DIRS="${HIVE_PLUGIN_DIRS:+$HIVE_PLUGIN_DIRS:}$wallet_app"
cd ../omegahive
HIVE_APP_PINS=$(.venv/bin/python - "$wallet_app" <<'PY'
import json, os, sys
from pathlib import Path
from hive.core.programs import Programs
app = Path(sys.argv[1]).resolve()
pins = json.loads(os.environ.get("HIVE_APP_PINS") or "{}")
pins["omega-chain-wallet"] = {"release": str(app), "digest": Programs.source_digest(app)}
print(json.dumps(pins))
PY
)
export HIVE_APP_PINS
```

Start Hive with that environment. Open ASI:chain Wallet in a swarm and use **Refresh** after adding a key through the CLI. The list belongs to the host and is visible to users with access to that app. After an update, reinstall the host package and refresh the app pin.

## Sign benchmark deploys

Install the sibling `chain-tools` deploy extra in the same Hive environment. Set `CHAIN_DEPLOY_PUBLIC_KEY` to the full public hex key printed by the wallet. Use this configuration for both the benchmark installer and the Hive service.

```sh
# From the OmegaHive checkout
uv pip install --python .venv/bin/python -e '../chain-tools[deploy]'
unset CHAIN_DEPLOY_KEY_FILE
export CHAIN_DEPLOY_PUBLIC_KEY='<full public key from omega-chain-wallet list>'
```

The adapter signs the canonical deploy digest locally and sends the public key and DER signature to F1R3node. For an existing benchmark, select its original funded signer. Changing the signer changes the on-chain deployer identity.

## Storage and recovery

| Location | Contents | Override |
| --- | --- | --- |
| `$XDG_DATA_HOME/omega-chain-wallet` (defaults under `~/.local/share`) | Encrypted signer records, ownership markers (`.owner`), names, per-swarm assignments and `wallet.id` | `OMEGA_CHAIN_WALLET_DIR` |
| `$XDG_CONFIG_HOME/omega-chain-wallet` (defaults under `~/.config`) | 32-byte wrapping key in `wrapping.key` | `OMEGA_CHAIN_WALLET_CONFIG_DIR` |

Use separate directories on a local Linux filesystem under trusted parent directories. Apply path overrides consistently to the CLI and the Hive service. Directories are created with mode `0700`. Files are published atomically with mode `0600`. Each record uses AES-256-GCM with a random nonce and authenticates its format and public key. A wallet identity check catches a mismatched wrapping key before adding or signing with a key.

Back up the complete encrypted record directory and the wrapping key separately, with access restricted to the operator. Restore both to recover signing. Losing the wrapping key requires recovery from an independent backup of the original signer. Import leaves the source file under its existing protection.

The Unix service account is the custody boundary. Code running as that account or as root can use its keys. Run untrusted minds outside that account’s filesystem access. The app uses the authenticated Hive principal for personal wallet actions and checks swarm ownership for personal assignments. Shared network settings and swarm defaults require the local operator. The browser encrypts imported private keys and faucet logins before sending them through the app bridge. Generated private keys and the wrapping key stay on the host.

## Verification

```sh
# From the wallet checkout after installation
../omegahive/.venv/bin/python -m unittest discover -s tests -v
(cd ../omegahive && .venv/bin/python -m hive.programs_check ../omega-chain-wallet/app)
```
