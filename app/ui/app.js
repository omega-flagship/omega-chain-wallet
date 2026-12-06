const {appChannel: channel, appHostOrigin: origin} = document.documentElement.dataset;
const el = id => document.getElementById(id);
const NO_ASSIGNMENT = 'none';
let sequence = 0;
let pending;
let page = 1;
let balancePage = 1;
let balancePages = 1;
let revision;
let recipient;
let mode;
let target;
let opener;
let busy = false;
let signerCount = null;
let lastUpdate = 0;
let lastFailure = 0;
let assignments;
let editingMind = null; // An empty ID edits the swarm default.
let networks = [];
let hostNetwork;
let editingProfile = null;
const networkFields = ['name', 'chain', 'shard', 'observer', 'validator'];
let pageSigners = new Map();
// Each host context owns its requests, editor and encryption recipient.
let contextVersion = 0;

function request(op, body) {
  return new Promise((resolve, reject) => {
    const id = 'wallet-' + (++sequence);
    const timer = setTimeout(() => {
      pending = null;
      reject(new Error('The host did not reply. Refresh to check the wallet.'));
    }, 20000);
    pending = {id, resolve, reject, timer};
    parent.postMessage({type: 'app-request', channel, id, op, body}, origin);
  });
}

function setBusy(value) {
  busy = value;
  for (const button of document.querySelectorAll('button, input, select')) button.disabled = value;
  el('assignment-save').disabled = value || !assignmentChanged();
  el('balance-prev').disabled = value || balancePage <= 1;
  el('balance-next').disabled = value || balancePage >= balancePages;
  el('prev').disabled = value || page <= 1;
  el('next').disabled = value || page >= Number(el('pages').dataset.total);
  el('import').disabled = value || !globalThis.crypto?.subtle;
  if (!globalThis.crypto?.subtle) el('import').title = 'Use HTTPS or localhost to encrypt a key for import.';
}

function renderSignerTools() {
  const empty = signerCount === 0 && !mode;
  el('empty-state').hidden = !empty;
  el('empty-hint').textContent = recipient ? 'Generate a key or import one you already have.' :
    'Sign in to add a signer.';
  const location = el(empty ? 'empty-actions' : 'signer-tools');
  if (el('actions').parentElement !== location) location.append(el('actions'));
}

function showFreshness() {
  const time = lastFailure || lastUpdate;
  const label = el('freshness');
  label.hidden = !time;
  if (!time) return;
  const seconds = Math.max(0, Math.floor((Date.now() - time) / 1000));
  const elapsed = seconds < 5 ? 'just now' : seconds < 60 ? seconds + ' s ago' :
    seconds < 3600 ? Math.floor(seconds / 60) + ' min ago' : Math.floor(seconds / 3600) + ' h ago';
  label.textContent = (lastFailure ? 'Last update failed · ' : 'Updated ') + elapsed;
  label.title = new Date(time).toLocaleString();
  label.dataset.state = lastFailure ? 'failed' : 'updated';
}

function closeEditor() {
  const returnFocus = el('editor').contains(document.activeElement);
  el('secret').value = '';
  el('name').value = '';
  el('selected').textContent = '';
  target = null;
  el('feedback').textContent = '';
  el('editor').hidden = true;
  mode = null;
  renderSignerTools();
  if (returnFocus && opener?.isConnected) opener.focus({preventScroll: true});
  opener = null;
}

function edit(action, source, item) {
  if (busy) return;
  opener = source;
  mode = action;
  target = item?.public_key;
  const title = {generate: 'Generate key', import: 'Import key', rename: 'Rename signer'}[mode];
  el('editor-title').textContent = title;
  el('save').textContent = mode === 'rename' ? 'Save name' : title;
  el('selected').hidden = !target;
  el('selected').textContent = target || '';
  el('name').value = item?.name || '';
  el('secret').value = '';
  el('import-fields').hidden = mode !== 'import';
  el('feedback').textContent = '';
  el('notice').textContent = '';
  clearAssignmentMessages();
  renderSignerTools();
  el('editor').hidden = false;
  el(mode === 'import' ? 'secret' : 'name').focus();
}

function assignedSigner() {
  return (editingMind ? assignments?.minds.find(item => item.id === editingMind)?.signer : assignments?.default) || '';
}

function assignedNetwork() {
  return (editingMind ? assignments?.minds.find(item => item.id === editingMind)?.network : assignments?.network) || '';
}

function assignmentChanged() {
  const signer = el('assignment-signer');
  return editingMind !== null && assignments && signer.selectedOptions.length > 0 &&
    !signer.selectedOptions[0].disabled &&
    (signer.value !== assignedSigner() || el('assignment-network').value !== assignedNetwork());
}

function networkName(key) {
  const profile = networks.find(n => n.id === (key || 'host'));
  return profile ? profile.name + ' · ' + profile.chain + '/' + profile.shard : 'Network unavailable';
}

function signerName(key) {
  return pageSigners.get(key) || assignments?.signer_names?.[key] || '';
}

function shortKey(key) {
  return key.slice(0, 10) + '…' + key.slice(-8);
}

function signerLabel(key) {
  if (key === NO_ASSIGNMENT) return 'No assignment';
  const name = signerName(key);
  return name ? name + ' · ' + shortKey(key) : shortKey(key);
}

function clearAssignmentMessages() {
  el('assignment-feedback').textContent = '';
  el('assignment-notice').textContent = '';
}

function renderAssignmentTable() {
  const rows = document.createDocumentFragment();
  function addRow(label, key, signerSource, profile, networkSource, mindId = '') {
    const row = document.createElement('tr');
    const subject = document.createElement('th');
    subject.scope = 'row';
    subject.textContent = label;
    if (mindId) subject.title = mindId;
    const wallet = document.createElement('td');
    wallet.textContent = 'App fallback';
    if (key === NO_ASSIGNMENT) {
      wallet.textContent = 'No assignment';
    } else if (key) {
      const known = pageSigners.has(key) || Object.hasOwn(assignments.signer_names, key);
      wallet.textContent = signerName(key) || (known ? 'Unnamed signer' : 'Assigned signer');
      const publicKey = document.createElement('small');
      publicKey.textContent = shortKey(key);
      publicKey.title = key;
      wallet.append(publicKey);
    }
    const network = document.createElement('td');
    network.textContent = networkName(profile);
    for (const [cell, source] of [[wallet, signerSource], [network, networkSource]]) {
      const note = document.createElement('small');
      note.className = 'source';
      note.textContent = source;
      cell.append(note);
    }
    const action = document.createElement('td');
    const assign = document.createElement('button');
    assign.type = 'button';
    assign.id = 'assign-row-' + mindId;
    assign.textContent = 'Assign';
    assign.setAttribute('aria-label', 'Assign to ' + label);
    assign.setAttribute('aria-haspopup', 'dialog');
    assign.onclick = () => openAssignment(mindId, label);
    if (mindId || assignments.can_edit_default) action.append(assign);
    row.append(subject, wallet, network, action);
    rows.append(row);
  }
  const signerSource = assignments.default ? 'Swarm default' : 'App configuration';
  const networkSource = assignments.network ? 'Swarm default' : 'Wallet default';
  addRow('Swarm default', assignments.default, signerSource, assignments.network, networkSource);
  for (const mind of assignments.minds) {
    addRow(mind.name, mind.signer || assignments.default, mind.signer ? 'Mind override' : signerSource,
      mind.network || assignments.network, mind.network ? 'Mind override' : networkSource, mind.id);
  }
  el('assignment-rows').replaceChildren(rows);
}

function openAssignment(mindId, label) {
  if (busy || !assignments || (!mindId && !assignments.can_edit_default)) return;
  editingMind = mindId;
  clearAssignmentMessages();
  el('assignment-title').textContent = 'Assign to ' + label;
  el('assignment-scope').textContent = 'Swarm · ' + assignments.name;
  renderAssignmentChoices();
  el('assignment-dialog').showModal();
  el('assignment-signer').focus();
}

function closeAssignment() {
  const dialog = el('assignment-dialog');
  if (!dialog.open) return;
  const returnTo = el('assign-row-' + editingMind) || el('tab-assignments');
  editingMind = null;
  dialog.close();
  returnTo.focus({preventScroll: true});
}

function updateAssignmentHint() {
  const hint = el('assignment-hint');
  const mind = editingMind;
  const effective = el('assignment-signer').value || (mind && assignments.default);
  hint.hidden = effective !== NO_ASSIGNMENT;
  hint.textContent = hint.hidden ? '' : mind
    ? 'With this setting, this mind cannot sign wallet-backed transactions.'
    : 'With this default, only minds with their own assigned wallet can sign wallet-backed transactions.';
}

function renderAssignmentChoices() {
  const select = el('assignment-signer');
  const current = assignedSigner();
  const inherit = assignments.default ? signerLabel(assignments.default) : 'app fallback';
  const emptyLabel = editingMind ? 'Use swarm default · ' + inherit : 'Use app fallback';
  const empty = new Option(assignments.can_edit_default ? emptyLabel : 'Choose your signer', '');
  empty.disabled = !assignments.can_edit_default;
  select.replaceChildren(empty, new Option('No assignment', NO_ASSIGNMENT));
  const keys = new Set(pageSigners.keys());
  if (current && Object.hasOwn(assignments.signer_names || {}, current)) keys.add(current);
  for (const key of keys) {
    const option = new Option(signerLabel(key), key);
    option.title = key;
    select.add(option);
  }
  if (current && current !== NO_ASSIGNMENT && !keys.has(current)) {
    const replace = new Option('Choose a signer to replace this assignment', '');
    replace.disabled = true;
    select.add(replace, 0);
    select.selectedIndex = 0;
  } else {
    select.value = current;
  }
  const mind = editingMind;
  const network = el('assignment-network');
  const fallback = mind ? 'Use swarm default · ' + networkName(assignments.network) : 'Use wallet default · ' + networkName();
  network.replaceChildren(new Option(fallback, ''));
  for (const profile of networks) {
    if (profile.id !== 'host' || mind || assignments.network === 'host') {
      network.add(new Option(networkName(profile.id), profile.id));
    }
  }
  network.value = assignedNetwork();
  updateAssignmentHint();
  el('assignment-feedback').textContent = '';
  el('assignment-save').disabled = true;
}

function renderAssignments(wallet, items) {
  if (assignments?.swarm !== wallet.assignments?.swarm) closeAssignment();
  assignments = wallet.assignments;
  el('assignments').hidden = !assignments;
  el('assignment-access').hidden = Boolean(assignments);
  el('assignment-access').textContent = wallet.personal_wallet
    ? 'Open a swarm you own to assign your signer to a mind.'
    : 'Open the wallet in a swarm to view its assignments.';
  if (!assignments) return;
  pageSigners = new Map(items.filter(i => i.kind === 'public-key').map(i => [i.public_key, i.name]));
  el('assignment-swarm').textContent = 'Swarm · ' + assignments.name;
  renderAssignmentTable();
  if (editingMind !== null) {
    if (editingMind && !assignments.minds.some(m => m.id === editingMind)) closeAssignment();
    else renderAssignmentChoices();
  }
  el('assignment-pages').hidden = wallet.pages <= 1;
  el('assignment-pages').textContent = 'Showing signers from page ' + wallet.page + ' of ' + wallet.pages +
    '. To choose another page, cancel and open the Signers tab.';
}

function clearNetworkMessages() {
  el('network-feedback').textContent = '';
  el('network-notice').textContent = '';
}

function updateFaucetFields() {
  const custom = el('faucet-mode').value === 'custom';
  const profile = networks.find(network => network.id === editingProfile);
  const auth = el('faucet-auth');
  const keep = auth.querySelector('[value="keep"]');
  keep.hidden = !custom || !profile?.has_faucet_login || el('faucet-url').value.trim() !== profile.faucet_url;
  if (!custom || (auth.value === 'keep' && keep.hidden)) auth.value = 'none';
  const enterLogin = custom && auth.value === 'set';
  el('faucet-url-field').hidden = el('faucet-auth-field').hidden = !custom;
  el('faucet-user-field').hidden = el('faucet-pass-field').hidden = !enterLogin;
  if (!enterLogin) el('faucet-user').value = el('faucet-pass').value = '';
}

function closeNetworkEditor() {
  editingProfile = null;
  el('faucet-mode').value = 'inherit';
  el('faucet-url').value = '';
  updateFaucetFields();
  el('network-editor').hidden = true;
  el('network-preset').value = 'local';
  for (const field of networkFields) el('network-' + field).value = '';
}

function applyPreset() {
  const local = el('network-preset').value === 'local';
  const rpc = 'https://rpc.testnet.asichain.io';
  el('network-chain').value = local ? 'testnet' : 'ASItestnet';
  el('network-shard').value = local ? 'root' : 'testnet';
  el('network-observer').value = local ? 'http://127.0.0.1:40453' : rpc;
  el('network-validator').value = local ? 'http://127.0.0.1:40413' : rpc + '/validator';
}

function editNetwork(profile) {
  if (busy || !networks.length || (profile && !profile.editable)) return;
  closeNetworkEditor();
  clearNetworkMessages();
  editingProfile = profile?.id || null;
  el('network-title').textContent = profile ? 'Edit network' : hostNetwork ? 'Add network' : 'Add personal network';
  el('preset-label').hidden = Boolean(profile);
  el('network-edit-hint').hidden = !profile;
  el('network-edit-hint').textContent = profile?.id === 'host'
    ? 'Changes apply to swarms and minds that use the wallet default.'
    : 'Changes apply to every assignment using this network.';
  el('restore-network').hidden = profile?.id !== 'host';
  if (profile) {
    for (const field of networkFields) el('network-' + field).value = profile[field];
    el('faucet-mode').value = profile.faucet_url == null ? 'inherit' : profile.faucet_url ? 'custom' : 'none';
    el('faucet-url').value = profile.faucet_url || '';
    el('faucet-auth').value = profile.has_faucet_login ? 'keep' : 'none';
  } else applyPreset();
  updateFaucetFields();
  el('network-editor').hidden = false;
  el('network-name').focus();
}

function renderNetworks(profiles) {
  networks = profiles || [];
  el('network-count').textContent = String(networks.length);
  el('network-access').hidden = Boolean(profiles);
  el('network-controls').hidden = !profiles;
  el('network-endpoint-hint').textContent = hostNetwork
    ? 'Use local HTTP node endpoints or the ASI public testnet RPC and validator.'
    : 'Use a preset or a local observer and validator pair configured by the Hive operator.';
  const list = el('networks');
  list.replaceChildren();
  for (const profile of networks) {
    const row = document.createElement('li');
    const head = document.createElement('div');
    head.className = 'row-head';
    const title = document.createElement('strong');
    title.textContent = profile.name;
    head.append(title);
    if (profile.id === 'host' || !hostNetwork) {
      const note = document.createElement('small');
      note.textContent = profile.id === 'host' ? ' · Wallet default' : profile.editable ? ' · Personal' : ' · Shared';
      title.append(note);
    }
    if (profile.editable) {
      const actions = document.createElement('div');
      actions.className = 'actions';
      const edit = document.createElement('button');
      edit.id = 'edit-network-' + profile.id;
      edit.textContent = 'Edit';
      edit.setAttribute('aria-label', 'Edit ' + profile.name);
      edit.onclick = () => editNetwork(profile);
      actions.append(edit);
      if (profile.id !== 'host') {
        const remove = document.createElement('button');
        remove.textContent = 'Remove';
        remove.onclick = () => {
          closeNetworkEditor();
          clearNetworkMessages();
          const confirm = document.createElement('button');
          const cancel = document.createElement('button');
          confirm.textContent = 'Confirm removal';
          cancel.textContent = 'Cancel';
          confirm.onclick = () => changeNetwork('remove-network', {profile: profile.id});
          cancel.onclick = () => { actions.replaceChildren(edit, remove); remove.focus(); };
          actions.replaceChildren(confirm, cancel);
          cancel.focus();
        };
        actions.append(remove);
      }
      head.append(actions);
    }
    const details = document.createElement('dl');
    for (const [label, value] of [['Chain / shard', profile.chain + ' / ' + profile.shard],
      ['Observer', profile.observer], ['Validator', profile.validator]]) {
      if (value === undefined) continue;
      const key = document.createElement('dt');
      const detail = document.createElement('dd');
      key.textContent = label;
      detail.textContent = value;
      details.append(key, detail);
    }
    row.append(head, details);
    list.append(row);
  }
}

async function changeNetwork(action, params) {
  if (busy || !revision) return;
  const version = contextVersion;
  clearNetworkMessages();
  setBusy(true);
  try {
    if (action === 'save-network' && el('faucet-mode').value === 'custom' && el('faucet-auth').value === 'set') {
      if (!globalThis.crypto?.subtle) throw new Error('Use HTTPS or localhost to encrypt the faucet login.');
      const login = sealFaucetLogin(params);
      el('faucet-user').value = el('faucet-pass').value = '';
      params.faucet_envelope = await login;
      if (version !== contextVersion) return;
    }
    const result = await request('act', {action, items: [], params, base_revision: revision});
    if (version !== contextVersion) return;
    if (result?.status === 'stale') {
      await load('page-' + page);
      throw new Error('Networks changed. Review the current list and try again.');
    }
    if (result?.status !== 'done') {
      // A refused removal can still have saved a change (departed minds detached): reload so the next edit is current.
      if (result?.detail?.refresh) await load('page-' + page);
      throw new Error(result?.message || 'The host could not update the network.');
    }
    const graph = await load('page-' + page);
    if (version !== contextVersion || !graph) return;
    const saved = action === 'save-network';
    const current = networks.find(n => n.id === (saved ? result.detail?.profile : params.profile));
    if ((saved && !current) || (!saved && current)) throw new Error('Refresh to check the network configuration.');
    el('network-notice').textContent = saved ? 'Saved network · ' + current.name : 'Network removed.';
    (el('edit-network-' + current?.id) || el('add-network')).focus();
  } catch (error) {
    if (version === contextVersion) el('network-feedback').textContent = error.message;
  } finally {
    if (version === contextVersion) setBusy(false);
  }
}

function selectText(field) {
  field.hidden = false;
  const range = document.createRange();
  range.selectNodeContents(field);
  const selection = window.getSelection();
  selection.removeAllRanges();
  selection.addRange(range);
}

async function copyField(field, label) {
  const version = contextVersion;
  // The host can disallow clipboard.writeText in its isolated app frame.
  const policy = document.permissionsPolicy || document.featurePolicy;
  if (navigator.clipboard && (!policy || policy.allowsFeature('clipboard-write'))) {
    try {
      await navigator.clipboard.writeText(field.textContent);
      if (version === contextVersion) el('notice').textContent = label + ' copied.';
      return;
    } catch { /* Let the operator copy the selected public text in the frame. */ }
  }
  if (version !== contextVersion || !field.isConnected) return;
  const wasHidden = field.hidden;
  selectText(field);
  try {
    if (document.execCommand('copy')) {
      window.getSelection().removeAllRanges();
      field.hidden = wasHidden;
      el('notice').textContent = label + ' copied.';
      return;
    }
  } catch { /* The selected key remains available for manual copying. */ }
  el('notice').textContent = label + ' selected. Use your device’s Copy command.';
}

function signerRow(item) {
  const row = el('signer-row').content.firstElementChild.cloneNode(true);
  const key = item.public_key;
  const name = item.name || 'Unnamed signer';
  const displayKey = key.slice(0, 6) + '…' + key.slice(-6);
  row.querySelector('.signer-name').textContent = name;
  const address = row.querySelector('.wallet-address');
  address.textContent = item.address;
  row.querySelector('.copy-address').onclick = () => copyField(address, 'Wallet address');
  const full = row.querySelector('.full-key');
  full.textContent = key;
  const menu = row.querySelector('details');
  const trigger = menu.querySelector('summary');
  trigger.setAttribute('aria-label', 'Actions for ' + name + ' · ' + displayKey);
  function closeMenu() {
    menu.open = false;
    trigger.focus({preventScroll: true});
  }
  row.querySelector('.copy-full').onclick = () => { closeMenu(); copyField(full, 'Public key'); };
  const show = row.querySelector('.show-key');
  menu.ontoggle = () => { show.textContent = full.hidden ? 'Show full key' : 'Hide full key'; };
  show.onclick = () => { full.hidden = !full.hidden; closeMenu(); };
  const rename = row.querySelector('.rename-key');
  rename.hidden = !recipient;
  rename.onclick = () => { closeMenu(); edit('rename', trigger, item); };
  menu.onkeydown = event => {
    if (event.key === 'Escape' && menu.open) { event.preventDefault(); closeMenu(); }
  };
  return row;
}

document.addEventListener('click', event => {
  const menu = document.querySelector('.key-menu[open]');
  if (menu && !menu.contains(event.target)) menu.open = false;
});

function formatBalance(amount, decimals) {
  if (!Number.isInteger(decimals)) return amount + ' atomic units';
  const digits = amount.padStart(decimals + 1, '0');
  if (decimals === 0) return digits + ' ASI';
  const fraction = digits.slice(-decimals).replace(/0+$/, '');
  return digits.slice(0, -decimals) + (fraction ? '.' + fraction : '') + ' ASI';
}

function renderBalances(data, allowed) {
  const list = el('balance-rows');
  list.replaceChildren();
  el('balance-pages').hidden = !data || data.pages <= 1;
  if (!data) {
    el('balance-status').textContent = allowed ? '' : 'Sign in to view your balances.';
    return;
  }
  balancePage = data.number;
  balancePages = data.pages;
  el('balance-page').textContent = 'Page ' + balancePage + ' of ' + balancePages;
  el('balance-status').textContent = data.total ? '' : 'Generate or import a signer to see its native balances.';
  for (const balance of data.rows) {
    const row = el('balance-row').content.firstElementChild.cloneNode(true);
    row.querySelector('.balance-name').textContent = balance.name || shortKey(balance.key);
    row.querySelector('.balance-address').textContent = balance.address;
    row.querySelector('.balance-network').textContent = networkName(balance.network);
    row.querySelector('.balance-value').textContent = balance.error || formatBalance(balance.amount, balance.decimals);
    const action = row.querySelector('.balance-action');
    if (balance.faucet) {
      const button = document.createElement('button');
      button.type = 'button';
      button.textContent = 'Faucet';
      button.setAttribute('aria-label', 'Request faucet funds for ' + (balance.name || balance.address) + ' on ' + networkName(balance.network));
      button.onclick = () => claimFaucet(balance);
      action.append(button);
    } else {
      const hint = document.createElement('small');
      hint.textContent = balance.faucet_hint;
      action.append(hint);
    }
    list.append(row);
  }
}

async function claimFaucet(balance) {
  if (busy || !revision) return;
  const version = contextVersion;
  const feedback = el('balance-feedback');
  const label = balance.name || shortKey(balance.key);
  feedback.textContent = 'Requesting faucet funds for ' + label + '…';
  feedback.removeAttribute('data-error');
  setBusy(true);
  try {
    const result = await request('act', {action: 'request-faucet', items: [],
      params: {profile: balance.network, signer: balance.key}, base_revision: revision});
    if (version !== contextVersion) return;
    if (result?.status !== 'done') throw new Error(result?.message || 'Check the balance before requesting again.');
    feedback.textContent = 'Faucet request submitted for ' + label + '. Refresh after finalization. Deploy ID';
    const id = document.createElement('code');
    id.textContent = result.detail.deploy_id;
    feedback.append(id);
  } catch (error) {
    if (version === contextVersion) {
      feedback.dataset.error = '';
      feedback.textContent = error.message + (error.message.startsWith('The host') ? ' Check the balance before requesting again.' : '');
    }
  } finally {
    if (version === contextVersion) setBusy(false);
  }
}

function currentFocus() {
  return el('panel-balances').hidden ? 'page-' + page : 'balances-' + balancePage;
}

function render(graph) {
  const items = graph?.items || [];
  const wallet = items.find(item => item.kind === 'wallet');
  if (!Number.isInteger(wallet?.count)) throw new Error(wallet?.summary || 'The host could not read the wallet.');
  page = wallet.page;
  revision = graph.revision;
  recipient = wallet.import_recipient;
  el('signers-heading').textContent = wallet.personal_wallet ? 'My signers' : 'Signers';
  el('actions').hidden = !recipient;
  hostNetwork = wallet.host_network;
  renderNetworks(wallet.networks);
  renderBalances(wallet.balances, Boolean(wallet.networks));
  renderAssignments(wallet, items);
  el('load-status').textContent = '';
  const signers = items.filter(item => item.kind === 'public-key' && /^04[0-9a-f]{128}$/.test(item.public_key));
  el('keys').replaceChildren(...signers.map(signerRow));
  el('signer-table').hidden = signers.length === 0;
  signerCount = wallet.count;
  el('count').hidden = false;
  el('count').textContent = String(signerCount);
  renderSignerTools();
  el('pages').hidden = wallet.pages <= 1;
  el('pages').dataset.total = wallet.pages;
  el('page').textContent = 'Page ' + page + ' of ' + wallet.pages;
}

function clearView() {
  closeAssignment();
  assignments = null;
  pageSigners.clear();
  el('assignments').hidden = true;
  el('assignment-access').hidden = true;
  el('network-access').hidden = true;
  el('network-controls').hidden = true;
  networks = [];
  hostNetwork = null;
  el('networks').replaceChildren();
  el('balance-rows').replaceChildren();
  el('balance-pages').hidden = true;
  closeNetworkEditor();
  clearNetworkMessages();
  el('assignment-network').replaceChildren();
  el('assignment-signer').replaceChildren();
  el('assignment-rows').replaceChildren();
  el('assignment-swarm').textContent = '';
  clearAssignmentMessages();
  el('keys').replaceChildren();
  el('signer-table').hidden = true;
  el('actions').hidden = el('pages').hidden = true;
  signerCount = null;
  el('count').hidden = true;
  revision = recipient = null;
  renderSignerTools();
}

async function load(focus) {
  const version = contextVersion;
  closeEditor();
  closeNetworkEditor();
  if (focus?.startsWith('balances-')) {
    el('balance-status').textContent = 'Reading native balances…';
    el('balance-rows').replaceChildren();
    el('balance-pages').hidden = true;
  }
  setBusy(true);
  try {
    const graph = await request('view', {focus, stage: 'unfold'});
    if (version === contextVersion) {
      render(graph);
      el('load-error').hidden = true;
      document.querySelector('main').removeAttribute('data-unavailable');
      lastUpdate = Date.now();
      lastFailure = 0;
      showFreshness();
      return graph;
    }
  } catch (error) {
    if (version !== contextVersion) return;
    clearView();
    lastFailure = Date.now();
    showFreshness();
    document.querySelector('main').setAttribute('data-unavailable', '');
    el('load-status').textContent = '';
    el('error-title').textContent = error.message.startsWith('The host did not reply') ? 'Host not responding' : 'Wallet unavailable';
    el('error-message').textContent = error.message;
    el('load-error').hidden = false;
  } finally {
    if (version === contextVersion) setBusy(false);
  }
}

async function encryptForHost(bytes, label) {
  const der = Uint8Array.from(atob(recipient), char => char.charCodeAt(0));
  const key = await crypto.subtle.importKey('spki', der, {name: 'RSA-OAEP', hash: 'SHA-256'}, false, ['encrypt']);
  const encrypted = await crypto.subtle.encrypt({name: 'RSA-OAEP', label}, key, bytes);
  return btoa(String.fromCharCode(...new Uint8Array(encrypted)));
}

async function seal(value) {
  const secret = Uint8Array.from(value.match(/../g), pair => parseInt(pair, 16));
  try {
    return await encryptForHost(secret);
  } finally {
    secret.fill(0);
  }
}

async function sealFaucetLogin(params) {
  const text = new TextEncoder();
  const data = text.encode(JSON.stringify([el('faucet-user').value, el('faucet-pass').value]));
  const binding = text.encode([revision, params.profile, params.faucet_url].join('\n'));
  const aes = crypto.getRandomValues(new Uint8Array(32));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  try {
    const wrapped = await encryptForHost(aes, text.encode('omega-chain-wallet/faucet-login/v1'));
    const key = await crypto.subtle.importKey('raw', aes, 'AES-GCM', false, ['encrypt']);
    const encrypted = await crypto.subtle.encrypt({name: 'AES-GCM', iv, additionalData: binding}, key, data);
    return wrapped + '.' + btoa(String.fromCharCode(...iv, ...new Uint8Array(encrypted)));
  } finally {
    aes.fill(0);
    data.fill(0);
  }
}

async function saveAssignment() {
  if (busy || !assignments || !revision) return;
  const swarm = assignments.swarm;
  const mind = editingMind;
  const signer = el('assignment-signer').value;
  const network = el('assignment-network').value;
  if (!assignmentChanged()) return;
  const version = contextVersion;
  clearAssignmentMessages();
  el('notice').textContent = '';
  setBusy(true);
  try {
    const result = await request('act', {action: 'assign', items: [], params: {mind, signer, network}, base_revision: revision});
    if (version !== contextVersion) return;
    if (result?.status !== 'done' && result?.status !== 'stale') {
      throw new Error(result?.message || 'The host could not save the assignment.');
    }
    const refreshed = await load('page-' + page);
    if (version !== contextVersion) return;
    if (!refreshed || assignments?.swarm !== swarm) {
      el('load-status').textContent = 'Could not verify the saved settings. Refresh to check the assignment.';
      return;
    }
    if (result.status === 'stale') {
      throw new Error('The wallet changed. Review the current assignments and try again.');
    }
    const savedMind = mind && assignments.minds.find(item => item.id === mind);
    const stored = mind ? savedMind?.signer : assignments.default;
    const storedNetwork = mind ? savedMind?.network : assignments.network;
    if ((mind && !savedMind) || (stored || '') !== signer || (storedNetwork || '') !== network) {
      throw new Error('The current assignment differs from your selection. Review the table before saving again.');
    }
    closeAssignment();
    const subject = mind ? savedMind.name : 'The swarm default';
    if (signer === NO_ASSIGNMENT) {
      el('assignment-notice').textContent = 'Saved. ' + subject + ' has no wallet assignment.';
    } else {
      const choice = signer ? signerName(signer) || shortKey(signer) : (mind ? 'the swarm default' : 'the app fallback');
      el('assignment-notice').textContent = 'Saved. ' + subject + ' uses ' + choice + ' on ' + networkName(network || (mind && assignments.network)) + '.';
    }
  } catch (error) {
    if (version === contextVersion) {
      el(editingMind === null ? 'load-status' : 'assignment-feedback').textContent = error.message;
    }
  } finally {
    if (version === contextVersion) setBusy(false);
  }
}

async function saveSigner() {
  const action = mode;
  if (busy || !action || !revision) return;
  const version = contextVersion;
  const params = {name: el('name').value.trim()};
  const feedback = el('feedback');
  feedback.textContent = '';
  el('notice').textContent = '';
  if (Array.from(params.name).length > 80) {
    el('feedback').textContent = 'Use a name of up to 80 characters.';
    return;
  }
  setBusy(true);
  try {
    if (action === 'import') {
      if (!/^[0-9a-fA-F]{64}$/.test(el('secret').value)) {
        el('feedback').textContent = 'Enter exactly 64 hexadecimal digits.';
        return;
      }
      const envelope = seal(el('secret').value);
      el('secret').value = '';
      try {
        params.envelope = await envelope;
      } catch {
        throw new Error('Could not encrypt this key. Open Hive over HTTPS or localhost and refresh.');
      }
    }
    if (version !== contextVersion) return;
    const result = await request('act', {action, items: action === 'rename' ? [target] : [], params, base_revision: revision});
    if (version !== contextVersion) return;
    if (result?.status !== 'done') {
      if (result?.status === 'stale') {
        el('notice').textContent = 'The wallet changed. Review the current list and try again.';
        await load('page-' + page);
        return;
      }
      throw new Error(result?.message || 'The host could not complete the action.');
    }
    const importNotice = {
      imported: 'Key imported.',
      present: 'This key is already in the wallet.',
      renamed: 'This key was already in the wallet. Its name was updated.',
    };
    el('notice').textContent = {
      generate: 'Key generated.',
      import: importNotice[result.detail.import_outcome] || 'Key imported.',
      rename: 'Signer name saved.',
    }[action];
    await load(result.detail.public_key);
  } catch (error) {
    if (version === contextVersion) feedback.textContent = error.message;
  } finally {
    if (version === contextVersion) setBusy(false);
  }
}

window.addEventListener('message', event => {
  const msg = event.data;
  if (!channel || event.source !== parent || event.origin !== origin || msg?.channel !== channel) return;
  if (msg.type === 'app-context') {
    contextVersion++;
    if (pending) {
      clearTimeout(pending.timer);
      pending.reject(new Error('The Hive context changed.'));
      pending = null;
    }
    clearView();
    lastUpdate = lastFailure = 0;
    showFreshness();
    document.querySelector('main').setAttribute('data-unavailable', '');
    el('load-error').hidden = true;
    el('notice').textContent = '';
    el('load-status').textContent = 'Loading wallet…';
    page = balancePage = balancePages = 1;
    el('balance-feedback').textContent = '';
    load(currentFocus());
    return;
  }
  if (msg.type !== 'app-reply' || !pending || msg.id !== pending.id) return;
  const call = pending;
  pending = null;
  clearTimeout(call.timer);
  if (msg.ok) call.resolve(msg.result);
  else call.reject(new Error('The host could not complete the request. Refresh to check the wallet.'));
});

const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
function selectTab(tab) {
  if (busy || tab.getAttribute('aria-selected') === 'true') return;
  closeEditor();
  closeNetworkEditor();
  for (const item of tabs) {
    const active = tab === item;
    item.setAttribute('aria-selected', String(active));
    item.tabIndex = active ? 0 : -1;
    el(item.getAttribute('aria-controls')).hidden = !active;
  }
  el('page-title').textContent = {
    'tab-signers': 'Signing keys', 'tab-networks': 'ASI:chain networks', 'tab-balances': 'Native Balances', 'tab-assignments': 'Wallet assignments',
  }[tab.id];
  el('algorithm').hidden = tab.id !== 'tab-signers';
  tab.focus();
  if (tab.id === 'tab-balances' && recipient) load('balances-' + balancePage);
}
for (const [index, tab] of tabs.entries()) {
  tab.onclick = () => selectTab(tab);
  tab.onkeydown = event => {
    const next = {ArrowRight: (index + 1) % tabs.length, ArrowLeft: (index + tabs.length - 1) % tabs.length,
      Home: 0, End: tabs.length - 1}[event.key];
    if (next !== undefined) { event.preventDefault(); selectTab(tabs[next]); }
  };
}
el('add-network').onclick = () => editNetwork();
el('cancel-network').onclick = () => {
  const opener = el('edit-network-' + editingProfile) || el('add-network');
  closeNetworkEditor();
  opener.focus();
};
el('restore-network').onclick = () => {
  if (editingProfile !== 'host' || !hostNetwork) return;
  for (const field of networkFields) el('network-' + field).value = hostNetwork[field];
  el('faucet-mode').value = 'inherit';
  el('faucet-url').value = '';
  updateFaucetFields();
  clearNetworkMessages();
};
el('network-preset').onchange = applyPreset;
el('faucet-mode').onchange = el('faucet-auth').onchange = el('faucet-url').oninput = updateFaucetFields;
el('save-network').onclick = () => {
  for (const field of networkFields) {
    if (!el('network-' + field).reportValidity()) return;
  }
  const params = {profile: editingProfile || ''};
  for (const field of networkFields) params[field] = el('network-' + field).value.trim();
  const faucet = el('faucet-mode').value;
  params.faucet_url = faucet === 'custom' ? el('faucet-url').value.trim() : faucet === 'none' ? '' : 'inherit';
  if (faucet === 'custom') {
    if (!el('faucet-url').reportValidity()) return;
    if (el('faucet-auth').value === 'none') params.faucet_envelope = '';
    if (el('faucet-auth').value === 'set' &&
        (!el('faucet-user').reportValidity() || !el('faucet-pass').reportValidity())) return;
  }
  changeNetwork('save-network', params);
};
el('network-editor').onkeydown = event => {
  if (busy || event.isComposing || event.keyCode === 229) return;
  if (event.key === 'Escape') el('cancel-network').click();
  if (event.key === 'Enter' && event.target.matches('input')) el('save-network').click();
};
el('refresh').onclick = () => { clearNetworkMessages(); clearAssignmentMessages(); el('notice').textContent = ''; load(currentFocus()); };
el('retry').onclick = () => load(currentFocus());
el('balance-prev').onclick = () => load('balances-' + (balancePage - 1));
el('balance-next').onclick = () => load('balances-' + (balancePage + 1));
window.setInterval(showFreshness, 5000);
el('prev').onclick = () => load('page-' + (page - 1));
el('next').onclick = () => load('page-' + (page + 1));
for (const action of ['generate', 'import']) el(action).onclick = () => edit(action, el(action));
el('save').onclick = saveSigner;
el('assignment-cancel').onclick = closeAssignment;
el('assignment-dialog').oncancel = event => {
  event.preventDefault();
  if (!busy) closeAssignment();
};
el('assignment-signer').onchange = el('assignment-network').onchange = () => {
  el('notice').textContent = '';
  clearAssignmentMessages();
  updateAssignmentHint();
  el('assignment-save').disabled = busy || !assignmentChanged();
};
el('assignment-save').onclick = saveAssignment;
el('cancel').onclick = closeEditor;
el('editor').onkeydown = event => {
  if (busy || event.isComposing || event.keyCode === 229) return;
  if (event.key === 'Escape') closeEditor();
  if (event.key === 'Enter' && event.target.matches('input')) saveSigner();
};

if (channel && origin) parent.postMessage({type: 'app-ready', channel}, origin);
else {
  el('refresh').disabled = true;
  el('load-status').textContent = 'Open ASI:chain Wallet in OmegaHive to view signers.';
}
