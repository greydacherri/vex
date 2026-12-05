// Renders the published proof (deployments, code hashes, gas) from the files in this repo into:
//   - README.md (repo root)          between <!-- proof:start --> and <!-- proof:end -->
//   - chain/README.md                between the same markers
//   - chain/app/proof.js             generated module read by the app's Docs tab
//   - chain/app/lib/create2-params.js QVault creation code, pinned for the app's local CREATE2 check
//                                    (from chain/test/vectors/create2.json, written by forge test)
//   - chain/app/lib/create2-v2-params.js QVaultV2 creation code (from chain/test/vectors/create2-v2.json)
// Sources: chain/deployments/*.json, chain/gas/actions/*.txt, chain/gas/vault.txt, chain/gas/verifier.txt.
// Nothing is typed by hand. After a testnet deploy writes deployments/<chainId>.json, run:
//   node chain/scripts/render-proof.mjs
// `--check` exits 1 if any rendered file is out of date (the node test does the same).
import { readFileSync, readdirSync, writeFileSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const CHAIN_DIR = new URL('../', import.meta.url);
const ROOT = new URL('../', CHAIN_DIR);
const at = (base, p) => new URL(p, base);
const read = (u) => readFileSync(u, 'utf8').replace(/\r\n/g, '\n');

export const START = '<!-- proof:start -->';
export const END = '<!-- proof:end -->';
export const LABEL = 'experimental \u00b7 not audited \u00b7 testnet only';

// Networks the app supports; status text is derived from whether deployments/<id>.json exists.
const NETWORKS = [
  { chainId: 46630, name: 'Robinhood Chain Testnet', local: false },
  { chainId: 84532, name: 'Base Sepolia', local: false },
  { chainId: 31337, name: 'Local reference deployment (anvil, deterministic)', local: true },
];

const GAS_ROWS = [
  ['factory_create', 'Factory `create` (new vault)'],
  ['execute_TransferETH', '`execute` TransferETH'],
  ['execute_TransferERC20', '`execute` TransferERC20'],
  ['execute_RotateKey', '`execute` RotateKey'],
  ['execute_Migrate_ETH_and_1_token', '`execute` Migrate (ETH + 1 token)'],
];

function loadDeployments() {
  const dir = at(CHAIN_DIR, 'deployments/');
  const byId = new Map();
  for (const f of readdirSync(dir).filter((n) => /^\d+\.json$/.test(n)).sort()) {
    const d = JSON.parse(read(at(dir, f)));
    byId.set(d.chainId, d);
  }
  return byId;
}

function loadActions() {
  const m = new Map();
  const dir = at(CHAIN_DIR, 'gas/actions/');
  for (const f of readdirSync(dir).filter((n) => n.endsWith('.txt')).sort()) {
    for (const line of read(at(dir, f)).split('\n')) {
      if (!line.trim()) continue;
      const [k, v] = line.trim().split(/\s+/);
      if (!/^\d+$/.test(v)) throw new Error(`bad gas line: ${line}`);
      m.set(k, v);
    }
  }
  return m;
}

/** Deployment cost / size for a contract from a forge --gas-report table. */
function reportRow(text, contract) {
  const i = text.indexOf(`:${contract} Contract`);
  if (i < 0) throw new Error(`no gas report for ${contract}`);
  const nums = /\|\s*(\d+)\s*\|\s*(\d+)\s*\|/.exec(text.slice(i).split('Function Name')[0]);
  if (!nums) throw new Error(`no deployment row for ${contract}`);
  return { cost: nums[1], size: nums[2] };
}

/** Median of a function row in a gas report table. */
function fnMedian(text, contract, fn) {
  const sec = text.slice(text.indexOf(`:${contract} Contract`));
  const m = new RegExp(`\\|\\s*${fn}\\s*\\|\\s*(\\d+)\\s*\\|\\s*(\\d+)\\s*\\|\\s*(\\d+)\\s*\\|`).exec(sec);
  if (!m) throw new Error(`no ${fn} row for ${contract}`);
  return m[3];
}

/** Committed gas output must be plain forge stdout: no ANSI escapes, log lines or machine paths (scripts/gas-reports.sh). */
export function assertCleanGasText(name, text) {
  const bad = /\x1b\[|\b[A-Za-z]:[\/]|\/(Users|home)\/| (WARN|ERROR) /.exec(text);
  if (bad) throw new Error(`${name}: forge log output, escape code or machine path leaked in (${JSON.stringify(bad[0])}); regenerate with scripts/gas-reports.sh`);
  return text;
}

export function collect() {
  const deployments = loadDeployments();
  const actions = loadActions();
  const vaultTxt = assertCleanGasText('gas/vault.txt', read(at(CHAIN_DIR, 'gas/vault.txt')));
  const verTxt = assertCleanGasText('gas/verifier.txt', read(at(CHAIN_DIR, 'gas/verifier.txt')));
  const nets = NETWORKS.map((n) => {
    const d = deployments.get(n.chainId);
    return { chainId: n.chainId, name: n.name, local: n.local, deployed: !!d, deployment: d || null };
  });
  for (const [id, d] of deployments) {
    if (!NETWORKS.some((n) => n.chainId === id)) nets.push({ chainId: id, name: `Chain ${id}`, local: false, deployed: true, deployment: d });
  }
  const gas = GAS_ROWS.map(([key, label]) => {
    for (const k of [`${key}_exec`, `${key}_tx`]) if (!actions.has(k)) throw new Error(`gas/actions/ is missing ${k}`);
    return { label: label.replace(/`/g, ''), mdLabel: label, exec: actions.get(`${key}_exec`), tx: actions.get(`${key}_tx`) };
  });
  const verifierVerify = fnMedian(verTxt, 'WotsMerkleVerifier', 'verify');
  const deployCost = {
    QVault: reportRow(vaultTxt, 'QVault'),
    QVaultFactory: reportRow(vaultTxt, 'QVaultFactory'),
    WotsMerkleVerifier: reportRow(verTxt, 'WotsMerkleVerifier'),
  };
  return { nets, gas, verifierVerify, deployCost };
}

const fmt = (n) => String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ',');

function markdown(c, prefix) {
  const L = [];
  L.push(`**${LABEL[0].toUpperCase()}${LABEL.slice(1)}.** Generated by \`chain/scripts/render-proof.mjs\` from \`${prefix}deployments/*.json\` and \`${prefix}gas/*.txt\`. Do not edit between the markers.`, '');
  L.push('#### Deployments', '');
  for (const n of c.nets) {
    L.push(`**${n.name}** (chain ID ${n.chainId})`, '');
    if (!n.deployed) {
      L.push(`Not deployed yet. Addresses and code hashes will appear here from \`${prefix}deployments/${n.chainId}.json\` after the owner deploys (steps in \`${prefix}script/README.md\`).`, '');
      continue;
    }
    const d = n.deployment;
    L.push('| Contract | Address | Code hash (keccak256 of runtime code) |', '|---|---|---|');
    L.push(`| QVaultFactory | \`${d.factory}\` | \`${d.factoryCodeHash}\` |`);
    L.push(`| WotsMerkleVerifier | \`${d.verifier}\` | \`${d.verifierCodeHash}\` |`);
    if (d.factoryV2) L.push(`| QVaultFactoryV2 | \`${d.factoryV2}\` | \`${d.factoryV2CodeHash}\` |`);
    if (d.mlDsaVerifier) L.push(`| MlDsa65Verifier | \`${d.mlDsaVerifier}\` | \`${d.mlDsaVerifierCodeHash}\` |`);
    L.push('');
    L.push(`Built from commit \`${d.commit}\`.${n.local ? ' Anvil deploys from the default dev account are deterministic, so these addresses repeat on every fresh anvil.' : ''}`, '');
  }
  L.push('#### Gas', '');
  L.push('| Action | Execution gas | Approx. full transaction gas |', '|---|---|---|');
  for (const g of c.gas) L.push(`| ${g.mdLabel} | ${fmt(g.exec)} | ${fmt(g.tx)} |`);
  L.push(`| Verifier \`verify\` alone (median, \`${prefix}gas/verifier.txt\`) | ${fmt(c.verifierVerify)} | n/a |`, '');
  L.push(`Each action is measured in its own test (\`${prefix}test/Gas.t.sol\`, output \`${prefix}gas/actions/*.txt\`), so every figure starts from cold state on a local EVM (setup state is committed first, and a test checks that earlier calls do not warm later ones). **Execution gas** is a \`gasleft()\` delta around the call: it excludes the 21,000 base transaction cost and the calldata cost (an \`execute\` signature is about 2.5 KB). **Approx. full transaction gas** adds 21,000 plus calldata gas (4 per zero byte, 16 per non-zero byte) of the actual call data; it ignores access lists and refunds. Contract deployment cost and size come from \`forge test --gas-report\` (\`${prefix}gas/vault.txt\`, \`${prefix}gas/verifier.txt\`):`, '');
  L.push('| Contract | Deployment gas | Size (bytes) |', '|---|---|---|');
  for (const [name, r] of Object.entries(c.deployCost)) L.push(`| ${name} | ${fmt(r.cost)} | ${fmt(r.size)} |`);
  L.push('', 'Real testnet costs can differ (for example L2 data fees).');
  return L.join('\n');
}

function proofModule(c) {
  const data = {
    label: LABEL,
    networks: c.nets.map((n) => ({
      chainId: n.chainId, name: n.name, deployed: n.deployed,
      ...(n.deployed ? { factory: n.deployment.factory, factoryCodeHash: n.deployment.factoryCodeHash, verifier: n.deployment.verifier, verifierCodeHash: n.deployment.verifierCodeHash, ...(n.deployment.factoryV2 ? { factoryV2: n.deployment.factoryV2, factoryV2CodeHash: n.deployment.factoryV2CodeHash, mlDsaVerifier: n.deployment.mlDsaVerifier, mlDsaVerifierCodeHash: n.deployment.mlDsaVerifierCodeHash } : {}), commit: n.deployment.commit } : {}),
    })),
    gas: c.gas.map((g) => ({ label: g.label, exec: g.exec, tx: g.tx })),
    verifierVerifyMedian: c.verifierVerify,
    deployCost: c.deployCost,
  };
  return `// GENERATED by chain/scripts/render-proof.mjs from deployments/*.json and gas/*.txt. Do not edit.\nexport const PROOF = ${JSON.stringify(data, null, 2)};\n`;
}

/** QVault creation code for the app's local CREATE2 address computation (app/lib/create2.js). */
function create2Module() {
  const v = JSON.parse(read(at(CHAIN_DIR, 'test/vectors/create2.json')));
  if (!/^0x[0-9a-fA-F]+$/.test(v.creationCode) || !/^0x[0-9a-fA-F]{64}$/.test(v.creationCodeHash)) {
    throw new Error('test/vectors/create2.json: bad creationCode / creationCodeHash');
  }
  return [
    '// GENERATED by chain/scripts/render-proof.mjs from test/vectors/create2.json (forge test_exportCreate2Vector). Do not edit.',
    "// QVault creation code: the app computes vault addresses with it and refuses when the RPC's factory.predict differs.",
    `export const QVAULT_CREATION_CODE_HASH = '${v.creationCodeHash.toLowerCase()}';`,
    `export const QVAULT_CREATION_CODE = '${v.creationCode.toLowerCase()}';`,
    '',
  ].join('\n');
}

/** QVaultV2 creation code for the app's local CREATE2 address computation. */
function create2V2Module() {
  const v = JSON.parse(read(at(CHAIN_DIR, 'test/vectors/create2-v2.json')));
  if (!/^0x[0-9a-fA-F]+$/.test(v.creationCode) || !/^0x[0-9a-fA-F]{64}$/.test(v.creationCodeHash)) {
    throw new Error('test/vectors/create2-v2.json: bad creationCode / creationCodeHash');
  }
  return [
    '// GENERATED by chain/scripts/render-proof.mjs from test/vectors/create2-v2.json (forge test_exportCreate2VectorV2). Do not edit.',
    "// QVaultV2 creation code: the app computes V2 vault addresses with it and refuses when the RPC's factoryV2.predict differs.",
    `export const QVAULT_V2_CREATION_CODE_HASH = '${v.creationCodeHash.toLowerCase()}';`,
    `export const QVAULT_V2_CREATION_CODE = '${v.creationCode.toLowerCase()}';`,
    '',
  ].join('\n');
}

/** Replace the marked region of `text` with `body`. Throws if the markers are missing. */
export function spliceRegion(text, body) {
  const a = text.indexOf(START);
  const b = text.indexOf(END);
  if (a < 0 || b < a) throw new Error('proof markers missing');
  return `${text.slice(0, a + START.length)}\n${body}\n${text.slice(b)}`;
}

/** Map of absolute file URL -> desired content. */
export function renderAll() {
  const c = collect();
  const out = new Map();
  const rootReadme = at(ROOT, 'README.md');
  const chainReadme = at(CHAIN_DIR, 'README.md');
  out.set(rootReadme.href, spliceRegion(read(rootReadme), markdown(c, 'chain/')));
  out.set(chainReadme.href, spliceRegion(read(chainReadme), markdown(c, '')));
  out.set(at(CHAIN_DIR, 'app/proof.js').href, proofModule(c));
  out.set(at(CHAIN_DIR, 'app/lib/create2-params.js').href, create2Module());
  out.set(at(CHAIN_DIR, 'app/lib/create2-v2-params.js').href, create2V2Module());
  return out;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const check = process.argv.includes('--check');
  let stale = 0;
  for (const [href, content] of renderAll()) {
    const u = new URL(href);
    const cur = existsSync(u) ? read(u) : null;
    if (cur === content) continue;
    stale++;
    if (!check) writeFileSync(u, content);
  }
  if (check && stale) { console.error(`${stale} file(s) out of date; run node chain/scripts/render-proof.mjs`); process.exit(1); }
  console.log(check ? 'proof up to date' : `rendered (${stale} file(s) changed)`);
}
