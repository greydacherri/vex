// Supported chains. The app is static, so the deployment addresses live here.
// After a deploy, copy `factory`, `verifier`, `factoryV2` and `mlDsaVerifier` (null where not deployed) from chain/deployments/<chainId>.json into the entry below
// (and keep the CSP connect-src in index.html equal to the `rpc` values here + mempool.space;
// test/config.test.mjs checks both).
export const CHAINS = {
  46630: {
    name: 'Robinhood Chain Testnet',
    rpc: 'https://rpc.testnet.chain.robinhood.com',
    explorer: 'https://explorer.testnet.chain.robinhood.com',
    currency: 'ETH',
    factory: '0x7aEA07A77D7Fe9a4fd9241BaA3dbcA7E0b80dd72',
    verifier: '0x11E891C95cB0D6190327A784f7E8c52C03f80f3A',
    factoryV2: '0x4C48cf19243e6534ad59a36f61b542175aFC4dC6',
    mlDsaVerifier: '0x95B65ebEF184CC38CF24Ee04975dA658305aA659',
  },
  84532: {
    name: 'Base Sepolia',
    rpc: 'https://sepolia.base.org',
    explorer: 'https://sepolia.basescan.org',
    currency: 'ETH',
    factory: null, // not deployed yet
    verifier: null,
    factoryV2: null, // not deployed yet
    mlDsaVerifier: null,
  },
  31337: {
    name: 'Local (anvil)',
    rpc: 'http://127.0.0.1:8545',
    explorer: null,
    currency: 'ETH',
    factory: '0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512', // deployments/31337.json
    verifier: '0x5FbDB2315678afecb367f032d93F642f64180aa3', // deployments/31337.json (also the V2 recovery-key verifier)
    factoryV2: '0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9', // deployments/31337.json
    mlDsaVerifier: '0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0', // deployments/31337.json
  },
};

export const DEFAULT_CHAIN = 46630;

// Read-only mainnet RPCs for the Scan tab (eth_getTransactionCount only). Never offered as chains to
// transact on. Keep their origins in the CSP connect-src in index.html (test/config.test.mjs checks it).
// Robinhood Chain mainnet (chain ID 4663) URL per https://docs.robinhood.com/chain/connecting
export const SCAN_RPCS = [
  { name: 'Ethereum', url: 'https://ethereum-rpc.publicnode.com' },
  { name: 'Base', url: 'https://mainnet.base.org' },
  { name: 'Robinhood Chain', url: 'https://rpc.mainnet.chain.robinhood.com' },
];
