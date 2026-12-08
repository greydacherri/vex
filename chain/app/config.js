// Supported chains. The app is static, so the deployment addresses live here.
// After a deploy, copy `factory`, `verifier`, `factoryV2` and `mlDsaVerifier` (null where not deployed) from chain/deployments/<chainId>.json into the entry below
// (and keep the CSP connect-src in index.html equal to the `rpc` values here + mempool.space;
// test/config.test.mjs checks both).
export const CHAINS = {
  4663: {
    name: 'Robinhood Chain',
    rpc: 'https://rpc.mainnet.chain.robinhood.com', // per https://docs.robinhood.com/chain/connecting
    explorer: 'https://robinhoodchain.blockscout.com',
    currency: 'ETH',
    mainnet: true, // real funds: the app warns that the contracts are not audited
    factory: '0xD481D5cFA40F1A37810E4353E5dA34303Dfffba0', // deployments/4663.json (same addresses on every mainnet)
    verifier: '0x6493156bdE8CDEF7aBA7b282528E443f8ad7c036',
    factoryV2: '0x53c97346346afBFD70df05826843d2fdB3e60dDc',
    mlDsaVerifier: '0x1Cebe732cDD9349A269ed90F22E0e03Fc6D79AdF',
  },
  // Other mainnets: the same contracts, deployed by the owner (chain/script/README.md). Real funds, not audited.
  1: {
    name: 'Ethereum',
    rpc: 'https://ethereum-rpc.publicnode.com',
    explorer: 'https://etherscan.io',
    currency: 'ETH',
    mainnet: true,
    factory: '0xD481D5cFA40F1A37810E4353E5dA34303Dfffba0', // deployments/1.json (same addresses on every mainnet)
    verifier: '0x6493156bdE8CDEF7aBA7b282528E443f8ad7c036',
    factoryV2: '0x53c97346346afBFD70df05826843d2fdB3e60dDc',
    mlDsaVerifier: '0x1Cebe732cDD9349A269ed90F22E0e03Fc6D79AdF',
  },
  8453: {
    name: 'Base',
    rpc: 'https://mainnet.base.org',
    explorer: 'https://basescan.org',
    currency: 'ETH',
    mainnet: true,
    factory: '0xD481D5cFA40F1A37810E4353E5dA34303Dfffba0', // deployments/8453.json (same addresses on every mainnet)
    verifier: '0x6493156bdE8CDEF7aBA7b282528E443f8ad7c036',
    factoryV2: '0x53c97346346afBFD70df05826843d2fdB3e60dDc',
    mlDsaVerifier: '0x1Cebe732cDD9349A269ed90F22E0e03Fc6D79AdF',
  },
  42161: {
    name: 'Arbitrum One',
    rpc: 'https://arb1.arbitrum.io/rpc',
    explorer: 'https://arbiscan.io',
    currency: 'ETH',
    mainnet: true,
    factory: '0xD481D5cFA40F1A37810E4353E5dA34303Dfffba0', // deployments/42161.json (same addresses on every mainnet)
    verifier: '0x6493156bdE8CDEF7aBA7b282528E443f8ad7c036',
    factoryV2: '0x53c97346346afBFD70df05826843d2fdB3e60dDc',
    mlDsaVerifier: '0x1Cebe732cDD9349A269ed90F22E0e03Fc6D79AdF',
  },
  10: {
    name: 'Optimism',
    rpc: 'https://mainnet.optimism.io',
    explorer: 'https://optimistic.etherscan.io',
    currency: 'ETH',
    mainnet: true,
    factory: '0xD481D5cFA40F1A37810E4353E5dA34303Dfffba0', // deployments/10.json (same addresses on every mainnet)
    verifier: '0x6493156bdE8CDEF7aBA7b282528E443f8ad7c036',
    factoryV2: '0x53c97346346afBFD70df05826843d2fdB3e60dDc',
    mlDsaVerifier: '0x1Cebe732cDD9349A269ed90F22E0e03Fc6D79AdF',
  },
  56: {
    name: 'BNB Chain',
    rpc: 'https://bsc-dataseed.bnbchain.org',
    explorer: 'https://bscscan.com',
    currency: 'BNB',
    mainnet: true,
    factory: '0xD481D5cFA40F1A37810E4353E5dA34303Dfffba0', // deployments/56.json (same addresses on every mainnet)
    verifier: '0x6493156bdE8CDEF7aBA7b282528E443f8ad7c036',
    factoryV2: '0x53c97346346afBFD70df05826843d2fdB3e60dDc',
    mlDsaVerifier: '0x1Cebe732cDD9349A269ed90F22E0e03Fc6D79AdF',
  },
  137: {
    name: 'Polygon',
    rpc: 'https://polygon.drpc.org', // publicnode refuses receipts without a token
    explorer: 'https://polygonscan.com',
    currency: 'POL',
    mainnet: true,
    factory: '0xD481D5cFA40F1A37810E4353E5dA34303Dfffba0', // deployments/137.json (same addresses on every mainnet)
    verifier: '0x6493156bdE8CDEF7aBA7b282528E443f8ad7c036',
    factoryV2: '0x53c97346346afBFD70df05826843d2fdB3e60dDc',
    mlDsaVerifier: '0x1Cebe732cDD9349A269ed90F22E0e03Fc6D79AdF',
  },
  46630: {
    name: 'Robinhood Chain Testnet',
    rpc: 'https://rpc.testnet.chain.robinhood.com',
    explorer: 'https://explorer.testnet.chain.robinhood.com',
    currency: 'ETH',
    factory: '0xEF331F02F3D976BEe04f9e76D8f2d18078A8a18E', // deployments/46630.json
    verifier: '0xA81206b34F33E8f952f54E8642f6Ae258a3Ff663',
    factoryV2: '0x498e39586D0a8E91CB2e1Ff25c02A66cDE517C89',
    mlDsaVerifier: '0x3372C1dc4D13b985d603f0347379e0BA1E540d97',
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
