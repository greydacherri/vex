# Testnet deploy (owner steps)

1. Create a fresh wallet that is not linked to any other identity or funds.
2. Fund it from the faucets:
   - Robinhood Chain testnet: https://faucet.testnet.chain.robinhood.com
   - Base Sepolia: use any Base Sepolia faucet.
3. `cd chain && cp .env.example .env`, then put the key in `.env` as `DEPLOYER_KEY` (the 0x-prefixed hex key)
   (`chain/.env` is gitignored).
4. `source .env && export DEPLOY_COMMIT=$(git rev-parse --short HEAD)`
5. Deploy (writes `deployments/<chainId>.json`):
   - `forge script script/Deploy.s.sol --rpc-url $RPC_46630 --broadcast`
   - `forge script script/Deploy.s.sol --rpc-url $RPC_84532 --broadcast`
6. Commit only `deployments/*.json`.

One run deploys four contracts, in this order (stage-1 contracts first, so their addresses do not depend on stage 2):
`WotsMerkleVerifier`, `QVaultFactory`, `MlDsa65Verifier` (its constructor also deploys the ML-DSA key factory,
about 7.3M gas, one transaction, well under the 16,777,216 per-transaction cap) and `QVaultFactoryV2` (about 1.9M gas).
Use `--slow` if the RPC rate-limits. The deployment JSON keeps the stage-1 fields (`verifier`, `factory`, code hashes)
and adds `mlDsaVerifier`, `factoryV2` and their code hashes.

Never paste the key in chat and never commit it.
