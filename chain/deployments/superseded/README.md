# Superseded deployments

Deployments whose contracts are older than the current source. They stay on chain (nothing can remove them), but the
app no longer points at them and `render-proof.mjs` does not list them.

- `46630-430b1e7.json`: Robinhood Chain Testnet, built from `430b1e7`. Superseded by the pre-audit fixes (stage-1
  leaf burning with a fixed action gas, the VexV2 "VEX_V2" ML-DSA context, no return to an earlier main key, leaf
  burning on rejected recovery proposals). Vaults made there keep working with an older copy of the app, but the
  current app computes different vault addresses and refuses that factory. Redeploy with `script/README.md`.
