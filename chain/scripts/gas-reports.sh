#!/usr/bin/env sh
# Regenerates the committed forge gas reports gas/verifier.txt and gas/vault.txt (read by render-proof.mjs).
# Only forge's stdout goes into the files, without colour; stderr (compiler logs, which carry timestamps and
# absolute paths) is dropped. The files are then checked for escape codes, log lines and machine paths.
# Run from anywhere: sh chain/scripts/gas-reports.sh
set -eu
cd "$(dirname "$0")/.."

forge test --color never --match-test test_vectorsVerify --gas-report 2>/dev/null > gas/verifier.txt
forge test --color never --match-contract '^(KeycoveTest|KeycoveInvariantTest|WotsMerkleVerifierTest)$' --gas-report 2>/dev/null > gas/vault.txt

esc=$(printf '\033')
if grep -n -E "${esc}\[|[A-Za-z]:[\\/]|/(Users|home)/| (WARN|ERROR) " gas/verifier.txt gas/vault.txt; then
  echo "gas-reports: forge log output, escape codes or machine paths in the gas files (lines above)" >&2
  exit 1
fi
echo "gas-reports: wrote gas/verifier.txt and gas/vault.txt"
