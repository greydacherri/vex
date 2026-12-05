// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice Runs one call as a nested call and reports the gas it used.
///
/// forge runs with isolate = true, so a gasleft() delta around a call made directly from a test body is the gas of a
/// whole transaction (it includes the 21,000 base cost and calldata, or the EIP-7623 calldata floor). To get
/// execution gas alone, calls are made through GasMeter (a nested call, not a transaction): "exec" is the gas the
/// nested call used (it includes the CALL itself, so it over-states slightly). Each GasMeter.run from a test body is
/// its own isolated transaction, so the measured call starts cold.
contract GasMeter {
    function run(address target, bytes calldata cd, uint256 gasLimit)
        external
        returns (bool ok, bytes memory ret, uint256 used)
    {
        used = gasleft();
        (ok, ret) = target.call{gas: gasLimit}(cd);
        used -= gasleft();
    }
}

/// @notice Transaction gas estimates against the per-transaction cap (EIP-7825).
abstract contract TxGas {
    uint256 internal constant TX_GAS_CAP = 16_777_216; // EIP-7825

    /// @dev 4 per zero byte, 16 per non-zero byte.
    function _calldataGas(bytes memory data) internal pure returns (uint256 g) {
        for (uint256 i = 0; i < data.length; i++) {
            g += data[i] == 0 ? 4 : 16;
        }
    }

    /// @dev Gas of a transaction sending `cd` whose execution uses `execGas`: 21,000 + max(calldata gas + execGas,
    /// EIP-7623 floor of 10 per token), tokens = zero bytes + 4 per non-zero byte (calldata gas = 4 per token).
    function _txGas(uint256 execGas, bytes memory cd) internal pure returns (uint256) {
        uint256 std = _calldataGas(cd);
        uint256 floor = (std / 4) * 10;
        return 21000 + (std + execGas > floor ? std + execGas : floor);
    }

    /// @dev The execution gas a transaction sending `cd` has left under the cap.
    function _capExecGas(bytes memory cd) internal pure returns (uint256) {
        return TX_GAS_CAP - 21000 - _calldataGas(cd);
    }
}
