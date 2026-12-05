// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {QVault} from "../src/QVault.sol";
import {QVaultFactory} from "../src/QVaultFactory.sol";
import {WotsMerkleVerifier} from "../src/verifiers/WotsMerkleVerifier.sol";
import {SparseWotsTree} from "./utils/SparseWotsTree.sol";
import {MockERC20} from "./mocks/MockERC20.sol";

/// @notice Measures gas per action kind (and factory create) and writes gas/actions.txt, one `name value` per line.
/// The docs gas table is rendered from that file (scripts/render-proof.mjs).
contract GasTest is Test {
    bytes32 constant SEED = keccak256("qvault gas seed");
    bytes32 constant SEED2 = keccak256("qvault gas seed 2");

    QVaultFactory factory;
    SparseWotsTree tree;
    QVault vault;
    address alice = address(0xA11CE);

    function setUp() public {
        vm.chainId(46630);
        factory = new QVaultFactory(new WotsMerkleVerifier());
        uint32[] memory leaves = new uint32[](4);
        (leaves[0], leaves[1], leaves[2], leaves[3]) = (0, 1, 2, 3);
        tree = new SparseWotsTree(SEED, leaves);
        vault = QVault(payable(factory.create(tree.pubSeed(), tree.root())));
        vm.deal(address(vault), 10 ether);
    }

    function _measure(uint32 leaf, uint8 kind, bytes memory params) internal returns (uint256 used) {
        bytes memory sig = tree.signLeaf(leaf, vault.digest(kind, params));
        uint256 g = gasleft();
        vault.execute(kind, params, sig);
        used = g - gasleft();
    }

    function test_writeActionGas() public {
        MockERC20 token = new MockERC20();
        token.mint(address(vault), 100e18);
        uint32[] memory one = new uint32[](1);
        SparseWotsTree next = new SparseWotsTree(SEED2, one);

        uint256 g = gasleft();
        factory.create(keccak256("gas ps"), keccak256("gas root"));
        uint256 create = g - gasleft();

        uint256 eth = _measure(0, 0, abi.encode(alice, 1 ether));
        uint256 erc = _measure(1, 1, abi.encode(address(token), alice, 1e18));
        uint256 rot = _measure(2, 2, abi.encode(next.pubSeed(), next.root()));

        // Migrate is measured on a second vault (own key) so the rotation above does not interfere.
        SparseWotsTree t2 = new SparseWotsTree(keccak256("gas seed 3"), one);
        QVault v2 = QVault(payable(factory.create(t2.pubSeed(), t2.root())));
        vm.deal(address(v2), 10 ether);
        token.mint(address(v2), 100e18);
        address newVault = factory.create(keccak256("new ps"), keccak256("new root"));
        address[] memory tokens = new address[](1);
        tokens[0] = address(token);
        bytes memory mp = abi.encode(newVault, tokens);
        bytes memory msig = t2.signLeaf(0, v2.digest(3, mp));
        g = gasleft();
        v2.execute(3, mp, msig);
        uint256 mig = g - gasleft();

        string memory out = string.concat(
            "factory_create ", vm.toString(create), "\n",
            "execute_TransferETH ", vm.toString(eth), "\n",
            "execute_TransferERC20 ", vm.toString(erc), "\n",
            "execute_RotateKey ", vm.toString(rot), "\n",
            "execute_Migrate_ETH_and_1_token ", vm.toString(mig), "\n"
        );
        vm.writeFile("./gas/actions.txt", out);
    }
}
