// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {QVaultV2} from "../src/QVaultV2.sol";
import {IMlDsa65Verifier} from "../src/interfaces/IMlDsa65Verifier.sol";
import {IPQVerifier} from "../src/interfaces/IPQVerifier.sol";
import {MlDsa65Verifier} from "../src/verifiers/MlDsa65Verifier.sol";
import {WotsMerkleVerifier} from "../src/verifiers/WotsMerkleVerifier.sol";
import {MockERC20} from "./mocks/MockERC20.sol";
import {NoReturnERC20} from "./mocks/NoReturnERC20.sol";
import {MlDsaFixtures} from "./utils/MlDsaFixtures.sol";
import {GasMeter, TxGas} from "./utils/TxGas.sol";

/// @notice Receiver that re-enters `execute` once from its `receive` hook and records the outcome.
contract ReentererV2 {
    QVaultV2 public vault;
    uint8 public kind;
    bytes public params;
    bytes public pk;
    bytes public sig;
    bool public attempted;
    bool public reentrySucceeded;
    bytes public reentryError;

    function arm(QVaultV2 v, uint8 k, bytes calldata p, bytes calldata key, bytes calldata s) external {
        vault = v;
        kind = k;
        params = p;
        pk = key;
        sig = s;
    }

    receive() external payable {
        if (attempted) return;
        attempted = true;
        try vault.execute(kind, params, pk, sig) {
            reentrySucceeded = true;
        } catch (bytes memory e) {
            reentryError = e;
        }
    }
}

contract RejectingReceiverV2 {
    receive() external payable {
        revert("no");
    }
}

/// @notice QVaultV2, main-key path (kinds 0-3).
///
/// Signatures come from test/vectors/v2-fixtures.json (scripts/make-v2-fixtures.mjs), signed in JS for a vault at
/// FIX_VAULT on chain FIX_CHAIN_ID. The vault is placed there with deployCodeTo and every contract a fixture's params
/// name (tokens, receivers) is placed at its fixed address with vm.etch. Before a fixture signature is used, `_case`
/// asserts that the Solidity-built params equal the fixture's params and that vault.digest(...) equals the fixture
/// digest, so any drift between the contract, this test and the generator fails loudly.
contract QVaultV2Test is Test, MlDsaFixtures, TxGas {
    uint8 constant TRANSFER_ETH = 0;
    uint8 constant TRANSFER_ERC20 = 1;
    uint8 constant ROTATE_MAIN = 2;
    uint8 constant MIGRATE = 3;

    uint256 constant SIG_BYTES = 3309;

    bytes32 constant REC_SEED = keccak256("qvault v2 test recovery pubSeed");
    bytes32 constant REC_ROOT = keccak256("qvault v2 test recovery root");
    address constant G1 = address(0x6001);
    address constant G2 = address(0x6002);
    address constant G3 = address(0x6003);
    address constant TWIN = 0x7100000000000000000000000000000000000007;

    event Executed(uint256 indexed nonce, uint8 kind);
    event MainKeyRotated(bytes32 newMainKeyHash);
    event Migrated(address newVault);

    MlDsa65Verifier ml;
    WotsMerkleVerifier wots;
    GasMeter meter;
    QVaultV2 vault;

    bytes pkMain;
    bytes32 hMain;
    bytes pkNext;
    bytes32 hNext;
    bytes pkUnreg;
    bytes32 hUnreg;

    function setUp() public {
        vm.chainId(FIX_CHAIN_ID);
        string memory j = _fixtures();
        assertEq(vm.parseJsonUint(j, ".chainId"), FIX_CHAIN_ID, "fixture chain id");
        assertEq(vm.parseJsonAddress(j, ".vault"), FIX_VAULT, "fixture vault address");

        ml = new MlDsa65Verifier();
        wots = new WotsMerkleVerifier();
        meter = new GasMeter();
        (pkMain, hMain) = _fixtureKey("main");
        (pkNext, hNext) = _fixtureKey("next");
        (pkUnreg, hUnreg) = _fixtureKey("unregistered");
        assertEq(ml.register(pkMain), hMain);
        assertEq(ml.register(pkNext), hNext);
        assertFalse(ml.isRegistered(hUnreg));

        vault = _deploy(FIX_VAULT, hMain, _guardians(G1, G2, G3));
        vm.deal(address(vault), 10 ether);

        vm.etch(FIX_TOKEN, address(new MockERC20()).code);
        vm.etch(FIX_NR_TOKEN, address(new NoReturnERC20()).code);
        vm.etch(FIX_REENTER, address(new ReentererV2()).code);
        vm.etch(FIX_REJECT, address(new RejectingReceiverV2()).code);
    }

    // ---------------------------------------------------------------- helpers

    function _guardians(address a, address b, address c) internal pure returns (address[3] memory g) {
        (g[0], g[1], g[2]) = (a, b, c);
    }

    function _args(bytes32 mainHash, address[3] memory g) internal view returns (bytes memory) {
        return abi.encode(address(ml), address(wots), mainHash, REC_SEED, REC_ROOT, g);
    }

    function _deploy(address target, bytes32 mainHash, address[3] memory g) internal returns (QVaultV2) {
        deployCodeTo("QVaultV2.sol:QVaultV2", _args(mainHash, g), target);
        return QVaultV2(payable(target));
    }

    function _pk(string memory key) internal view returns (bytes memory) {
        bytes32 k = keccak256(bytes(key));
        if (k == keccak256("main")) return pkMain;
        if (k == keccak256("next")) return pkNext;
        if (k == keccak256("unregistered")) return pkUnreg;
        revert("unknown fixture key");
    }

    /// @dev Spec digest, computed independently of the vault.
    function _specDigest(address v, uint256 n, uint8 kind, bytes memory params) internal view returns (bytes32) {
        return keccak256(abi.encode(keccak256("QVAULT_V2_ACTION"), block.chainid, v, n, kind, keccak256(params)));
    }

    /// @dev Loads fixture `name` and checks it against what this test builds and what the vault would sign now.
    function _case(string memory name, uint8 kind, bytes memory params) internal returns (FixtureCase memory c) {
        c = _fixtureCase(name);
        assertEq(c.kind, kind, string.concat(name, ": kind"));
        assertEq(c.params, params, string.concat(name, ": params"));
        assertEq(c.nonce, vault.nonce(), string.concat(name, ": nonce"));
        assertEq(c.digest, _specDigest(address(vault), c.nonce, kind, params), string.concat(name, ": spec digest"));
        assertEq(vault.digest(kind, params), c.digest, string.concat(name, ": vault digest"));
        assertEq(c.sig.length, SIG_BYTES, string.concat(name, ": sig length"));
    }

    function _exec(FixtureCase memory c) internal {
        vault.execute(c.kind, c.params, _pk(c.key), c.sig);
    }

    function _flip(bytes memory b, uint256 bit) internal pure returns (bytes memory c) {
        c = bytes.concat(b);
        c[bit / 8] = c[bit / 8] ^ bytes1(uint8(1) << uint8(bit % 8));
    }

    function _ethParams(address to, uint256 amount) internal pure returns (bytes memory) {
        return abi.encode(to, amount);
    }

    function _assertUntouched() internal view {
        assertEq(vault.nonce(), 0, "nonce consumed");
        assertEq(vault.mainKeyHash(), hMain, "main key changed");
        assertEq(address(vault).balance, 10 ether, "balance changed");
    }

    // ---------------------------------------------------------------- construction

    function test_constructorState() public view {
        assertEq(address(vault.mlDsaVerifier()), address(ml));
        assertEq(address(vault.recoveryVerifier()), address(wots));
        assertEq(vault.mainKeyHash(), hMain);
        assertEq(vault.nonce(), 0);
        assertEq(vault.recPubSeed(), REC_SEED);
        assertEq(vault.recRoot(), REC_ROOT);
        assertEq(vault.guardians(0), G1);
        assertEq(vault.guardians(1), G2);
        assertEq(vault.guardians(2), G3);
        assertTrue(vault.usedRecoveryKey(keccak256(abi.encode(REC_SEED, REC_ROOT))), "initial recovery key recorded");
    }

    function test_constructorRejectsUnregisteredMainKey() public {
        vm.expectRevert(QVaultV2.KeyNotRegistered.selector);
        new QVaultV2(ml, wots, hUnreg, REC_SEED, REC_ROOT, _guardians(G1, G2, G3));
        vm.expectRevert(QVaultV2.KeyNotRegistered.selector);
        new QVaultV2(ml, wots, bytes32(0), REC_SEED, REC_ROOT, _guardians(G1, G2, G3));
    }

    function test_constructorGuardians() public {
        // All zero: guardians disabled, allowed.
        QVaultV2 v = new QVaultV2(ml, wots, hMain, REC_SEED, REC_ROOT, _guardians(address(0), address(0), address(0)));
        assertEq(v.guardians(0), address(0));
        address[3][5] memory bad = [
            _guardians(G1, G1, G3),
            _guardians(G1, G2, G1),
            _guardians(G1, G2, G2),
            _guardians(G1, address(0), G3),
            _guardians(address(0), address(0), G3)
        ];
        for (uint256 i; i < bad.length; ++i) {
            vm.expectRevert(QVaultV2.BadGuardians.selector);
            new QVaultV2(ml, wots, hMain, REC_SEED, REC_ROOT, bad[i]);
        }
    }

    function test_receivesETH() public {
        vm.deal(FIX_ALICE, 1 ether);
        vm.prank(FIX_ALICE);
        (bool ok,) = address(vault).call{value: 1 ether}("");
        assertTrue(ok);
        assertEq(address(vault).balance, 11 ether);
    }

    // ---------------------------------------------------------------- digest

    function test_digestMatchesSpec() public {
        bytes memory p = _ethParams(FIX_ALICE, 1 ether);
        assertEq(vault.digest(TRANSFER_ETH, p), _specDigest(address(vault), 0, TRANSFER_ETH, p));
        assertEq(vault.digest(6, ""), _specDigest(address(vault), 0, 6, ""));
        // And the JS-computed fixture digests agree with both (checked inside _case).
        _case("eth_transfer", TRANSFER_ETH, _ethParams(FIX_ALICE, 1.5 ether));
        _case("rotate_next", ROTATE_MAIN, abi.encode(hNext));
    }

    function test_digestBindsChainIdAndVault() public {
        FixtureCase memory c = _case("eth_transfer", TRANSFER_ETH, _ethParams(FIX_ALICE, 1.5 ether));

        // Another vault with the same main key: different digest, signature refused.
        QVaultV2 twin = _deploy(TWIN, hMain, _guardians(G1, G2, G3));
        vm.deal(TWIN, 10 ether);
        assertTrue(twin.digest(c.kind, c.params) != c.digest, "digest binds the vault");
        vm.expectRevert(QVaultV2.InvalidSignature.selector);
        twin.execute(c.kind, c.params, pkMain, c.sig);

        // Same vault on another chain: different digest, signature refused.
        vm.chainId(84532);
        assertTrue(vault.digest(c.kind, c.params) != c.digest, "digest binds the chain id");
        vm.expectRevert(QVaultV2.InvalidSignature.selector);
        vault.execute(c.kind, c.params, pkMain, c.sig);
        _assertUntouched();

        // Back on the signed chain the signature works.
        vm.chainId(FIX_CHAIN_ID);
        _exec(c);
        assertEq(FIX_ALICE.balance, 1.5 ether);
    }

    // ---------------------------------------------------------------- transfers

    function test_transferETH() public {
        FixtureCase memory c = _case("eth_transfer", TRANSFER_ETH, _ethParams(FIX_ALICE, 1.5 ether));
        vm.expectEmit(true, false, false, true, address(vault));
        emit Executed(0, TRANSFER_ETH);
        vm.prank(address(0xCAFE)); // anyone may submit (relayers welcome)
        _exec(c);
        assertEq(FIX_ALICE.balance, 1.5 ether);
        assertEq(address(vault).balance, 8.5 ether);
        assertEq(vault.nonce(), 1);
        assertEq(vault.mainKeyHash(), hMain);
    }

    function test_transferERC20() public {
        MockERC20(FIX_TOKEN).mint(address(vault), 100e18);
        _exec(_case("erc20_transfer", TRANSFER_ERC20, abi.encode(FIX_TOKEN, FIX_ALICE, 40e18)));
        assertEq(MockERC20(FIX_TOKEN).balanceOf(FIX_ALICE), 40e18);
        assertEq(MockERC20(FIX_TOKEN).balanceOf(address(vault)), 60e18);
        assertEq(vault.nonce(), 1);
    }

    function test_transferTokenWithoutReturnValue() public {
        NoReturnERC20(FIX_NR_TOKEN).mint(address(vault), 100e18);
        _exec(_case("erc20_noreturn", TRANSFER_ERC20, abi.encode(FIX_NR_TOKEN, FIX_ALICE, 25e18)));
        assertEq(NoReturnERC20(FIX_NR_TOKEN).balanceOf(FIX_ALICE), 25e18);
        assertEq(NoReturnERC20(FIX_NR_TOKEN).balanceOf(address(vault)), 75e18);
    }

    function test_transferERC20ToNonContractReverts() public {
        FixtureCase memory c = _case("erc20_nocode", TRANSFER_ERC20, abi.encode(FIX_NOCODE, FIX_ALICE, 1));
        vm.expectRevert(QVaultV2.TransferFailed.selector);
        _exec(c);
        _assertUntouched();
    }

    function test_transferERC20InsufficientReverts() public {
        MockERC20(FIX_TOKEN).mint(address(vault), 1e18);
        FixtureCase memory c = _case("erc20_insufficient", TRANSFER_ERC20, abi.encode(FIX_TOKEN, FIX_ALICE, 1000e18));
        vm.expectRevert(QVaultV2.TransferFailed.selector);
        _exec(c);
        _assertUntouched();
        assertEq(MockERC20(FIX_TOKEN).balanceOf(address(vault)), 1e18);
    }

    function test_transferMoreThanBalanceReverts() public {
        FixtureCase memory c = _case("eth_too_much", TRANSFER_ETH, _ethParams(FIX_ALICE, 11 ether));
        vm.expectRevert(QVaultV2.TransferFailed.selector);
        _exec(c);
        _assertUntouched();
    }

    function test_transferToRejectingReceiverReverts() public {
        FixtureCase memory c = _case("eth_rejected", TRANSFER_ETH, _ethParams(FIX_REJECT, 1 ether));
        vm.expectRevert(QVaultV2.TransferFailed.selector);
        _exec(c);
        _assertUntouched();
    }

    // ---------------------------------------------------------------- main key rotation

    function test_rotateMain() public {
        FixtureCase memory c = _case("rotate_next", ROTATE_MAIN, abi.encode(hNext));
        vm.expectEmit(true, false, false, true, address(vault));
        emit Executed(0, ROTATE_MAIN);
        vm.expectEmit(false, false, false, true, address(vault));
        emit MainKeyRotated(hNext);
        _exec(c);
        assertEq(vault.mainKeyHash(), hNext);
        assertEq(vault.nonce(), 1);

        // The old key is refused even with a valid signature over the current digest.
        bytes memory p = _ethParams(FIX_ALICE, 1 ether);
        FixtureCase memory old = _case("main_after_rotate", TRANSFER_ETH, p);
        assertEq(old.key, "main");
        vm.expectRevert(QVaultV2.WrongKey.selector);
        vault.execute(TRANSFER_ETH, p, pkMain, old.sig);
        // ...and it cannot pass by presenting the new key with the old key's signature.
        vm.expectRevert(QVaultV2.InvalidSignature.selector);
        vault.execute(TRANSFER_ETH, p, pkNext, old.sig);

        // The new key works.
        FixtureCase memory nw = _case("next_after_rotate", TRANSFER_ETH, p);
        assertEq(nw.key, "next");
        _exec(nw);
        assertEq(FIX_ALICE.balance, 1 ether);
        assertEq(vault.nonce(), 2);
    }

    function test_rotateToUnregisteredReverts() public {
        FixtureCase memory c = _case("rotate_unregistered", ROTATE_MAIN, abi.encode(hUnreg));
        vm.expectRevert(QVaultV2.KeyNotRegistered.selector);
        _exec(c);
        _assertUntouched();
    }

    function test_rotateToZeroReverts() public {
        FixtureCase memory c = _case("rotate_zero", ROTATE_MAIN, abi.encode(bytes32(0)));
        vm.expectRevert(QVaultV2.KeyNotRegistered.selector);
        _exec(c);
        _assertUntouched();
    }

    function test_rotateToSameReverts() public {
        FixtureCase memory c = _case("rotate_same", ROTATE_MAIN, abi.encode(hMain));
        vm.expectRevert(QVaultV2.SameKey.selector);
        _exec(c);
        _assertUntouched();
    }

    // ---------------------------------------------------------------- migration

    function test_migrateMovesEverything() public {
        MockERC20(FIX_TOKEN).mint(address(vault), 7e18);
        NoReturnERC20(FIX_NR_TOKEN).mint(address(vault), 9e18);
        address[] memory tokens = new address[](2);
        (tokens[0], tokens[1]) = (FIX_TOKEN, FIX_NR_TOKEN);
        FixtureCase memory c = _case("migrate", MIGRATE, abi.encode(FIX_NEW_VAULT, tokens));
        vm.expectEmit(false, false, false, true, address(vault));
        emit Migrated(FIX_NEW_VAULT);
        _exec(c);
        assertEq(FIX_NEW_VAULT.balance, 10 ether);
        assertEq(address(vault).balance, 0);
        assertEq(MockERC20(FIX_TOKEN).balanceOf(FIX_NEW_VAULT), 7e18);
        assertEq(NoReturnERC20(FIX_NR_TOKEN).balanceOf(FIX_NEW_VAULT), 9e18);
        assertEq(MockERC20(FIX_TOKEN).balanceOf(address(vault)), 0);
        assertEq(NoReturnERC20(FIX_NR_TOKEN).balanceOf(address(vault)), 0);
        assertEq(vault.nonce(), 1);
    }

    function test_migrateNonContractTokenReverts() public {
        address[] memory tokens = new address[](1);
        tokens[0] = FIX_NOCODE;
        FixtureCase memory c = _case("migrate_nocode", MIGRATE, abi.encode(FIX_NEW_VAULT, tokens));
        vm.expectRevert(QVaultV2.TransferFailed.selector);
        _exec(c);
        _assertUntouched();
    }

    // ---------------------------------------------------------------- authorisation

    function test_replayFails() public {
        FixtureCase memory c0 = _case("eth_transfer", TRANSFER_ETH, _ethParams(FIX_ALICE, 1.5 ether));
        // A signature for the next nonce is refused before its turn.
        FixtureCase memory c1 = _fixtureCase("eth_transfer_n1");
        vm.expectRevert(QVaultV2.InvalidSignature.selector);
        vault.execute(c1.kind, c1.params, pkMain, c1.sig);

        _exec(c0);
        // Exact replay of the executed call: nonce moved, digest changed.
        vm.expectRevert(QVaultV2.InvalidSignature.selector);
        _exec(c0);
        assertEq(vault.nonce(), 1);

        _exec(_case("eth_transfer_n1", TRANSFER_ETH, _ethParams(FIX_ALICE, 2 ether)));
        assertEq(FIX_ALICE.balance, 3.5 ether);
        assertEq(vault.nonce(), 2);
    }

    /// @dev Review focus: a pk that does not hash to mainKeyHash must revert, even with a valid signature by it.
    function test_wrongKeyReverts() public {
        FixtureCase memory c = _case("eth_transfer", TRANSFER_ETH, _ethParams(FIX_ALICE, 1.5 ether));
        // A registered key with a valid signature over the exact current digest.
        FixtureCase memory byNext = _fixtureCase("eth_transfer_by_next");
        assertEq(byNext.digest, c.digest);
        assertTrue(ml.verify(pkNext, byNext.digest, byNext.sig), "the signature itself is valid");
        vm.expectRevert(QVaultV2.WrongKey.selector);
        vault.execute(c.kind, c.params, pkNext, byNext.sig);
        // Unregistered key, truncated / extended / empty / bit-flipped main key.
        bytes memory shortPk = new bytes(pkMain.length - 1);
        for (uint256 i; i < shortPk.length; ++i) shortPk[i] = pkMain[i];
        bytes[5] memory bad = [pkUnreg, shortPk, bytes.concat(pkMain, hex"00"), bytes(""), _flip(pkMain, 8 * 100)];
        for (uint256 i; i < bad.length; ++i) {
            vm.expectRevert(QVaultV2.WrongKey.selector);
            vault.execute(c.kind, c.params, bad[i], c.sig);
        }
        _assertUntouched();
        _exec(c);
        assertEq(FIX_ALICE.balance, 1.5 ether);
    }

    /// @dev Review focus: a signature of the wrong length must revert, never pass.
    function test_wrongSigLengthReverts() public {
        FixtureCase memory c = _case("eth_transfer", TRANSFER_ETH, _ethParams(FIX_ALICE, 1.5 ether));
        bytes memory shortSig = new bytes(SIG_BYTES - 1);
        for (uint256 i; i < shortSig.length; ++i) shortSig[i] = c.sig[i];
        bytes[5] memory bad =
            [shortSig, bytes.concat(c.sig, hex"00"), bytes.concat(c.sig, c.sig), bytes(""), new bytes(SIG_BYTES)];
        for (uint256 i; i < bad.length; ++i) {
            vm.expectRevert(QVaultV2.InvalidSignature.selector);
            vault.execute(c.kind, c.params, pkMain, bad[i]);
        }
        _assertUntouched();
    }

    function test_tamperedSigReverts() public {
        FixtureCase memory c = _case("eth_transfer", TRANSFER_ETH, _ethParams(FIX_ALICE, 1.5 ether));
        uint256[6] memory bits = [uint256(0), 47 * 8 + 7, 48 * 8, 1000 * 8 + 3, 3248 * 8, 3308 * 8 + 7];
        for (uint256 i; i < bits.length; ++i) {
            vm.expectRevert(QVaultV2.InvalidSignature.selector);
            vault.execute(c.kind, c.params, pkMain, _flip(c.sig, bits[i]));
        }
        // The signature over other params, or the same params under another kind.
        vm.expectRevert(QVaultV2.InvalidSignature.selector);
        vault.execute(TRANSFER_ETH, _ethParams(FIX_ALICE, 2 ether), pkMain, c.sig);
        vm.expectRevert(QVaultV2.InvalidSignature.selector);
        vault.execute(MIGRATE, c.params, pkMain, c.sig);
        _assertUntouched();
        _exec(c);
        assertEq(FIX_ALICE.balance, 1.5 ether);
    }

    /// forge-config: default.fuzz.runs = 32
    function testFuzz_tamperedSigReverts(uint256 bit) public {
        FixtureCase memory c = _fixtureCase("eth_transfer");
        bit = bound(bit, 0, SIG_BYTES * 8 - 1);
        vm.expectRevert(QVaultV2.InvalidSignature.selector);
        vault.execute(c.kind, c.params, pkMain, _flip(c.sig, bit));
    }

    function test_unknownKindReverts() public {
        FixtureCase memory c = _fixtureCase("eth_transfer");
        // Kinds 4-6 (recovery management) arrive in a later step; anything above is unknown for good.
        uint8[5] memory kinds = [uint8(4), 5, 6, 7, 255];
        for (uint256 i; i < kinds.length; ++i) {
            vm.expectRevert(abi.encodeWithSelector(QVaultV2.UnknownKind.selector, kinds[i]));
            vault.execute(kinds[i], c.params, pkMain, c.sig);
        }
        _assertUntouched();
    }

    // ---------------------------------------------------------------- reentrancy

    function test_reentrancyCannotReuseSignature() public {
        FixtureCase memory c = _case("eth_reenter", TRANSFER_ETH, _ethParams(FIX_REENTER, 1 ether));
        ReentererV2 r = ReentererV2(payable(FIX_REENTER));
        r.arm(vault, c.kind, c.params, pkMain, c.sig); // re-enter with the very same signature
        _exec(c);
        assertTrue(r.attempted());
        assertFalse(r.reentrySucceeded());
        // The nonce was bumped before the ETH left, so the replayed digest no longer matches.
        assertEq(r.reentryError(), abi.encodeWithSelector(QVaultV2.InvalidSignature.selector));
        assertEq(FIX_REENTER.balance, 1 ether);
        assertEq(address(vault).balance, 9 ether);
        assertEq(vault.nonce(), 1);
    }

    // ---------------------------------------------------------------- gas (EIP-7825 cap)

    /// @dev Each main-key kind as a transaction would run it: the nested call gets exactly the gas a capped
    /// transaction leaves and must succeed, and the estimated transaction gas must be under the cap. Every measured
    /// call is its own isolated transaction (cold state); state is restored between kinds. Writes gas/vault-v2.txt.
    function test_gasPerKindFitsTxCap() public {
        MockERC20(FIX_TOKEN).mint(address(vault), 100e18);
        NoReturnERC20(FIX_NR_TOKEN).mint(address(vault), 100e18);
        address[] memory tokens = new address[](2);
        (tokens[0], tokens[1]) = (FIX_TOKEN, FIX_NR_TOKEN);

        string[4] memory names = ["eth_transfer", "erc20_transfer", "rotate_next", "migrate"];
        string[4] memory labels = ["TransferETH", "TransferERC20", "RotateMain", "Migrate_ETH_and_2_tokens"];
        bytes[4] memory params = [
            _ethParams(FIX_ALICE, 1.5 ether),
            abi.encode(FIX_TOKEN, FIX_ALICE, 40e18),
            abi.encode(hNext),
            abi.encode(FIX_NEW_VAULT, tokens)
        ];
        uint8[4] memory kinds = [TRANSFER_ETH, TRANSFER_ERC20, ROTATE_MAIN, MIGRATE];
        string memory out;
        for (uint256 i; i < 4; ++i) {
            FixtureCase memory c = _case(names[i], kinds[i], params[i]);
            uint256 snap = vm.snapshotState();
            bytes memory cd = abi.encodeCall(QVaultV2.execute, (c.kind, c.params, pkMain, c.sig));
            (bool ok,, uint256 used) = meter.run(address(vault), cd, _capExecGas(cd));
            assertTrue(ok, string.concat(labels[i], ": must succeed with the gas a capped transaction leaves"));
            assertEq(vault.nonce(), 1, labels[i]);
            uint256 txGas = _txGas(used, cd);
            assertLt(txGas, TX_GAS_CAP, labels[i]);
            out = string.concat(
                out, labels[i], "_exec ", vm.toString(used), "\n", labels[i], "_tx ", vm.toString(txGas), "\n"
            );
            vm.revertToState(snap);
        }
        vm.writeFile("./gas/vault-v2.txt", out);
    }
}
