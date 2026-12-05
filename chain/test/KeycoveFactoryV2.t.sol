// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {KeycoveV2} from "../src/KeycoveV2.sol";
import {KeycoveFactoryV2} from "../src/KeycoveFactoryV2.sol";
import {IMlDsa65Verifier} from "../src/interfaces/IMlDsa65Verifier.sol";
import {IPQVerifier} from "../src/interfaces/IPQVerifier.sol";
import {MlDsa65Verifier} from "../src/verifiers/MlDsa65Verifier.sol";
import {WotsMerkleVerifier} from "../src/verifiers/WotsMerkleVerifier.sol";
import {MlDsaFixtures} from "./utils/MlDsaFixtures.sol";
import {GasMeter, TxGas} from "./utils/TxGas.sol";

contract KeycoveFactoryV2Test is Test, MlDsaFixtures, TxGas {
    event VaultCreatedV2(address indexed vault, bytes32 mainKeyHash);

    error KeyNotRegistered();
    error VaultExists(address vault);

    MlDsa65Verifier ml;
    WotsMerkleVerifier wots;
    KeycoveFactoryV2 factory;
    GasMeter meter;

    bytes pkMain;
    bytes32 hMain;
    bytes pkNext;
    bytes32 hNext;
    bytes32 hUnreg;

    // Test contracts compile in the restricted (via_ir) profile because they import the ML-DSA sources; the factory and the
    // vault it embeds must be the default-profile artifacts the deploy script ships, so they are built from artifacts.
    string constant CANON_FACTORY = "out/KeycoveFactoryV2.sol/KeycoveFactoryV2.json";
    bytes canonVault;

    bytes32 constant PS = keccak256("factory v2 pubSeed");
    bytes32 constant RT = keccak256("factory v2 root");

    function setUp() public {
        vm.chainId(FIX_CHAIN_ID);
        canonVault = vm.getCode("out/KeycoveV2.sol/KeycoveV2.json");
        ml = new MlDsa65Verifier();
        wots = new WotsMerkleVerifier();
        factory = KeycoveFactoryV2(deployCode(CANON_FACTORY, abi.encode(address(ml), address(wots))));
        meter = new GasMeter();
        (pkMain, hMain) = _fixtureKey("main");
        (pkNext, hNext) = _fixtureKey("next");
        (, hUnreg) = _fixtureKey("unregistered");
        ml.register(pkMain);
        ml.register(pkNext);
    }

    function _g(address a, address b, address c) internal pure returns (address[3] memory g) {
        (g[0], g[1], g[2]) = (a, b, c);
    }

    function _guardians() internal pure returns (address[3] memory) {
        return _g(FIX_G1, FIX_G2, FIX_G3);
    }

    function test_immutables() public view {
        assertEq(address(factory.mlDsaVerifier()), address(ml));
        assertEq(address(factory.recoveryVerifier()), address(wots));
    }

    function test_createAtPredictedAddress() public {
        address[3] memory g = _guardians();
        address predicted = factory.predict(hMain, PS, RT, g);
        assertEq(predicted.code.length, 0);
        vm.expectEmit(true, false, false, true, address(factory));
        emit VaultCreatedV2(predicted, hMain);
        address v = factory.create(hMain, PS, RT, g);
        assertEq(v, predicted);
        KeycoveV2 vault = KeycoveV2(payable(v));
        assertEq(vault.mainKeyHash(), hMain);
        assertEq(address(vault.mlDsaVerifier()), address(ml));
        assertEq(address(vault.recoveryVerifier()), address(wots));
        assertEq(vault.guardians(0), FIX_G1);
        assertEq(vault.guardians(2), FIX_G3);
    }

    function test_predictMatchesIndependentFormula() public view {
        address[3] memory g = _guardians();
        bytes32 salt = keccak256(abi.encode(block.chainid, hMain, PS, RT, g));
        bytes32 h = keccak256(
            abi.encodePacked(canonVault, abi.encode(address(ml), address(wots), hMain, PS, RT, g))
        );
        address want = address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(factory), salt, h)))));
        assertEq(factory.predict(hMain, PS, RT, g), want);
    }

    function test_createUnregisteredMainKeyReverts() public {
        vm.expectRevert(KeyNotRegistered.selector);
        factory.create(hUnreg, PS, RT, _guardians());
        vm.expectRevert(KeyNotRegistered.selector);
        factory.create(bytes32(0), PS, RT, _guardians());
    }

    function test_createDuplicateReverts() public {
        address[3] memory g = _guardians();
        address v = factory.create(hMain, PS, RT, g);
        vm.expectRevert(abi.encodeWithSelector(VaultExists.selector, v));
        factory.create(hMain, PS, RT, g);
    }

    function test_constructorErrorsPropagate() public {
        vm.expectRevert(); // BadRecoveryKey
        factory.create(hMain, bytes32(0), bytes32(0), _guardians());
        vm.expectRevert(); // BadGuardians (duplicate)
        factory.create(hMain, PS, RT, _g(FIX_G1, FIX_G1, FIX_G3));
    }

    function test_guardiansDisabledAllowed() public {
        address[3] memory g;
        address v = factory.create(hMain, PS, RT, g);
        assertEq(v, factory.predict(hMain, PS, RT, g));
    }

    function test_predictDependsOnChainId() public {
        address[3] memory g = _guardians();
        address a = factory.predict(hMain, PS, RT, g);
        vm.chainId(84532);
        assertTrue(a != factory.predict(hMain, PS, RT, g));
    }

    function test_predictDependsOnEveryArgument() public view {
        address[3] memory g = _guardians();
        address base = factory.predict(hMain, PS, RT, g);
        assertTrue(base != factory.predict(hNext, PS, RT, g));
        assertTrue(base != factory.predict(hMain, keccak256("other"), RT, g));
        assertTrue(base != factory.predict(hMain, PS, keccak256("other"), g));
        for (uint256 i; i < 3; ++i) {
            address[3] memory g2 = _guardians();
            g2[i] = address(0x9999);
            assertTrue(base != factory.predict(hMain, PS, RT, g2), "guardian");
        }
        address[3] memory off;
        assertTrue(base != factory.predict(hMain, PS, RT, off));
    }

    function test_predictDependsOnVerifiers() public {
        address[3] memory g = _guardians();
        KeycoveFactoryV2 f2 = KeycoveFactoryV2(deployCode(CANON_FACTORY, abi.encode(address(ml), address(new WotsMerkleVerifier()))));
        assertTrue(f2.predict(hMain, PS, RT, g) != factory.predict(hMain, PS, RT, g));
    }

    function test_createGasUnderTxCap() public {
        address[3] memory g = _guardians();
        bytes memory cd = abi.encodeCall(KeycoveFactoryV2.create, (hMain, PS, RT, g));
        (bool ok,, uint256 used) = meter.run(address(factory), cd, _capExecGas(cd));
        assertTrue(ok);
        uint256 tx_ = _txGas(used, cd);
        emit log_named_uint("factory v2 create exec gas", used);
        emit log_named_uint("factory v2 create tx gas", tx_);
        assertLt(tx_, TX_GAS_CAP);
    }

    function test_deployGasUnderTxCap() public {
        uint256 g0 = gasleft();
        MlDsa65Verifier m = new MlDsa65Verifier();
        uint256 mlGas = g0 - gasleft();
        g0 = gasleft();
        KeycoveFactoryV2 f = new KeycoveFactoryV2(IMlDsa65Verifier(address(m)), IPQVerifier(address(wots)));
        uint256 fGas = g0 - gasleft();
        emit log_named_uint("MlDsa65Verifier deploy gas", mlGas);
        emit log_named_uint("KeycoveFactoryV2 deploy gas", fGas);
        assertLt(mlGas + 53000, TX_GAS_CAP);
        assertLt(fGas + 53000, TX_GAS_CAP);
        assertTrue(address(f) != address(0));
    }

    /// @notice Writes the CREATE2 vector for the app (chain/app/lib/create2-v2-params.js is rendered from it).
    function test_exportCreate2VectorV2() public {
        address[3] memory g = _guardians();
        string memory root = "create2VectorV2";
        vm.serializeUint(root, "chainId", block.chainid);
        vm.serializeAddress(root, "factory", address(factory));
        vm.serializeAddress(root, "mlDsaVerifier", address(ml));
        vm.serializeAddress(root, "recoveryVerifier", address(wots));
        vm.serializeBytes32(root, "mainKeyHash", hMain);
        vm.serializeBytes32(root, "recPubSeed", PS);
        vm.serializeBytes32(root, "recRoot", RT);
        vm.serializeAddress(root, "guardians", _asArray(g));
        vm.serializeAddress(root, "vault", factory.predict(hMain, PS, RT, g));
        bytes32 initHash = keccak256(
            abi.encodePacked(canonVault, abi.encode(address(ml), address(wots), hMain, PS, RT, g))
        );
        vm.serializeBytes32(root, "initCodeHash", initHash);
        vm.serializeBytes32(root, "creationCodeHash", keccak256(canonVault));
        string memory out = vm.serializeBytes(root, "creationCode", canonVault);
        vm.writeJson(out, "./test/vectors/create2-v2.json");
    }

    /// @notice Writes the V2 ABI/digest vector consumed by chain/app/test/abi-v2.test.mjs: params, digests and calldata
    /// for kinds 0-6, the recovery digest, and propose/approve/finalize/register/create calldata. The vault is created by
    /// the canonical (default-profile) factory artifact, so the digests are those of the shipped KeycoveV2 code. nonce and
    /// recoveryNonce are set to non-zero values (storage slots 1 and 5, checked through the getters) so their encoding
    /// is exercised. Signatures are fixed byte patterns: this vector checks encoding, not validity.
    function test_exportDigestVectorV2() public {
        address[3] memory g = _guardians();
        KeycoveV2 vault = KeycoveV2(payable(factory.create(hMain, PS, RT, g)));
        vm.store(address(vault), bytes32(uint256(1)), bytes32(uint256(7)));
        vm.store(address(vault), bytes32(uint256(5)), bytes32(uint256(3)));
        assertEq(vault.nonce(), 7);
        assertEq(vault.recoveryNonce(), 3);

        bytes memory sig = new bytes(3309);
        for (uint256 i; i < sig.length; ++i) sig[i] = bytes1(uint8(i * 7 + 1));
        bytes32[67] memory chains;
        for (uint256 i; i < 67; ++i) chains[i] = bytes32(i + 1);
        bytes32[10] memory path;
        for (uint256 j; j < 10; ++j) path[j] = bytes32(100 + j);
        bytes memory wotsSig = abi.encode(uint32(1023), chains, path);
        assertEq(wotsSig.length, 2496);

        address[] memory tokens = new address[](2);
        tokens[0] = address(0x1111111111111111111111111111111111111111);
        tokens[1] = address(0x2222222222222222222222222222222222222222);

        bytes[7] memory params = [
            abi.encode(FIX_ALICE, uint256(1 ether)),
            abi.encode(address(0x3333333333333333333333333333333333333333), FIX_ALICE, uint256(12345)),
            abi.encode(hNext),
            abi.encode(address(0x4444444444444444444444444444444444444444), tokens),
            abi.encode(keccak256("v2 vector pubSeed"), keccak256("v2 vector root")),
            abi.encode(_g(FIX_G1, FIX_G2, FIX_G4)),
            bytes("")
        ];

        string memory root = "digestVectorV2";
        for (uint8 k; k < 7; ++k) {
            string memory e = string.concat("k", vm.toString(k));
            vm.serializeBytes(e, "params", params[k]);
            vm.serializeBytes32(e, "digest", vault.digest(k, params[k]));
            string memory entry =
                vm.serializeBytes(e, "calldata", abi.encodeCall(KeycoveV2.execute, (k, params[k], pkMain, sig)));
            vm.serializeString(root, string.concat("kind", vm.toString(k)), entry);
        }
        vm.serializeUint(root, "chainId", block.chainid);
        vm.serializeAddress(root, "vault", address(vault));
        vm.serializeUint(root, "nonce", vault.nonce());
        vm.serializeUint(root, "recoveryNonce", vault.recoveryNonce());
        vm.serializeBytes(root, "pk", pkMain);
        vm.serializeBytes32(root, "mainKeyHash", hMain);
        vm.serializeBytes(root, "sig", sig);
        vm.serializeBytes(root, "wotsSig", wotsSig);
        vm.serializeBytes32(root, "newMainKeyHash", hNext);
        vm.serializeBytes32(root, "recoveryDigest", vault.recoveryDigest(hNext));
        vm.serializeBytes(root, "proposeCalldata", abi.encodeCall(KeycoveV2.proposeRecovery, (hNext, wotsSig)));
        vm.serializeBytes(root, "approveCalldata", abi.encodeCall(KeycoveV2.approveRecovery, (hNext)));
        vm.serializeBytes(root, "finalizeCalldata", abi.encodeCall(KeycoveV2.finalizeRecovery, ()));
        vm.serializeBytes(root, "registerCalldata", abi.encodeCall(IMlDsa65Verifier.register, (pkMain)));
        vm.serializeBytes32(root, "recPubSeed", PS);
        vm.serializeBytes32(root, "recRoot", RT);
        vm.serializeAddress(root, "guardians", _asArray(g));
        string memory out =
            vm.serializeBytes(root, "createCalldata", abi.encodeCall(KeycoveFactoryV2.create, (hMain, PS, RT, g)));
        vm.writeJson(out, "./test/vectors/digest-v2.json");
    }

    function _asArray(address[3] memory g) internal pure returns (address[] memory a) {
        a = new address[](3);
        for (uint256 i; i < 3; ++i) a[i] = g[i];
    }
}
