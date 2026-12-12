// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.39;

import {Test, Vm} from "forge-std/Test.sol";
import {PQAccount} from "../src/PQAccount.sol";
import {PQAccountFactory} from "../src/PQAccountFactory.sol";
import {ECDSA7913} from "../src/verifiers/ECDSA7913.sol";
import {MLDSA7913} from "../src/verifiers/MLDSA7913.sol";
import {Hybrid} from "../src/verifiers/Hybrid.sol";
import {IERC7913SignatureVerifier} from "../src/verifiers/IERC7913SignatureVerifier.sol";

/// @dev Isolated mock engine ONLY under contracts/test/ per PRD Rule 5 (never used for MEASURED rows).
contract MockPqEngine {
    function _check(bytes calldata input) internal pure returns (uint256) {
        if (input.length < 32) return 0;
        return 1;
    }

    fallback(bytes calldata input) external returns (bytes memory) {
        return abi.encode(_check(input));
    }
}

contract ReentrantTarget {
    PQAccount public acct;
    bytes public payload;
    bool public reentered;

    constructor(PQAccount _acct) {
        acct = _acct;
    }

    function setPayload(bytes calldata p) external {
        payload = p;
    }

    function trigger() external payable {
        reentered = true;
        acct.executeSigned(address(this), 0, "", 0, payload);
    }
}

contract PQAccountTest is Test {
    ECDSA7913 ecdsaV;
    MockPqEngine mockEngine;
    MLDSA7913 mldsaV;
    MLDSA7913 missingEngineV;
    Hybrid hybridV;
    PQAccountFactory factory;

    uint256 constant OWNER_SK = 0x111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0001;
    bytes ownerPk64;
    address ownerAddr;

    PQAccount acct;

    function _derivePk64(uint256 sk) internal returns (bytes memory pk64, address addr) {
        Vm.Wallet memory w = vm.createWallet(sk);
        addr = w.addr;
        pk64 = abi.encodePacked(w.publicKeyX, w.publicKeyY);
    }

    function _signEcdsaBlob(uint256 sk, uint32 epoch, bytes32 digest, bool includePk)
        internal
        view
        returns (bytes memory)
    {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(sk, digest);
        bytes memory sig = abi.encodePacked(r, s, v);
        if (includePk) {
            return abi.encodePacked(hex"5051010101", epoch, ownerPk64, sig);
        }
        return abi.encodePacked(hex"5051010100", epoch, sig);
    }

    function _mockMldsaBlob(uint32 epoch, bytes memory pk1312, bool includePk)
        internal
        pure
        returns (bytes memory)
    {
        bytes memory sig = new bytes(2420);
        sig[0] = 0x42;
        if (includePk) {
            return abi.encodePacked(hex"5051011101", epoch, pk1312, sig);
        }
        return abi.encodePacked(hex"5051011100", epoch, sig);
    }

    function setUp() public {
        ecdsaV = new ECDSA7913();
        mockEngine = new MockPqEngine();
        mldsaV = new MLDSA7913(address(mockEngine));
        missingEngineV = new MLDSA7913(address(0xdead));
        hybridV = new Hybrid(ecdsaV, mldsaV);
        factory = new PQAccountFactory();

        (ownerPk64, ownerAddr) = _derivePk64(OWNER_SK);
        bytes32 keyId = keccak256(abi.encode(uint8(0x01), ownerAddr, bytes("")));
        PQAccount.Auth memory initAuth = PQAccount.Auth({
            mode: PQAccount.Mode.CLASSICAL,
            suiteId: 0x01,
            epoch: 1,
            keyId: keyId,
            verifier: address(ecdsaV)
        });

        bytes memory gPk = new bytes(1312);
        gPk[0] = 0x77;
        bytes32 gId = keccak256(abi.encode(uint8(0x11), address(0), gPk));
        PQAccount.Auth memory gAuth = PQAccount.Auth({
            mode: PQAccount.Mode.PQ,
            suiteId: 0x11,
            epoch: 1,
            keyId: gId,
            verifier: address(mldsaV)
        });

        acct = factory.deployAccount(address(0xeeee), initAuth, gAuth, bytes32(uint256(1)));
        vm.deal(address(acct), 10 ether);
    }

    function test_MissingEngineFailsClosed() public view {
        bytes memory key = new bytes(1312);
        bytes memory sig = new bytes(2420);
        bytes4 res = missingEngineV.verify(key, keccak256("msg"), sig);
        assertEq(res, bytes4(0xffffffff));
    }

    function test_ExecuteAndReplayFails() public {
        address target = address(0x1234);
        bytes32 dig = acct.signingDigest(0, 1, 0x01, target, 1 ether, "", 0);
        bytes memory blob = _signEcdsaBlob(OWNER_SK, 1, dig, true);
        acct.executeSigned(target, 1 ether, "", 0, blob);
        assertEq(target.balance, 1 ether);

        // Replay must revert
        vm.expectRevert(PQAccount.InvalidSignature.selector);
        acct.executeSigned(target, 1 ether, "", 0, blob);
    }

    function test_WrongChainWrongAccountExpiredOldEpoch() public {
        address target = address(0x1234);
        bytes32 dig = acct.signingDigest(0, 1, 0x01, target, 0, "", 100);
        bytes memory blob = _signEcdsaBlob(OWNER_SK, 1, dig, true);

        // Expired
        vm.warp(101);
        vm.expectRevert(PQAccount.Expired.selector);
        acct.executeSigned(target, 0, "", 100, blob);

        // Wrong chain
        vm.warp(50);
        vm.chainId(999);
        vm.expectRevert(PQAccount.InvalidSignature.selector);
        acct.executeSigned(target, 0, "", 100, blob);
        vm.chainId(31337);

        // Old epoch
        bytes memory oldEpochBlob = _signEcdsaBlob(OWNER_SK, 0, dig, true);
        vm.expectRevert(PQAccount.InvalidSignature.selector);
        acct.executeSigned(target, 0, "", 100, oldEpochBlob);
    }

    function test_ReentrancyBlocked() public {
        ReentrantTarget rTarget = new ReentrantTarget(acct);
        bytes memory callData = abi.encodeWithSelector(ReentrantTarget.trigger.selector);
        bytes32 dig = acct.signingDigest(0, 1, 0x01, address(rTarget), 0, callData, 0);
        bytes memory blob = _signEcdsaBlob(OWNER_SK, 1, dig, true);
        rTarget.setPayload(blob);

        vm.expectRevert(PQAccount.CallFailed.selector);
        acct.executeSigned(address(rTarget), 0, callData, 0, blob);
    }

    function test_RotateToPqAndRejectDowngrade() public {
        bytes memory pqPk = new bytes(1312);
        pqPk[0] = 0x55;
        bytes32 pqKeyId = keccak256(abi.encode(uint8(0x11), address(0), pqPk));
        PQAccount.Auth memory nextAuth = PQAccount.Auth({
            mode: PQAccount.Mode.PQ,
            suiteId: 0x11,
            epoch: 2,
            keyId: pqKeyId,
            verifier: address(mldsaV)
        });

        bytes memory rotData = abi.encode(
            nextAuth.mode, nextAuth.suiteId, nextAuth.epoch, nextAuth.keyId, nextAuth.verifier
        );
        bytes32 curDig = keccak256(
            abi.encode(
                acct.AUTH_TYPEHASH(),
                block.chainid,
                address(acct),
                uint256(0),
                uint32(1),
                uint8(0x01),
                address(acct),
                uint256(0),
                keccak256(rotData),
                uint48(0)
            )
        );
        bytes memory curBlob = _signEcdsaBlob(OWNER_SK, 1, curDig, true);
        bytes memory popBlob = _mockMldsaBlob(2, pqPk, true);

        acct.rotateKey(nextAuth, popBlob, 0, curBlob);
        assertEq(uint8(acct.getCurrentAuth().mode), uint8(PQAccount.Mode.PQ));

        // Attempt downgrade to HYBRID -> must revert
        PQAccount.Auth memory downAuth = PQAccount.Auth({
            mode: PQAccount.Mode.HYBRID,
            suiteId: 0x21,
            epoch: 3,
            keyId: pqKeyId,
            verifier: address(hybridV)
        });
        vm.expectRevert(PQAccount.InvalidModeDowngrade.selector);
        acct.rotateKey(downAuth, popBlob, 0, popBlob);
    }

    function test_RecoveryDelayAndCancel() public {
        bytes memory pqPk = new bytes(1312);
        pqPk[0] = 0x88;
        bytes32 pqKeyId = keccak256(abi.encode(uint8(0x11), address(0), pqPk));
        PQAccount.Auth memory nextAuth = PQAccount.Auth({
            mode: PQAccount.Mode.PQ,
            suiteId: 0x11,
            epoch: 2,
            keyId: pqKeyId,
            verifier: address(mldsaV)
        });

        bytes memory gPk = new bytes(1312);
        gPk[0] = 0x77;
        bytes memory gBlob = _mockMldsaBlob(1, gPk, true);

        acct.proposeRecovery(nextAuth, gBlob);
        bytes memory popBlob = _mockMldsaBlob(2, pqPk, true);

        // Before 48h -> revert
        vm.expectRevert(PQAccount.RecoveryDelayNotElapsed.selector);
        acct.finalizeRecovery(popBlob);

        // Cancel by current key
        bytes32 cancelDig = keccak256(
            abi.encode(acct.CANCEL_TYPEHASH(), block.chainid, address(acct), uint32(1))
        );
        bytes memory cancelBlob = _signEcdsaBlob(OWNER_SK, 1, cancelDig, true);
        acct.cancelRecovery(cancelBlob);

        vm.warp(block.timestamp + 49 hours);
        vm.expectRevert(PQAccount.NoPendingRecovery.selector);
        acct.finalizeRecovery(popBlob);
    }
}
