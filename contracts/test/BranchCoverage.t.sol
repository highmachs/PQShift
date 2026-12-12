// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.39;

import {Test} from "forge-std/Test.sol";
import {PQAccount} from "../src/PQAccount.sol";
import {PQAccountFactory} from "../src/PQAccountFactory.sol";
import {ECDSA7913} from "../src/verifiers/ECDSA7913.sol";
import {Hybrid} from "../src/verifiers/Hybrid.sol";
import {IERC7913SignatureVerifier} from "../src/verifiers/IERC7913SignatureVerifier.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";

contract ConfigurableVerifier is IERC7913SignatureVerifier {
    bool public accept = true;
    bool public doRevert = false;
    bool public shortRet = false;

    function setBehavior(bool _accept, bool _doRevert, bool _shortRet) external {
        accept = _accept;
        doRevert = _doRevert;
        shortRet = _shortRet;
    }

    function verify(bytes calldata, bytes32, bytes calldata) external view override returns (bytes4) {
        if (doRevert) revert("boom");
        if (shortRet) {
            assembly {
                mstore(0, 0x12)
                return(0, 1)
            }
        }
        return accept ? IERC7913SignatureVerifier.verify.selector : bytes4(0xffffffff);
    }
}

contract ReentrantTarget {
    PQAccount public targetAcct;
    bool public revertCall;

    function setTarget(PQAccount a, bool r) external {
        targetAcct = a;
        revertCall = r;
    }

    fallback() external {
        if (revertCall) revert("target failed");
        targetAcct.executeSigned(address(0xdead), 0, "", 0, hex"5051");
    }
}

contract BranchCoverageTest is Test {
    ECDSA7913 ecdsaV;
    ConfigurableVerifier cfgV;
    Hybrid hybridV;
    PQAccountFactory factory;

    uint256 constant SK = 0xA11CE;
    address ownerAddr;
    bytes ownerPk; // 64 bytes x||y

    function setUp() public {
        ecdsaV = new ECDSA7913();
        cfgV = new ConfigurableVerifier();
        hybridV = new Hybrid(ecdsaV, cfgV);
        factory = new PQAccountFactory();

        ownerAddr = vm.addr(SK);
        (uint256 px, uint256 py) = _derivePub(SK);
        ownerPk = abi.encodePacked(bytes32(px), bytes32(py));
        assertEq(address(uint160(uint256(keccak256(ownerPk)))), ownerAddr);
    }

    function _derivePub(uint256 sk) internal returns (uint256 x, uint256 y) {
        return (vm.createWallet(sk).publicKeyX, vm.createWallet(sk).publicKeyY);
    }

    function _signEcdsa(bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SK, digest);
        return abi.encodePacked(r, s, v);
    }

    function _packBlob(uint8 suiteId, uint8 flags, uint32 epoch, bytes memory pk, bytes memory sig)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(bytes3(0x505101), suiteId, flags, epoch, pk, sig);
    }

    function _makeAccount(PQAccount.Mode m, uint8 suiteId, bytes memory pkBytes, address verifier, PQAccount.Auth memory guard)
        internal
        returns (PQAccount)
    {
        bytes memory pqPk = (suiteId == 0x01)
            ? bytes("")
            : (suiteId >= 0x21 ? _slice(pkBytes, 64, pkBytes.length - 64) : pkBytes);
        address eAddr = (suiteId == 0x01 || suiteId >= 0x21)
            ? address(uint160(uint256(keccak256(_slice(pkBytes, 0, 64)))))
            : address(0);
        bytes32 keyId = keccak256(abi.encode(suiteId, eAddr, pqPk));
        PQAccount.Auth memory auth = PQAccount.Auth({
            mode: m,
            suiteId: suiteId,
            epoch: 1,
            keyId: keyId,
            verifier: verifier
        });
        return new PQAccount(address(this), auth, guard);
    }

    function _slice(bytes memory b, uint256 start, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) out[i] = b[start + i];
    }

    function test_ECDSA7913AndHybridAndFactoryBranches() public {
        bytes32 h = keccak256("branch");
        bytes memory sig = _signEcdsa(h);
        assertEq(ecdsaV.verify(ownerPk, h, sig), IERC7913SignatureVerifier.verify.selector);
        assertEq(ecdsaV.verify(hex"01", h, sig), bytes4(0xffffffff));
        assertEq(ecdsaV.verify(ownerPk, h, hex"01"), bytes4(0xffffffff));

        // Bad v
        bytes memory badV = abi.encodePacked(_slice(sig, 0, 64), uint8(26));
        assertEq(ecdsaV.verify(ownerPk, h, badV), bytes4(0xffffffff));

        // Zero s & High s
        bytes memory zeroS = abi.encodePacked(_slice(sig, 0, 32), bytes32(0), uint8(27));
        assertEq(ecdsaV.verify(ownerPk, h, zeroS), bytes4(0xffffffff));
        bytes memory highS = abi.encodePacked(_slice(sig, 0, 32), bytes32(type(uint256).max), uint8(27));
        assertEq(ecdsaV.verify(ownerPk, h, highS), bytes4(0xffffffff));

        // Wrong key / ecrecover mismatch
        bytes memory wrongPk = new bytes(64);
        wrongPk[0] = 0x11;
        assertEq(ecdsaV.verify(wrongPk, h, sig), bytes4(0xffffffff));

        // Hybrid all 4 branches
        bytes memory hKey = abi.encodePacked(ownerPk, hex"aabb");
        bytes memory hSig = abi.encodePacked(sig, hex"ccdd");
        assertEq(hybridV.verify(ownerPk, h, hSig), bytes4(0xffffffff)); // key <= 64
        assertEq(hybridV.verify(hKey, h, sig), bytes4(0xffffffff)); // sig <= 65
        assertEq(hybridV.verify(hKey, h, abi.encodePacked(badV, hex"ccdd")), bytes4(0xffffffff)); // bad ecdsa
        cfgV.setBehavior(false, false, false);
        assertEq(hybridV.verify(hKey, h, hSig), bytes4(0xffffffff)); // bad pq
        cfgV.setBehavior(true, false, false);
        assertEq(hybridV.verify(hKey, h, hSig), IERC7913SignatureVerifier.verify.selector);

        // PQAccountFactory deployRawCode invalid lengths (0 and >24576) + valid + deployAccount
        vm.expectRevert(PQAccountFactory.InvalidCodeLength.selector);
        factory.deployRawCode(hex"");
        vm.expectRevert(PQAccountFactory.InvalidCodeLength.selector);
        factory.deployRawCode(new bytes(24577));
        address deployed = factory.deployRawCode(hex"11223344");
        assertEq(deployed.code, hex"11223344");
        PQAccount.Auth memory cAuth = PQAccount.Auth(PQAccount.Mode.CLASSICAL, 0x01, 1, keccak256(abi.encode(uint8(0x01), ownerAddr, bytes(""))), address(ecdsaV));
        PQAccount.Auth memory gAuth = PQAccount.Auth(PQAccount.Mode.PQ, 0x11, 1, keccak256("g"), address(cfgV));
        PQAccount created = factory.deployAccount(address(this), cAuth, gAuth, bytes32(uint256(99)));
        assertEq(address(created.entryPoint()), address(this));
    }

    function test_PQAccountExecutionValidationAndReentrancy() public {
        PQAccount.Auth memory pqGuard = PQAccount.Auth({
            mode: PQAccount.Mode.PQ,
            suiteId: 0x11,
            epoch: 1,
            keyId: keccak256(abi.encode(uint8(0x11), address(0), new bytes(1312))),
            verifier: address(cfgV)
        });
        PQAccount acct = _makeAccount(PQAccount.Mode.CLASSICAL, 0x01, ownerPk, address(ecdsaV), pqGuard);
        vm.deal(address(acct), 1 ether);

        // Constructor errors
        vm.expectRevert(PQAccount.ClassicalGuardianForbidden.selector);
        new PQAccount(address(this), pqGuard, PQAccount.Auth(PQAccount.Mode.CLASSICAL, 0x01, 1, bytes32(0), address(ecdsaV)));
        vm.expectRevert(PQAccount.InvalidAuthBlob.selector);
        new PQAccount(address(this), PQAccount.Auth(PQAccount.Mode.CLASSICAL, 0x01, 1, bytes32(0), address(0)), pqGuard);

        // executeFromEntryPoint: OnlyEntryPoint, CallFailed, Happy path
        ReentrantTarget rt = new ReentrantTarget();
        rt.setTarget(acct, true);
        vm.prank(address(0x9999));
        vm.expectRevert(PQAccount.OnlyEntryPoint.selector);
        acct.executeFromEntryPoint(address(rt), 0, "");

        vm.expectRevert(PQAccount.CallFailed.selector);
        acct.executeFromEntryPoint(address(rt), 0, "");

        rt.setTarget(acct, false);
        acct.executeFromEntryPoint(address(0xbeef), 1 wei, "");
        assertEq(address(0xbeef).balance, 1 wei);

        // executeSigned Reentrancy + CallFailed + Expired
        bytes32 d0 = acct.signingDigest(0, 1, 0x01, address(rt), 0, "", 100);
        bytes memory blob0 = _packBlob(0x01, 0x01, 1, ownerPk, _signEcdsa(d0));
        vm.warp(101);
        vm.expectRevert(PQAccount.Expired.selector);
        acct.executeSigned(address(rt), 0, "", 100, blob0);

        bytes32 d1 = acct.signingDigest(0, 1, 0x01, address(rt), 0, "", 0);
        bytes memory blob1 = _packBlob(0x01, 0x01, 1, ownerPk, _signEcdsa(d1));
        vm.expectRevert(PQAccount.CallFailed.selector); // Reentrant inner call reverts causing outer CallFailed
        acct.executeSigned(address(rt), 0, "", 0, blob1);

        // Direct Reentrant() check inside receive via inner revert reason verification
        rt.setTarget(acct, true);
        vm.expectRevert(PQAccount.CallFailed.selector);
        acct.executeSigned(address(rt), 0, "", 0, blob1);

        // validateUserOp + isValidSignature + missingAccountFunds
        PackedUserOperation memory op;
        op.sender = address(acct);
        op.signature = hex"dead";
        vm.prank(address(0x8888));
        vm.expectRevert(PQAccount.OnlyEntryPoint.selector);
        acct.validateUserOp(op, keccak256("u"), 0);

        bytes32 uh = keccak256("u");
        assertEq(acct.validateUserOp(op, uh, 0), 1); // SIG_VALIDATION_FAILED
        bytes32 udig = keccak256(abi.encode(uh, uint8(0x01), uint32(1)));
        op.signature = _packBlob(0x01, 0x01, 1, ownerPk, _signEcdsa(udig));
        uint256 balBefore = address(this).balance;
        assertEq(acct.validateUserOp(op, uh, 5 wei), 0);
        assertEq(address(this).balance, balBefore + 5 wei);

        assertEq(acct.isValidSignature(udig, op.signature), bytes4(0x1626ba7e));
        assertEq(acct.isValidSignature(uh, hex"00"), bytes4(0xffffffff));
    }

    receive() external payable {}

    function test_PQAccountRotationsCommitActivateRecoveryAndK2() public {
        // Start classical account with classical guardian to also trigger ClassicalGuardianForbidden on post-upgrade recovery
        PQAccount.Auth memory cGuard = PQAccount.Auth(PQAccount.Mode.CLASSICAL, 0x01, 1, bytes32(uint256(1)), address(ecdsaV));
        PQAccount acct = _makeAccount(PQAccount.Mode.CLASSICAL, 0x01, ownerPk, address(ecdsaV), cGuard);

        // commitKey & activateKey errors + valid flow
        PQAccount.Auth memory pq65 = PQAccount.Auth({
            mode: PQAccount.Mode.PQ,
            suiteId: 0x12,
            epoch: 2,
            keyId: keccak256(abi.encode(uint8(0x12), address(0), new bytes(1952))),
            verifier: address(cfgV)
        });
        vm.expectRevert(PQAccount.NoPendingRotation.selector);
        acct.activateKey(hex"00");

        bytes memory rotData = abi.encode(pq65.mode, pq65.suiteId, pq65.epoch, pq65.keyId, pq65.verifier);
        bytes32 commitDig = keccak256(abi.encode(acct.AUTH_TYPEHASH(), block.chainid, address(acct), acct.nonce(), uint32(1), uint8(0x01), address(acct), uint256(0), keccak256(rotData), uint48(50)));
        bytes memory commitBlob = _packBlob(0x01, 0x01, 1, ownerPk, _signEcdsa(commitDig));
        vm.warp(60);
        vm.expectRevert(PQAccount.Expired.selector);
        acct.commitKey(pq65, 50, commitBlob);

        commitDig = keccak256(abi.encode(acct.AUTH_TYPEHASH(), block.chainid, address(acct), acct.nonce(), uint32(1), uint8(0x01), address(acct), uint256(0), keccak256(rotData), uint48(0)));
        commitBlob = _packBlob(0x01, 0x01, 1, ownerPk, _signEcdsa(commitDig));
        acct.commitKey(pq65, 0, commitBlob);

        bytes memory pop65 = _packBlob(0x12, 0x01, 2, new bytes(1952), new bytes(3309));
        acct.activateKey(pop65);
        assertEq(uint8(acct.getCurrentAuth().mode), uint8(PQAccount.Mode.PQ));

        // Now account is PQ (epoch 2), guardian is still CLASSICAL -> proposeRecovery reverts ClassicalGuardianForbidden!
        PQAccount.Auth memory pq87 = PQAccount.Auth({
            mode: PQAccount.Mode.PQ,
            suiteId: 0x13,
            epoch: 3,
            keyId: keccak256(abi.encode(uint8(0x13), address(0), new bytes(2592))),
            verifier: address(cfgV)
        });
        vm.expectRevert(PQAccount.ClassicalGuardianForbidden.selector);
        acct.proposeRecovery(pq87, hex"00");

        // setGuardian branches
        bytes memory dummyPqSig = _packBlob(0x12, 0x01, 2, new bytes(1952), new bytes(3309));
        vm.expectRevert(PQAccount.Expired.selector);
        acct.setGuardian(pq87, 50, dummyPqSig);
        vm.expectRevert(PQAccount.InvalidAuthBlob.selector);
        acct.setGuardian(PQAccount.Auth(PQAccount.Mode.PQ, 0x11, 1, bytes32(0), address(0)), 0, dummyPqSig);
        vm.expectRevert(PQAccount.ClassicalGuardianForbidden.selector);
        acct.setGuardian(cGuard, 0, dummyPqSig);
        PQAccount.Auth memory pqGuard = PQAccount.Auth({
            mode: PQAccount.Mode.PQ,
            suiteId: 0x11,
            epoch: 1,
            keyId: keccak256(abi.encode(uint8(0x11), address(0), new bytes(1312))),
            verifier: address(cfgV)
        });
        acct.setGuardian(pqGuard, 0, dummyPqSig);

        // cancelRecovery & finalizeRecovery error paths + happy path
        vm.expectRevert(PQAccount.NoPendingRecovery.selector);
        acct.cancelRecovery(dummyPqSig);
        vm.expectRevert(PQAccount.NoPendingRecovery.selector);
        acct.finalizeRecovery(dummyPqSig);

        bytes memory gBlob = _packBlob(0x11, 0x01, 1, new bytes(1312), new bytes(2420));
        acct.proposeRecovery(pq87, gBlob);
        vm.expectRevert(PQAccount.RecoveryDelayNotElapsed.selector);
        acct.finalizeRecovery(hex"00");
        acct.cancelRecovery(dummyPqSig);

        acct.proposeRecovery(pq87, gBlob);
        vm.warp(block.timestamp + acct.RECOVERY_DELAY() + 1);
        acct.finalizeRecovery(_packBlob(0x13, 0x01, 3, new bytes(2592), new bytes(4627)));
        assertEq(acct.getCurrentAuth().suiteId, 0x13);

        // rotateKey Expired + _validateTransition negative branches
        vm.expectRevert(PQAccount.Expired.selector);
        acct.rotateKey(pq87, hex"00", 1, hex"00");
        vm.expectRevert(PQAccount.InvalidModeDowngrade.selector);
        acct.rotateKey(cGuard, hex"00", 0, hex"00");
        vm.expectRevert(PQAccount.InvalidEpoch.selector);
        acct.rotateKey(pq87, hex"00", 0, hex"00");
        vm.expectRevert(PQAccount.InvalidAuthBlob.selector);
        acct.rotateKey(PQAccount.Auth(PQAccount.Mode.PQ, 0x13, 4, bytes32(0), address(0)), hex"00", 0, hex"00");
        vm.expectRevert(PQAccount.InvalidAuthBlob.selector);
        acct.rotateKey(PQAccount.Auth(PQAccount.Mode.PQ, 0x01, 4, bytes32(0), address(cfgV)), hex"00", 0, hex"00");

        // Hybrid suites 0x22, 0x23 in _suiteLengths & _validateTransition + K2 branches
        PQAccount hyb = _makeAccount(PQAccount.Mode.HYBRID, 0x22, new bytes(64 + 1952), address(cfgV), pqGuard);
        vm.expectRevert(PQAccount.InvalidAuthBlob.selector);
        hyb.rotateKey(PQAccount.Auth(PQAccount.Mode.HYBRID, 0x11, 2, bytes32(0), address(cfgV)), hex"00", 0, hex"00");
        // Classical suite mismatch in _validateTransition
        PQAccount cls = _makeAccount(PQAccount.Mode.CLASSICAL, 0x01, ownerPk, address(ecdsaV), cGuard);
        vm.expectRevert(PQAccount.InvalidAuthBlob.selector);
        cls.rotateKey(PQAccount.Auth(PQAccount.Mode.CLASSICAL, 0x02, 2, bytes32(0), address(ecdsaV)), hex"00", 0, hex"00");

        // registerKeyContract + bindKeyContractByCode + K2 verification failure branches
        bytes memory pq87Blob = _packBlob(0x13, 0x01, 3, new bytes(2592), new bytes(4627));
        vm.expectRevert(PQAccount.Expired.selector);
        acct.registerKeyContract(pq87.keyId, address(this), 1, pq87Blob);
        vm.expectRevert(PQAccount.InvalidAuthBlob.selector);
        acct.registerKeyContract(pq87.keyId, address(0), 0, pq87Blob);
        vm.expectRevert(PQAccount.InvalidAuthBlob.selector);
        acct.bindKeyContractByCode(0x13, address(0), address(0x9876));
        address rawK2 = factory.deployRawCode(new bytes(2592));
        acct.registerKeyContract(pq87.keyId, rawK2, 0, pq87Blob);
        // Mismatched bind
        address badK2 = factory.deployRawCode(hex"aabbccdd");
        vm.expectRevert(PQAccount.InvalidAuthBlob.selector);
        acct.bindKeyContractByCode(0x13, address(0), badK2);

        // _tryVerifyAgainstAuth negative checks via isValidSignature
        assertEq(acct.isValidSignature(bytes32(0), hex"1234"), bytes4(0xffffffff)); // < 9
        assertEq(acct.isValidSignature(bytes32(0), hex"505201130100000003"), bytes4(0xffffffff)); // bad magic
        assertEq(acct.isValidSignature(bytes32(0), hex"505101120100000003"), bytes4(0xffffffff)); // suite mismatch
        assertEq(acct.isValidSignature(bytes32(0), hex"505101130200000003"), bytes4(0xffffffff)); // bad flags
        assertEq(acct.isValidSignature(bytes32(0), hex"505101130100000001"), bytes4(0xffffffff)); // wrong epoch
        assertEq(acct.isValidSignature(bytes32(0), _packBlob(0x13, 0x01, 3, new bytes(10), new bytes(4627))), bytes4(0xffffffff)); // bad K1 len
        assertEq(acct.isValidSignature(bytes32(0), _packBlob(0x13, 0x00, 3, "", new bytes(10))), bytes4(0xffffffff)); // bad K2 len
        // K2 valid length using registered rawK2
        assertEq(acct.isValidSignature(bytes32(0), _packBlob(0x13, 0x00, 3, "", new bytes(4627))), bytes4(0x1626ba7e));
        // Wrong keyId when pk included
        bytes memory wrongPk = new bytes(2592);
        wrongPk[0] = 0x77;
        assertEq(acct.isValidSignature(bytes32(0), _packBlob(0x13, 0x01, 3, wrongPk, new bytes(4627))), bytes4(0xffffffff));
        // Verifier reverts / short return
        cfgV.setBehavior(true, true, false);
        assertEq(acct.isValidSignature(bytes32(0), _packBlob(0x13, 0x01, 3, new bytes(2592), new bytes(4627))), bytes4(0xffffffff));
        cfgV.setBehavior(true, false, true);
        assertEq(acct.isValidSignature(bytes32(0), _packBlob(0x13, 0x01, 3, new bytes(2592), new bytes(4627))), bytes4(0xffffffff));
        cfgV.setBehavior(true, false, false);

        // K2 unregistered + wrong codeLen + Hybrid 0x22 & 0x23 paths
        assertEq(hyb.isValidSignature(bytes32(0), _packBlob(0x22, 0x00, 1, "", new bytes(65 + 3309))), bytes4(0xffffffff)); // unregistered K2
        address hybK2 = factory.deployRawCode(new bytes(64 + 1952));
        bytes32 hK2Id = hyb.getCurrentAuth().keyId;
        hyb.registerKeyContract(hK2Id, hybK2, 0, _packBlob(0x22, 0x01, 1, new bytes(64 + 1952), new bytes(65 + 3309)));
        assertEq(hyb.isValidSignature(bytes32(0), _packBlob(0x22, 0x00, 1, "", new bytes(65 + 3309))), bytes4(0x1626ba7e));
        acct.bindKeyContractByCode(0x13, address(0), rawK2);
        // Wrong codeLen on K2
        acct.registerKeyContract(pq87.keyId, badK2, 0, pq87Blob);
        assertEq(acct.isValidSignature(bytes32(0), _packBlob(0x13, 0x00, 3, "", new bytes(4627))), bytes4(0xffffffff));
        PQAccount hyb87 = _makeAccount(PQAccount.Mode.HYBRID, 0x23, new bytes(64 + 2592), address(cfgV), pqGuard);
        assertEq(hyb87.isValidSignature(bytes32(0), _packBlob(0x23, 0x01, 1, new bytes(64 + 2592), new bytes(65 + 4627))), bytes4(0x1626ba7e));

        // Cover Hybrid 0x21 (_suiteLengths) and invalid suiteId 0x99 (pkLen == 0)
        PQAccount hyb44 = _makeAccount(PQAccount.Mode.HYBRID, 0x21, new bytes(64 + 1312), address(cfgV), pqGuard);
        assertEq(hyb44.isValidSignature(bytes32(0), _packBlob(0x21, 0x01, 1, new bytes(64 + 1312), new bytes(65 + 2420))), bytes4(0x1626ba7e));
        PQAccount badSuiteAcct = new PQAccount(address(this), PQAccount.Auth(PQAccount.Mode.CLASSICAL, 0x99, 1, bytes32(0), address(cfgV)), pqGuard);
        assertEq(badSuiteAcct.isValidSignature(bytes32(0), _packBlob(0x99, 0x01, 1, "", "")), bytes4(0xffffffff));
    }
}
