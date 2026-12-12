// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.39;

import {Test} from "forge-std/Test.sol";
import {MLDSA7913} from "../src/verifiers/MLDSA7913.sol";
import {IERC7913SignatureVerifier} from "../src/verifiers/IERC7913SignatureVerifier.sol";
import {SLHDSA128sYul} from "../src/verifiers/SLHDSA128sYul.sol";
import {FrameMLDSAVerifier} from "../src/verifiers/FrameMLDSAVerifier.sol";

/// @notice Verifies real eth-act/ml-dsa-fv opt.hex, M9 FrameMLDSAVerifier, and M9 SLHDSA128sYul against ACVP JSONs.
contract M4E2EAndM9Test is Test {
    address engine44;
    address engine65;
    address engine87;
    MLDSA7913 mldsa44V;
    MLDSA7913 mldsa65V;
    MLDSA7913 mldsa87V;
    address frame44;
    address frame65;
    address frame87;
    SLHDSA128sYul slh128s;

    function _deployHex(string memory path, address targetAddr) internal returns (address addr, bytes memory rt) {
        string memory hexStr = vm.readFile(path);
        bytes memory raw = bytes(hexStr);
        uint256 end = raw.length;
        while (end > 0 && (raw[end - 1] == 0x0a || raw[end - 1] == 0x0d || raw[end - 1] == 0x20)) {
            end--;
        }
        bytes memory trimmed = new bytes(end);
        for (uint256 i = 0; i < end; i++) trimmed[i] = raw[i];
        rt = vm.parseBytes(string.concat("0x", string(trimmed)));
        vm.etch(targetAddr, rt);
        addr = targetAddr;
    }

    function setUp() public {
        bytes memory rt44;
        bytes memory rt65;
        bytes memory rt87;
        (engine44, rt44) = _deployHex("vendor/mldsa/MlDsaOpt/44/opt.hex", address(0x440001));
        (engine65, rt65) = _deployHex("vendor/mldsa/MlDsaOpt/65/opt.hex", address(0x650001));
        (engine87, rt87) = _deployHex("vendor/mldsa/MlDsaOpt/87/opt.hex", address(0x870001));
        mldsa44V = new MLDSA7913(engine44);
        mldsa65V = new MLDSA7913(engine65);
        mldsa87V = new MLDSA7913(engine87);
        frame44 = FrameMLDSAVerifier.deployRevertingInlined(rt44);
        frame65 = FrameMLDSAVerifier.deployRevertingInlined(rt65);
        frame87 = FrameMLDSAVerifier.deployRevertingInlined(rt87);
        slh128s = new SLHDSA128sYul();
    }

    function _checkMlDsaLevel(string memory subsetPath, address eng, MLDSA7913 v7913, address frm) internal view {
        string memory json = vm.readFile(subsetPath);
        uint256 pos = 0;
        uint256 neg = 0;
        for (uint256 t = 0; t < 16; ++t) {
            string memory tPath = string.concat("$[", vm.toString(t), "]");
            if (!vm.keyExistsJson(json, tPath)) break;

            bytes memory pk = vm.parseJsonBytes(json, string.concat(tPath, ".pk"));
            bytes memory sig = vm.parseJsonBytes(json, string.concat(tPath, ".sig"));
            bytes memory msgBytes = vm.parseJsonBytes(json, string.concat(tPath, ".msg"));
            bool expected = vm.parseJsonBool(json, string.concat(tPath, ".expected"));

            (bool ok, bytes memory ret) = eng.staticcall(abi.encodePacked(pk, sig, msgBytes));
            assertTrue(ok);
            assertEq(ret.length, 32);
            assertEq(abi.decode(ret, (uint256)) == 1, expected, "ML-DSA EVM engine mismatch vs ACVP");

            (bool fOk, bytes memory fRet) = frm.staticcall(abi.encodePacked(pk, sig, msgBytes));
            assertEq(fOk, expected, "FrameMLDSAVerifier revert behavior mismatch");
            if (msgBytes.length == 32) {
                bytes4 r7913 = v7913.verify(pk, bytes32(msgBytes), sig);
                assertEq(r7913 == IERC7913SignatureVerifier.verify.selector, expected);
            }
            if (expected) {
                assertEq(abi.decode(fRet, (uint256)), 1);
                pos++;
            } else {
                neg++;
            }
        }
        assertGt(pos, 0);
        assertGt(neg, 0);

        (bool shortOk,) = frm.staticcall(hex"1234");
        assertFalse(shortOk);
    }

    function test_RealMlDsa44_65_87_EnginesAndFrameWrappersAgainstAcvp() public {
        _checkMlDsaLevel("../vectors/acvp/mldsa_44_sigver_subset.json", engine44, mldsa44V, frame44);
        _checkMlDsaLevel("../vectors/acvp/mldsa_65_sigver_subset.json", engine65, mldsa65V, frame65);
        _checkMlDsaLevel("../vectors/acvp/mldsa_87_sigver_subset.json", engine87, mldsa87V, frame87);

        // Cover FrameMLDSAVerifier EnginePatternNotFound revert + MLDSA7913 bad-ret path
        vm.expectRevert(FrameMLDSAVerifier.EnginePatternNotFound.selector);
        this.callBuildBad(hex"deadbeef");

        assertEq(mldsa44V.verify(hex"01", bytes32(0), hex"02"), bytes4(0xffffffff));
    }

    function callBuildBad(bytes memory b) external pure returns (bytes memory) {
        return FrameMLDSAVerifier.buildRevertingInlinedBytecode(b);
    }

    function test_SLHDSA128sYulAgainstAcvp() public view {
        string memory json = vm.readFile("../vectors/acvp/slh_128s_sigver_subset.json");
        uint256 pos = 0;
        uint256 neg = 0;
        for (uint256 t = 0; t < 16; ++t) {
            string memory tPath = string.concat("$[", vm.toString(t), "]");
            if (!vm.keyExistsJson(json, tPath)) break;

            bytes memory pk = vm.parseJsonBytes(json, string.concat(tPath, ".pk"));
            bytes memory sig = vm.parseJsonBytes(json, string.concat(tPath, ".sig"));
            bytes memory msgBytes = vm.parseJsonBytes(json, string.concat(tPath, ".msg"));
            bool expected = vm.parseJsonBool(json, string.concat(tPath, ".expected"));

            bool got = slh128s.verifyRaw(pk, msgBytes, sig);
            assertEq(got, expected, "SLH-DSA-SHA2-128s Yul mismatch vs ACVP");
            if (expected) pos++;
            else neg++;
        }
        assertGt(pos, 0);
        assertGt(neg, 0);

        // Cover SLHDSA128sYul ERC-7913 verify(key, bytes32, sig) positive + negative + length checks
        string memory j32 = vm.readFile("../vectors/acvp/slh_128s_32b_subset.json");
        bytes memory pk32 = vm.parseJsonBytes(j32, "$.pk");
        bytes32 h32 = vm.parseJsonBytes32(j32, "$.hash");
        bytes memory sig32 = vm.parseJsonBytes(j32, "$.sig");
        assertEq(slh128s.verify(pk32, h32, sig32), IERC7913SignatureVerifier.verify.selector);
        assertEq(slh128s.verify(pk32, bytes32(uint256(h32) ^ 1), sig32), bytes4(0xffffffff));
        assertFalse(slh128s.verifyRaw(hex"01", hex"02", hex"03"));
    }
}
