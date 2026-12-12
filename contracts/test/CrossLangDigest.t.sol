// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.39;

import {Test} from "forge-std/Test.sol";
import {PQAccount} from "../src/PQAccount.sol";
import {ECDSA7913} from "../src/verifiers/ECDSA7913.sol";
import {MLDSA7913} from "../src/verifiers/MLDSA7913.sol";
import {MockPqEngine} from "./PQAccount.t.sol";

/// @notice Verifies 1,000 cross-language vectors match Rust pqs-codec digests bit-for-bit (Section 15).
contract CrossLangDigestTest is Test {
    bytes32 constant AUTH_TYPEHASH = keccak256("PQSHIFT_AUTH_V1");

    function test_CrossLang1000DigestsAndKeyIds() public {
        string memory json = vm.readFile("../vectors/cross_lang_1000.json");
        for (uint256 i = 0; i < 1000; ++i) {
            string memory base = string.concat("$[", vm.toString(i), "]");
            uint64 chainId = uint64(vm.parseJsonUint(json, string.concat(base, ".chain_id")));
            address account = vm.parseJsonAddress(json, string.concat(base, ".account"));
            uint256 nonce = vm.parseJsonUint(json, string.concat(base, ".nonce"));
            uint32 epoch = uint32(vm.parseJsonUint(json, string.concat(base, ".key_epoch")));
            uint8 suiteId = uint8(vm.parseJsonUint(json, string.concat(base, ".suite_id")));
            address target = vm.parseJsonAddress(json, string.concat(base, ".target"));
            string memory valStr = vm.parseJsonString(json, string.concat(base, ".value"));
            uint256 value = vm.parseUint(valStr);
            bytes memory data = vm.parseJsonBytes(json, string.concat(base, ".data_hex"));
            uint48 validUntil = uint48(vm.parseJsonUint(json, string.concat(base, ".valid_until")));
            bytes32 expectedDigest = vm.parseJsonBytes32(json, string.concat(base, ".expected_digest"));
            address ecdsaOwner = vm.parseJsonAddress(json, string.concat(base, ".ecdsa_owner"));
            bytes memory pqPk = vm.parseJsonBytes(json, string.concat(base, ".pq_pk_hex"));
            bytes32 expectedKeyId = vm.parseJsonBytes32(json, string.concat(base, ".expected_key_id"));

            bytes32 gotDigest = keccak256(
                abi.encode(
                    AUTH_TYPEHASH,
                    chainId,
                    account,
                    nonce,
                    epoch,
                    suiteId,
                    target,
                    value,
                    keccak256(data),
                    validUntil
                )
            );
            assertEq(gotDigest, expectedDigest, "digest mismatch");

            bytes32 gotKeyId = keccak256(abi.encode(suiteId, ecdsaOwner, pqPk));
            assertEq(gotKeyId, expectedKeyId, "keyId mismatch");
        }
    }
}
