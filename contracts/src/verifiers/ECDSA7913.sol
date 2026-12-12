// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.39;

import {IERC7913SignatureVerifier} from "./IERC7913SignatureVerifier.sol";

/// @notice ERC-7913 verifier for secp256k1 ECDSA (64-byte uncompressed x||y key, 65-byte r||s||v sig, low-s enforced).
contract ECDSA7913 is IERC7913SignatureVerifier {
    uint256 internal constant SECP256K1N_HALF =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;
    bytes4 internal constant INVALID = 0xffffffff;

    function verify(bytes calldata key, bytes32 hash, bytes calldata signature)
        external
        pure
        override
        returns (bytes4)
    {
        if (key.length != 64 || signature.length != 65) return INVALID;
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(signature.offset)
            s := calldataload(add(signature.offset, 32))
            v := byte(0, calldataload(add(signature.offset, 64)))
        }
        if (v != 27 && v != 28) return INVALID;
        if (uint256(s) == 0 || uint256(s) > SECP256K1N_HALF) return INVALID;

        address expected = address(uint160(uint256(keccak256(key))));
        address recovered = ecrecover(hash, v, r, s);
        if (recovered == address(0) || recovered != expected) return INVALID;
        return IERC7913SignatureVerifier.verify.selector;
    }
}
