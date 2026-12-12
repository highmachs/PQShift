// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.39;

import {IERC7913SignatureVerifier} from "./IERC7913SignatureVerifier.sol";

/// @notice ERC-7913 hybrid AND verifier: ECDSA secp256k1 (64B pk / 65B sig) AND ML-DSA (remaining pk / sig).
contract Hybrid is IERC7913SignatureVerifier {
    IERC7913SignatureVerifier public immutable ecdsaVerifier;
    IERC7913SignatureVerifier public immutable pqVerifier;
    bytes4 internal constant INVALID = 0xffffffff;

    constructor(IERC7913SignatureVerifier _ecdsa, IERC7913SignatureVerifier _pq) {
        ecdsaVerifier = _ecdsa;
        pqVerifier = _pq;
    }

    function verify(bytes calldata key, bytes32 hash, bytes calldata signature)
        external
        view
        override
        returns (bytes4)
    {
        if (key.length <= 64 || signature.length <= 65) return INVALID;
        if (ecdsaVerifier.verify(key[:64], hash, signature[:65]) != IERC7913SignatureVerifier.verify.selector) {
            return INVALID;
        }
        if (pqVerifier.verify(key[64:], hash, signature[65:]) != IERC7913SignatureVerifier.verify.selector) {
            return INVALID;
        }
        return IERC7913SignatureVerifier.verify.selector;
    }
}
