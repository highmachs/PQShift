// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.39;

interface IERC7913SignatureVerifier {
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature)
        external
        view
        returns (bytes4);
}
