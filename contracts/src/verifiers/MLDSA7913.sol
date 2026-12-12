// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.39;

import {IERC7913SignatureVerifier} from "./IERC7913SignatureVerifier.sol";

/// @notice ERC-7913 adapter over a pinned eth-act/ml-dsa-fv EVM bytecode engine (Section 9.1).
contract MLDSA7913 is IERC7913SignatureVerifier {
    address public immutable engine;
    bytes4 internal constant INVALID = 0xffffffff;

    constructor(address _engine) {
        engine = _engine;
    }

    function verify(bytes calldata key, bytes32 hash, bytes calldata signature)
        external
        view
        override
        returns (bytes4)
    {
        bytes memory input = abi.encodePacked(key, signature, hash);
        (bool ok, bytes memory ret) = engine.staticcall(input);
        if (!ok || ret.length != 32) return INVALID;
        uint256 res;
        assembly {
            res := mload(add(ret, 32))
        }
        if (res != 1) return INVALID;
        return IERC7913SignatureVerifier.verify.selector;
    }
}
