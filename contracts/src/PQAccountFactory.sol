// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.39;

import {PQAccount} from "./PQAccount.sol";

/// @notice Deterministic CREATE2 factory for PQAccount and K2 key-data contracts.
contract PQAccountFactory {
    error InvalidCodeLength();
    error CreateFailed();

    event AccountCreated(address indexed account, bytes32 indexed salt);
    event KeyContractDeployed(address indexed keyContract, bytes32 indexed keyHash);

    function deployAccount(
        address entryPoint,
        PQAccount.Auth calldata initialAuth,
        PQAccount.Auth calldata initialGuardian,
        bytes32 salt
    ) external returns (PQAccount account) {
        account = new PQAccount{salt: salt}(entryPoint, initialAuth, initialGuardian);
        emit AccountCreated(address(account), salt);
    }

    /// @notice Deploys an arbitrary raw byte blob as contract runtime code (for K2 EXTCODECOPY public keys).
    function deployRawCode(bytes calldata rawCode) external returns (address deployed) {
        // Minimal initcode: CODECOPY(0, initLen, rawCode.length); RETURN(0, rawCode.length)
        // Uses 32-bit length push so up to 24KB+ keys work cleanly.
        uint256 len = rawCode.length;
        if (len == 0 || len > 24576) revert InvalidCodeLength();
        bytes memory init = abi.encodePacked(
            hex"63", uint32(len), // PUSH4 len
            hex"80",             // DUP1
            hex"600e",           // PUSH1 14 (init stub size: 5 + 1 + 2 + 2 + 1 + 1 + 1 + 1 = 14 bytes)
            hex"6000",           // PUSH1 0
            hex"39",             // CODECOPY
            hex"6000",           // PUSH1 0
            hex"f3",             // RETURN
            rawCode
        );
        assembly {
            deployed := create(0, add(init, 32), mload(init))
        }
        if (deployed == address(0)) revert CreateFailed();
        emit KeyContractDeployed(deployed, keccak256(rawCode));
    }
}
