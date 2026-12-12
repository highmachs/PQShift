// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.39;

import {IERC7913SignatureVerifier} from "./verifiers/IERC7913SignatureVerifier.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IAccount} from "account-abstraction/interfaces/IAccount.sol";

/// @title PQAccount
/// @notice Post-quantum smart account with monotonic CLASSICAL -> HYBRID -> PQ migration (Section 9.2).
/// @dev No admin, no proxy upgrade key, no delegatecall, and zero ecrecover calls in PQ mode.
contract PQAccount is IAccount {
    enum Mode {
        CLASSICAL,
        HYBRID,
        PQ
    }

    struct Auth {
        Mode mode;
        uint8 suiteId;
        uint32 epoch;
        bytes32 keyId;
        address verifier;
    }

    struct PendingRecovery {
        Auth next;
        uint48 executeAfter;
        bool active;
    }

    struct PendingRotation {
        Auth next;
        bool active;
    }

    bytes32 public constant AUTH_TYPEHASH = keccak256("PQSHIFT_AUTH_V1");
    bytes32 public constant POP_TYPEHASH = keccak256("PQSHIFT_POP_V1");
    bytes32 public constant RECOVERY_TYPEHASH = keccak256("PQSHIFT_RECOVERY_V1");
    bytes32 public constant CANCEL_TYPEHASH = keccak256("PQSHIFT_CANCEL_V1");
    bytes32 public constant GUARDIAN_TYPEHASH = keccak256("PQSHIFT_GUARDIAN_V1");
    bytes32 public constant K2_TYPEHASH = keccak256("PQSHIFT_K2_V1");

    uint48 public constant RECOVERY_DELAY = 48 hours;
    uint256 internal constant SIG_VALIDATION_FAILED = 1;
    bytes4 internal constant ERC7913_MAGIC = IERC7913SignatureVerifier.verify.selector;
    bytes4 internal constant ERC1271_MAGIC = 0x1626ba7e;

    address public immutable entryPoint;
    Auth public currentAuth;
    Auth public guardianAuth;
    uint256 public nonce;

    PendingRecovery public pendingRecovery;
    PendingRotation public pendingRotation;

    /// @notice Optional K2 public key contract addresses keyed by keyId (Section 9.3).
    mapping(bytes32 => address) public keyContracts;

    uint256 private _locked = 1;

    event Executed(address indexed target, uint256 value, uint256 nonce);
    event KeyRotated(Mode mode, uint8 suiteId, uint32 epoch, bytes32 keyId, address verifier);
    event KeyCommitted(Mode mode, uint8 suiteId, uint32 epoch, bytes32 keyId);
    event RecoveryProposed(Mode mode, uint8 suiteId, uint32 epoch, bytes32 keyId, uint48 executeAfter);
    event RecoveryCancelled(uint32 epoch);
    event RecoveryFinalized(Mode mode, uint8 suiteId, uint32 epoch, bytes32 keyId);
    event GuardianUpdated(Mode mode, uint8 suiteId, bytes32 keyId, address verifier);
    event KeyContractRegistered(bytes32 indexed keyId, address indexed keyContract);

    error Reentrant();
    error Expired();
    error InvalidAuthBlob();
    error InvalidSignature();
    error InvalidModeDowngrade();
    error InvalidEpoch();
    error ClassicalGuardianForbidden();
    error OnlyEntryPoint();
    error NoPendingRecovery();
    error RecoveryDelayNotElapsed();
    error NoPendingRotation();
    error CallFailed();

    modifier nonReentrant() {
        _enterNonReentrant();
        _;
        _locked = 1;
    }

    function _enterNonReentrant() internal {
        if (_locked != 1) revert Reentrant();
        _locked = 2;
    }

    constructor(address _entryPoint, Auth memory _initialAuth, Auth memory _initialGuardian) {
        if (_initialAuth.mode != Mode.CLASSICAL && _initialGuardian.mode != Mode.PQ) {
            revert ClassicalGuardianForbidden();
        }
        if (_initialAuth.verifier == address(0) || _initialGuardian.verifier == address(0)) {
            revert InvalidAuthBlob();
        }
        entryPoint = _entryPoint;
        currentAuth = _initialAuth;
        guardianAuth = _initialGuardian;
    }

    receive() external payable {}

    function getCurrentAuth() external view returns (Auth memory) {
        return currentAuth;
    }

    function getGuardianAuth() external view returns (Auth memory) {
        return guardianAuth;
    }

    function signingDigest(
        uint256 _nonce,
        uint32 _epoch,
        uint8 _suiteId,
        address target,
        uint256 value,
        bytes calldata data,
        uint48 validUntil
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                AUTH_TYPEHASH,
                block.chainid,
                address(this),
                _nonce,
                _epoch,
                _suiteId,
                target,
                value,
                keccak256(data),
                validUntil
            )
        );
    }

    function executeSigned(
        address target,
        uint256 value,
        bytes calldata data,
        uint48 validUntil,
        bytes calldata authBlob
    ) external nonReentrant {
        if (validUntil != 0 && block.timestamp > validUntil) revert Expired();
        uint256 curNonce = nonce;
        bytes32 digest = signingDigest(
            curNonce, currentAuth.epoch, currentAuth.suiteId, target, value, data, validUntil
        );
        _verifyAgainstAuth(currentAuth, digest, authBlob);
        nonce = curNonce + 1;

        (bool ok,) = target.call{value: value}(data);
        if (!ok) revert CallFailed();
        emit Executed(target, value, curNonce);
    }

    function executeFromEntryPoint(address target, uint256 value, bytes calldata data)
        external
        nonReentrant
    {
        if (msg.sender != entryPoint) revert OnlyEntryPoint();
        (bool ok,) = target.call{value: value}(data);
        if (!ok) revert CallFailed();
        emit Executed(target, value, nonce);
    }

    function validateUserOp(
        PackedUserOperation calldata op,
        bytes32 userOpHash,
        uint256 missingAccountFunds
    ) external override returns (uint256 validationData) {
        if (msg.sender != entryPoint) revert OnlyEntryPoint();
        bytes32 digest = keccak256(abi.encode(userOpHash, currentAuth.suiteId, currentAuth.epoch));
        if (!_tryVerifyAgainstAuth(currentAuth, digest, op.signature)) {
            return SIG_VALIDATION_FAILED;
        }
        if (missingAccountFunds > 0) {
            (bool ok,) = payable(msg.sender).call{value: missingAccountFunds}("");
            (ok);
        }
        return 0;
    }

    function isValidSignature(bytes32 hash, bytes calldata signature)
        external
        view
        returns (bytes4)
    {
        if (_tryVerifyAgainstAuth(currentAuth, hash, signature)) {
            return ERC1271_MAGIC;
        }
        return 0xffffffff;
    }

    /// @notice Atomic key rotation verifying both current key and new key proof-of-possession.
    function rotateKey(
        Auth calldata next,
        bytes calldata newKeyProof,
        uint48 validUntil,
        bytes calldata authBlob
    ) external nonReentrant {
        if (validUntil != 0 && block.timestamp > validUntil) revert Expired();
        _validateTransition(currentAuth, next);

        uint256 curNonce = nonce;
        bytes memory rotData = abi.encode(next.mode, next.suiteId, next.epoch, next.keyId, next.verifier);
        bytes32 curDigest = keccak256(
            abi.encode(
                AUTH_TYPEHASH,
                block.chainid,
                address(this),
                curNonce,
                currentAuth.epoch,
                currentAuth.suiteId,
                address(this),
                uint256(0),
                keccak256(rotData),
                validUntil
            )
        );
        _verifyAgainstAuth(currentAuth, curDigest, authBlob);

        bytes32 popDigest = _popDigest(next);
        _verifyAgainstAuth(next, popDigest, newKeyProof);

        nonce = curNonce + 1;
        currentAuth = next;
        delete pendingRotation;
        emit KeyRotated(next.mode, next.suiteId, next.epoch, next.keyId, next.verifier);
    }

    /// @notice Two-step rotation fallback for ML-DSA-87 near 16,777,216 execution cap (Section 9.2).
    function commitKey(Auth calldata next, uint48 validUntil, bytes calldata authBlob)
        external
        nonReentrant
    {
        if (validUntil != 0 && block.timestamp > validUntil) revert Expired();
        _validateTransition(currentAuth, next);

        uint256 curNonce = nonce;
        bytes memory rotData = abi.encode(next.mode, next.suiteId, next.epoch, next.keyId, next.verifier);
        bytes32 curDigest = keccak256(
            abi.encode(
                AUTH_TYPEHASH,
                block.chainid,
                address(this),
                curNonce,
                currentAuth.epoch,
                currentAuth.suiteId,
                address(this),
                uint256(0),
                keccak256(rotData),
                validUntil
            )
        );
        _verifyAgainstAuth(currentAuth, curDigest, authBlob);

        nonce = curNonce + 1;
        pendingRotation = PendingRotation({next: next, active: true});
        emit KeyCommitted(next.mode, next.suiteId, next.epoch, next.keyId);
    }

    function activateKey(bytes calldata newKeyProof) external nonReentrant {
        if (!pendingRotation.active) revert NoPendingRotation();
        Auth memory next = pendingRotation.next;
        _validateTransition(currentAuth, next);
        _verifyAgainstAuth(next, _popDigest(next), newKeyProof);
        currentAuth = next;
        delete pendingRotation;
        emit KeyRotated(next.mode, next.suiteId, next.epoch, next.keyId, next.verifier);
    }

    function setGuardian(Auth calldata nextGuardian, uint48 validUntil, bytes calldata authBlob)
        external
        nonReentrant
    {
        if (validUntil != 0 && block.timestamp > validUntil) revert Expired();
        if (nextGuardian.verifier == address(0)) revert InvalidAuthBlob();
        if (currentAuth.mode != Mode.CLASSICAL && nextGuardian.mode != Mode.PQ) {
            revert ClassicalGuardianForbidden();
        }
        uint256 curNonce = nonce;
        bytes memory gData = abi.encode(
            GUARDIAN_TYPEHASH, nextGuardian.mode, nextGuardian.suiteId, nextGuardian.keyId, nextGuardian.verifier
        );
        bytes32 digest = keccak256(
            abi.encode(
                AUTH_TYPEHASH,
                block.chainid,
                address(this),
                curNonce,
                currentAuth.epoch,
                currentAuth.suiteId,
                address(this),
                uint256(0),
                keccak256(gData),
                validUntil
            )
        );
        _verifyAgainstAuth(currentAuth, digest, authBlob);
        nonce = curNonce + 1;
        guardianAuth = nextGuardian;
        emit GuardianUpdated(nextGuardian.mode, nextGuardian.suiteId, nextGuardian.keyId, nextGuardian.verifier);
    }

    function proposeRecovery(Auth calldata next, bytes calldata guardianBlob) external nonReentrant {
        _validateTransition(currentAuth, next);
        if (currentAuth.mode != Mode.CLASSICAL && guardianAuth.mode != Mode.PQ) {
            revert ClassicalGuardianForbidden();
        }
        bytes32 digest = keccak256(
            abi.encode(
                RECOVERY_TYPEHASH,
                block.chainid,
                address(this),
                currentAuth.epoch,
                next.mode,
                next.suiteId,
                next.epoch,
                next.keyId,
                next.verifier
            )
        );
        _verifyAgainstAuth(guardianAuth, digest, guardianBlob);
        uint48 execAfter = uint48(block.timestamp) + RECOVERY_DELAY;
        pendingRecovery = PendingRecovery({next: next, executeAfter: execAfter, active: true});
        emit RecoveryProposed(next.mode, next.suiteId, next.epoch, next.keyId, execAfter);
    }

    function cancelRecovery(bytes calldata authBlob) external nonReentrant {
        if (!pendingRecovery.active) revert NoPendingRecovery();
        bytes32 digest = keccak256(
            abi.encode(CANCEL_TYPEHASH, block.chainid, address(this), currentAuth.epoch)
        );
        _verifyAgainstAuth(currentAuth, digest, authBlob);
        delete pendingRecovery;
        emit RecoveryCancelled(currentAuth.epoch);
    }

    function finalizeRecovery(bytes calldata newKeyProof) external nonReentrant {
        if (!pendingRecovery.active) revert NoPendingRecovery();
        if (block.timestamp < pendingRecovery.executeAfter) revert RecoveryDelayNotElapsed();
        Auth memory next = pendingRecovery.next;
        _validateTransition(currentAuth, next);
        _verifyAgainstAuth(next, _popDigest(next), newKeyProof);
        delete pendingRecovery;
        currentAuth = next;
        emit RecoveryFinalized(next.mode, next.suiteId, next.epoch, next.keyId);
    }

    /// @notice Registers a K2 public-key-as-code contract for EXTCODECOPY lookups (Section 9.3).
    function registerKeyContract(
        bytes32 keyId,
        address keyContract,
        uint48 validUntil,
        bytes calldata authBlob
    ) external nonReentrant {
        if (validUntil != 0 && block.timestamp > validUntil) revert Expired();
        if (keyContract == address(0) || keyContract.code.length == 0) revert InvalidAuthBlob();
        uint256 curNonce = nonce;
        bytes memory kData = abi.encode(K2_TYPEHASH, keyId, keyContract);
        bytes32 digest = keccak256(
            abi.encode(
                AUTH_TYPEHASH,
                block.chainid,
                address(this),
                curNonce,
                currentAuth.epoch,
                currentAuth.suiteId,
                address(this),
                uint256(0),
                keccak256(kData),
                validUntil
            )
        );
        _verifyAgainstAuth(currentAuth, digest, authBlob);
        nonce = curNonce + 1;
        keyContracts[keyId] = keyContract;
        emit KeyContractRegistered(keyId, keyContract);
    }

    /// @notice Permissionlessly sets initial K2 keyContract if matching currentAuth/guardianAuth keyId via code hash.
    function bindKeyContractByCode(uint8 suiteId, address ecdsaOwner, address keyContract) external {
        uint256 len = keyContract.code.length;
        if (len == 0) revert InvalidAuthBlob();
        bytes memory pqPk = new bytes(len);
        assembly {
            extcodecopy(keyContract, add(pqPk, 32), 0, len)
        }
        bytes32 derived = keccak256(abi.encode(suiteId, ecdsaOwner, pqPk));
        if (derived != currentAuth.keyId && derived != guardianAuth.keyId) {
            revert InvalidAuthBlob();
        }
        keyContracts[derived] = keyContract;
        emit KeyContractRegistered(derived, keyContract);
    }

    function _validateTransition(Auth memory cur, Auth memory next) internal pure {
        if (uint8(next.mode) < uint8(cur.mode)) revert InvalidModeDowngrade();
        if (next.epoch != cur.epoch + 1) revert InvalidEpoch();
        if (next.verifier == address(0)) revert InvalidAuthBlob();
        if (next.mode == Mode.CLASSICAL && next.suiteId != 0x01) revert InvalidAuthBlob();
        if (next.mode == Mode.HYBRID && (next.suiteId < 0x21 || next.suiteId > 0x23)) {
            revert InvalidAuthBlob();
        }
        if (next.mode == Mode.PQ && (next.suiteId < 0x11 || next.suiteId > 0x13)) {
            revert InvalidAuthBlob();
        }
    }

    function _popDigest(Auth memory next) internal view returns (bytes32) {
        return keccak256(
            abi.encode(
                POP_TYPEHASH,
                block.chainid,
                address(this),
                next.epoch,
                next.suiteId,
                next.keyId
            )
        );
    }

    function _verifyAgainstAuth(Auth memory auth, bytes32 digest, bytes calldata authBlob)
        internal
        view
    {
        if (!_tryVerifyAgainstAuth(auth, digest, authBlob)) revert InvalidSignature();
    }

    function _tryVerifyAgainstAuth(Auth memory auth, bytes32 digest, bytes calldata authBlob)
        internal
        view
        returns (bool)
    {
        if (authBlob.length < 9) return false;
        if (authBlob[0] != 0x50 || authBlob[1] != 0x51 || authBlob[2] != 0x01) return false;
        uint8 suiteId = uint8(authBlob[3]);
        if (suiteId != auth.suiteId) return false;
        uint8 flags = uint8(authBlob[4]);
        if ((flags & 0xfe) != 0) return false;
        uint32 epoch = uint32(bytes4(authBlob[5:9]));
        if (epoch != auth.epoch) return false;

        bool pkIncluded = (flags & 0x01) != 0;
        (uint256 pkLen, uint256 ecdsaSigLen, uint256 pqSigLen) = _suiteLengths(suiteId);
        if (pkLen == 0) return false;

        uint256 cursor = 9;
        bytes memory keyBytes;
        if (pkIncluded) {
            if (authBlob.length != 9 + pkLen + ecdsaSigLen + pqSigLen) return false;
            keyBytes = authBlob[cursor:cursor + pkLen];
            cursor += pkLen;
        } else {
            if (authBlob.length != 9 + ecdsaSigLen + pqSigLen) return false;
            address kContract = keyContracts[auth.keyId];
            if (kContract == address(0)) return false;
            uint256 codeLen = kContract.code.length;
            if (codeLen != pkLen) return false;
            keyBytes = new bytes(codeLen);
            assembly {
                extcodecopy(kContract, add(keyBytes, 32), 0, codeLen)
            }
        }

        // Verify keyId binding against Section 8.3: keccak256(abi.encode(suiteId, ecdsaOwner, pqPublicKey))
        address ecdsaOwner = address(0);
        bytes memory pqPk;
        if (suiteId == 0x01) {
            ecdsaOwner = address(uint160(uint256(keccak256(keyBytes))));
            pqPk = "";
        } else if (suiteId >= 0x21 && suiteId <= 0x23) {
            bytes memory ecdsaSlice = new bytes(64);
            uint256 pqLen = pkLen - 64;
            pqPk = new bytes(pqLen);
            assembly {
                mcopy(add(ecdsaSlice, 32), add(keyBytes, 32), 64)
                mcopy(add(pqPk, 32), add(keyBytes, 96), pqLen)
            }
            ecdsaOwner = address(uint160(uint256(keccak256(ecdsaSlice))));
        } else {
            pqPk = keyBytes;
        }

        if (keccak256(abi.encode(suiteId, ecdsaOwner, pqPk)) != auth.keyId) {
            return false;
        }

        bytes calldata sigBytes = authBlob[cursor:];
        (bool ok, bytes memory ret) = auth.verifier.staticcall(
            abi.encodeWithSelector(ERC7913_MAGIC, keyBytes, digest, sigBytes)
        );
        if (!ok || ret.length != 32) return false;
        return abi.decode(ret, (bytes4)) == ERC7913_MAGIC;
    }

    function _suiteLengths(uint8 suiteId)
        internal
        pure
        returns (uint256 pkLen, uint256 ecdsaSigLen, uint256 pqSigLen)
    {
        if (suiteId == 0x01) return (64, 65, 0);
        if (suiteId == 0x11) return (1312, 0, 2420);
        if (suiteId == 0x12) return (1952, 0, 3309);
        if (suiteId == 0x13) return (2592, 0, 4627);
        if (suiteId == 0x21) return (64 + 1312, 65, 2420);
        if (suiteId == 0x22) return (64 + 1952, 65, 3309);
        if (suiteId == 0x23) return (64 + 2592, 65, 4627);
        return (0, 0, 0);
    }
}
