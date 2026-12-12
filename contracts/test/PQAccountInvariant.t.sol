// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.39;

import {Test, Vm} from "forge-std/Test.sol";
import {PQAccount} from "../src/PQAccount.sol";
import {ECDSA7913} from "../src/verifiers/ECDSA7913.sol";
import {MLDSA7913} from "../src/verifiers/MLDSA7913.sol";
import {MockPqEngine} from "./PQAccount.t.sol";

contract PQAccountHandler is Test {
    PQAccount public acct;
    ECDSA7913 public ecdsaV;
    MLDSA7913 public mldsaV;
    uint256 constant OWNER_SK = 0x111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0001;
    bytes public ownerPk64;
    bytes public pqPk1312;
    uint8 public maxModeSeen;
    uint32 public maxEpochSeen;

    constructor() {
        ecdsaV = new ECDSA7913();
        MockPqEngine eng = new MockPqEngine();
        mldsaV = new MLDSA7913(address(eng));
        Vm.Wallet memory w = vm.createWallet(OWNER_SK);
        ownerPk64 = abi.encodePacked(w.publicKeyX, w.publicKeyY);
        address ownerAddr = w.addr;
        pqPk1312 = new bytes(1312);
        pqPk1312[0] = 0x55;

        bytes32 keyId = keccak256(abi.encode(uint8(0x01), ownerAddr, bytes("")));
        bytes32 gId = keccak256(abi.encode(uint8(0x11), address(0), pqPk1312));
        acct = new PQAccount(
            address(0xeeee),
            PQAccount.Auth(PQAccount.Mode.CLASSICAL, 0x01, 1, keyId, address(ecdsaV)),
            PQAccount.Auth(PQAccount.Mode.PQ, 0x11, 1, gId, address(mldsaV))
        );
        maxModeSeen = 0;
        maxEpochSeen = 1;
    }

    function rotateToPq(uint8 seed) external {
        PQAccount.Auth memory cur = acct.getCurrentAuth();
        if (cur.mode != PQAccount.Mode.CLASSICAL) return;
        bytes memory newPk = new bytes(1312);
        newPk[0] = bytes1(seed);
        bytes32 nid = keccak256(abi.encode(uint8(0x11), address(0), newPk));
        PQAccount.Auth memory nextAuth = PQAccount.Auth(
            PQAccount.Mode.PQ, 0x11, cur.epoch + 1, nid, address(mldsaV)
        );
        bytes memory rotData = abi.encode(
            nextAuth.mode, nextAuth.suiteId, nextAuth.epoch, nextAuth.keyId, nextAuth.verifier
        );
        bytes32 dig = keccak256(
            abi.encode(
                acct.AUTH_TYPEHASH(), block.chainid, address(acct), acct.nonce(),
                cur.epoch, cur.suiteId, address(acct), uint256(0), keccak256(rotData), uint48(0)
            )
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(OWNER_SK, dig);
        bytes memory curBlob = abi.encodePacked(hex"5051010101", cur.epoch, ownerPk64, r, s, v);
        bytes memory sig = new bytes(2420);
        bytes memory popBlob = abi.encodePacked(hex"5051011101", nextAuth.epoch, newPk, sig);
        acct.rotateKey(nextAuth, popBlob, 0, curBlob);

        PQAccount.Auth memory updated = acct.getCurrentAuth();
        if (uint8(updated.mode) > maxModeSeen) maxModeSeen = uint8(updated.mode);
        if (updated.epoch > maxEpochSeen) maxEpochSeen = updated.epoch;
    }

    function attemptInvalidDowngrade() external {
        PQAccount.Auth memory cur = acct.getCurrentAuth();
        if (cur.mode == PQAccount.Mode.CLASSICAL) return;
        PQAccount.Auth memory bad = PQAccount.Auth(
            PQAccount.Mode.CLASSICAL, 0x01, cur.epoch + 1, cur.keyId, address(ecdsaV)
        );
        bytes memory dummy = new bytes(64);
        try acct.rotateKey(bad, dummy, 0, dummy) {} catch {}
    }
}

contract PQAccountInvariantTest is Test {
    PQAccountHandler handler;

    function setUp() public {
        handler = new PQAccountHandler();
        targetContract(address(handler));
    }

    function invariant_ModeMonotonicAndGuardianPq() public view {
        PQAccount.Auth memory cur = handler.acct().getCurrentAuth();
        PQAccount.Auth memory g = handler.acct().getGuardianAuth();
        assertGe(uint8(cur.mode), handler.maxModeSeen());
        assertGe(cur.epoch, handler.maxEpochSeen());
        if (cur.mode != PQAccount.Mode.CLASSICAL) {
            assertEq(uint8(g.mode), uint8(PQAccount.Mode.PQ));
        }
    }
}
