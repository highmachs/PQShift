// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.39;

import {IERC7913SignatureVerifier} from "./IERC7913SignatureVerifier.sol";

/// @title SLHDSA128sYul
/// @notice UNAUDITED (M9 stretch): FIPS 205 SLH-DSA-SHA2-128s pure-mode verifier using EVM SHA-256 precompile (0x02).
/// @dev Implements SLH-DSA-SHA2-128s: n=16, h=63, d=7, h'=9, a=12, k=14, w=16, len=35, m=30, pk=32B, sig=7856B.
contract SLHDSA128sYul is IERC7913SignatureVerifier {
    uint256 internal constant N = 16;
    uint256 internal constant D = 7;
    uint256 internal constant HP = 9;
    uint256 internal constant A = 12;
    uint256 internal constant K = 14;
    uint256 internal constant LEN1 = 32;
    uint256 internal constant LEN2 = 3;
    uint256 internal constant LEN = 35;
    uint256 internal constant SIG_LEN = 7856;

    uint8 internal constant ADRS_WOTS_HASH = 0;
    uint8 internal constant ADRS_WOTS_PK = 1;
    uint8 internal constant ADRS_TREE = 2;
    uint8 internal constant ADRS_FORS_TREE = 3;
    uint8 internal constant ADRS_FORS_ROOTS = 4;

    bytes4 internal constant INVALID = 0xffffffff;

    function verify(bytes calldata key, bytes32 hash, bytes calldata signature)
        external
        view
        override
        returns (bytes4)
    {
        if (verifyRaw(key, abi.encodePacked(hash), signature)) {
            return IERC7913SignatureVerifier.verify.selector;
        }
        return INVALID;
    }

    /// @notice Direct FIPS 205 pure-mode empty-context SLH-DSA-SHA2-128s verification on arbitrary message bytes.
    function verifyRaw(bytes calldata pk, bytes memory msgBytes, bytes calldata sig)
        public
        view
        returns (bool)
    {
        if (pk.length != 32 || sig.length != SIG_LEN) return false;

        bytes16 pkSeed = bytes16(pk[0:16]);
        bytes16 pkRoot = bytes16(pk[16:32]);
        bytes16 r = bytes16(sig[0:16]);

        // M' = 0x00 || 0x00 || msgBytes (pure mode, empty context)
        // H_msg = MGF1-SHA-256(R || pkSeed || SHA-256(R || pkSeed || pkRoot || 0x0000 || msgBytes), 30)
        bytes32 innerDigest = _sha256(
            abi.encodePacked(r, pkSeed, pkRoot, uint16(0), msgBytes)
        );
        bytes32 mgf0 = _sha256(abi.encodePacked(r, pkSeed, innerDigest, uint32(0)));

        // Extract FORS message digest (21 bytes = 168 bits = 14 * 12 bits) + tree idx (54 bits) + leaf idx (9 bits)
        // 30 bytes fit cleanly in mgf0[0..30].
        uint64 idxTree;
        uint32 idxLeaf;
        {
            // byte 21..27 is 7 bytes = 56 bits -> masked to 54 bits (h - h' = 63 - 9 = 54)
            uint256 w = uint256(mgf0);
            uint256 treeRaw = (w >> 32) & ((uint256(1) << 54) - 1);
            idxTree = uint64(treeRaw);
            // byte 28..29 is 2 bytes = 16 bits -> mask 9 bits
            idxLeaf = uint32((w >> 16) & 0x1ff);
        }

        (bytes16 nodeCur, uint256 sigOff) = _verifyFors(pkSeed, idxTree, idxLeaf, mgf0, sig);

        // 2. Hypertree verify (d = 7 layers)
        for (uint256 layer = 0; layer < D; ++layer) {
            uint256 wotsAdrs = _setLayerAddr(0, uint32(layer));
            wotsAdrs = _setTreeAddr(wotsAdrs, idxTree);
            wotsAdrs = _setTypeAndClear(wotsAdrs, ADRS_WOTS_HASH);
            wotsAdrs = _setKeyPairAddr(wotsAdrs, idxLeaf);

            // WOTS+ pkFromSig
            nodeCur = _wotsAndXmssLayer(pkSeed, wotsAdrs, nodeCur, sig[sigOff:sigOff + (LEN + HP) * N], idxLeaf);
            sigOff += (LEN + HP) * N;

            idxLeaf = uint32(idxTree & 0x1ff);
            idxTree >>= HP;
        }

        return nodeCur == pkRoot;
    }

    function _verifyFors(
        bytes16 pkSeed,
        uint64 idxTree,
        uint32 idxLeaf,
        bytes32 mgf0,
        bytes calldata sig
    ) internal view returns (bytes16 nodeCur, uint256 sigOff) {
        uint256 a = _setTypeAndClear(0, ADRS_FORS_TREE);
        a = _setTreeAddr(a, idxTree);
        a = _setKeyPairAddr(a, idxLeaf);

        bytes memory forsRoots = new bytes(K * N);
        sigOff = 16;
        for (uint256 i = 0; i < K; ++i) {
            bytes16 node;
            (node, sigOff) = _forsTreeLeafAndAuth(pkSeed, a, i, _extract12Bits(mgf0, i), sig, sigOff);
            assembly ("memory-safe") {
                let p := add(add(forsRoots, 32), mul(i, 16))
                mstore(
                    p,
                    or(
                        and(node, 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000),
                        and(mload(p), 0xffffffffffffffffffffffffffffffff)
                    )
                )
            }
        }

        uint256 forsPkAdrs = _setTypeAndClear(0, ADRS_FORS_ROOTS);
        forsPkAdrs = _setTreeAddr(forsPkAdrs, idxTree);
        forsPkAdrs = _setKeyPairAddr(forsPkAdrs, idxLeaf);
        nodeCur = _hashT(pkSeed, forsPkAdrs, forsRoots);
    }

    function _forsTreeLeafAndAuth(
        bytes16 pkSeed,
        uint256 a,
        uint256 treeIdx,
        uint256 idx,
        bytes calldata sig,
        uint256 sigOff
    ) internal view returns (bytes16 node, uint256 nextOff) {
        a = _setTreeHeight(a, 0);
        a = _setTreeIndex(a, uint32(treeIdx * (1 << A) + idx));
        node = _hashF(pkSeed, a, sig[sigOff:sigOff + 16]);
        nextOff = sigOff + 16;
        for (uint256 j = 0; j < A; ++j) {
            a = _setTreeHeight(a, uint32(j + 1));
            bytes calldata auth = sig[nextOff:nextOff + 16];
            nextOff += 16;
            if (((idx >> j) & 1) == 0) {
                a = _setTreeIndex(a, _getTreeIndex(a) / 2);
                node = _hashH(pkSeed, a, abi.encodePacked(node, auth));
            } else {
                a = _setTreeIndex(a, (_getTreeIndex(a) - 1) / 2);
                node = _hashH(pkSeed, a, abi.encodePacked(auth, node));
            }
        }
    }

    function _wotsAndXmssLayer(
        bytes16 pkSeed,
        uint256 wotsAdrs,
        bytes16 msgDigest,
        bytes calldata layerSig,
        uint32 idxLeaf
    ) internal view returns (bytes16) {
        uint256[35] memory msgVals;
        uint256 csum = 0;
        uint256 mVal = uint128(msgDigest);
        for (uint256 i = 0; i < 32; ++i) {
            uint256 nib = (mVal >> ((31 - i) * 4)) & 0x0f;
            msgVals[i] = nib;
            csum += 15 - nib;
        }
        // len2 = 3 nibbles for csum (max 32*15 = 480 < 4096)
        msgVals[32] = (csum >> 8) & 0x0f;
        msgVals[33] = (csum >> 4) & 0x0f;
        msgVals[34] = csum & 0x0f;

        bytes memory tmpPk = new bytes(LEN * N);
        for (uint256 i = 0; i < LEN; ++i) {
            bytes16 x = _wotsChain(
                pkSeed,
                _setChainAddr(wotsAdrs, uint32(i)),
                msgVals[i],
                bytes16(layerSig[i * 16:(i + 1) * 16])
            );
            assembly ("memory-safe") {
                let p := add(add(tmpPk, 32), mul(i, 16))
                mstore(
                    p,
                    or(
                        and(x, 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000),
                        and(mload(p), 0xffffffffffffffffffffffffffffffff)
                    )
                )
            }
        }

        uint256 wotsPkAdrs = _setTypeAndClear(wotsAdrs, ADRS_WOTS_PK);
        wotsPkAdrs = _setKeyPairAddr(wotsPkAdrs, idxLeaf);
        bytes16 node = _hashT(pkSeed, wotsPkAdrs, tmpPk);

        uint256 treeAdrs = _setTypeAndClear(wotsAdrs, ADRS_TREE);
        uint256 authOff = LEN * N;
        uint32 tIdx = idxLeaf;
        for (uint256 k = 0; k < HP; ++k) {
            treeAdrs = _setTreeHeight(treeAdrs, uint32(k + 1));
            bytes calldata auth = layerSig[authOff + k * 16:authOff + (k + 1) * 16];
            if (((idxLeaf >> k) & 1) == 0) {
                tIdx = tIdx / 2;
                treeAdrs = _setTreeIndex(treeAdrs, tIdx);
                node = _hashH(pkSeed, treeAdrs, abi.encodePacked(node, auth));
            } else {
                tIdx = (tIdx - 1) / 2;
                treeAdrs = _setTreeIndex(treeAdrs, tIdx);
                node = _hashH(pkSeed, treeAdrs, abi.encodePacked(auth, node));
            }
        }
        return node;
    }

    function _wotsChain(bytes16 pkSeed, uint256 wotsAdrs, uint256 start, bytes16 x)
        internal
        view
        returns (bytes16)
    {
        for (uint256 s = start; s < 15; ++s) {
            wotsAdrs = _setHashAddr(wotsAdrs, uint32(s));
            x = _hashF_b16(pkSeed, wotsAdrs, x);
        }
        return x;
    }

    function _extract12Bits(bytes32 d, uint256 index) internal pure returns (uint256) {
        uint256 bitOff = index * 12;
        uint256 shift = 256 - bitOff - 12;
        return (uint256(d) >> shift) & 0xfff;
    }

    // 22-byte compressed ADRS_c:
    // byte 0 = layer[3] (adrs byte 3 -> shift 224)
    // bytes 1..8 = tree[8..15] (adrs bytes 8..15 -> shift 128)
    // byte 9 = type (adrs byte 19 -> shift 96)
    // bytes 10..21 = adrs bytes 20..31 (low 96 bits)
    function _compressAdrs(uint256 adrs) internal pure returns (bytes22) {
        uint256 layer = (adrs >> 224) & 0xff;
        uint256 tree = (adrs >> 128) & 0xffffffffffffffff;
        uint256 typ = (adrs >> 96) & 0xff;
        uint256 tail = adrs & 0xffffffffffffffffffffffff;
        uint256 packed = (layer << 168) | (tree << 104) | (typ << 96) | tail;
        return bytes22(uint176(packed));
    }

    function _hashF(bytes16 pkSeed, uint256 adrs, bytes calldata m1) internal view returns (bytes16) {
        bytes22 ac = _compressAdrs(adrs);
        bytes32 digest = _sha256Fixed86(pkSeed, ac, bytes16(m1));
        return bytes16(digest);
    }

    function _hashF_b16(bytes16 pkSeed, uint256 adrs, bytes16 m1) internal view returns (bytes16) {
        bytes22 ac = _compressAdrs(adrs);
        bytes32 digest = _sha256Fixed86(pkSeed, ac, m1);
        return bytes16(digest);
    }

    function _hashH(bytes16 pkSeed, uint256 adrs, bytes memory m2) internal view returns (bytes16) {
        bytes22 ac = _compressAdrs(adrs);
        bytes32 digest = _sha256(abi.encodePacked(pkSeed, bytes32(0), bytes16(0), ac, m2));
        return bytes16(digest);
    }

    function _hashT(bytes16 pkSeed, uint256 adrs, bytes memory ml) internal view returns (bytes16) {
        bytes22 ac = _compressAdrs(adrs);
        bytes32 digest = _sha256(abi.encodePacked(pkSeed, bytes32(0), bytes16(0), ac, ml));
        return bytes16(digest);
    }

    /// @dev Zero-allocation Yul SHA-256 precompile call for 16(pkSeed)+48(zeros)+22(adrs_c)+16(m1) = 102 bytes.
    function _sha256Fixed86(bytes16 pkSeed, bytes22 ac, bytes16 m1) internal view returns (bytes32 out) {
        bool ok;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, pkSeed)
            mstore(add(ptr, 16), 0)
            mstore(add(ptr, 48), 0)
            mstore(add(ptr, 64), ac)
            mstore(add(ptr, 86), m1)
            ok := staticcall(gas(), 0x02, ptr, 102, ptr, 32)
            out := mload(ptr)
        }
        if (!ok) revert();
    }

    function _sha256(bytes memory data) internal view returns (bytes32 out) {
        bool ok;
        assembly ("memory-safe") {
            ok := staticcall(gas(), 0x02, add(data, 32), mload(data), 0x00, 32)
            out := mload(0x00)
        }
        if (!ok) revert();
    }

    function _setLayerAddr(uint256 adrs, uint32 layer) internal pure returns (uint256) {
        return (adrs & ~(uint256(0xffffffff) << 224)) | (uint256(layer) << 224);
    }

    function _setTreeAddr(uint256 adrs, uint64 tree) internal pure returns (uint256) {
        // bytes 4..15 (12 bytes at bits 128..223); tree is 64-bit in bytes 8..15
        return (adrs & ~(uint256(0xffffffffffffffffffffffff) << 128)) | (uint256(tree) << 128);
    }

    function _setTypeAndClear(uint256 adrs, uint8 typ) internal pure returns (uint256) {
        uint256 mask = uint256(0xffffffffffffffffffffffffffffffff) << 128;
        return (adrs & mask) | (uint256(typ) << 96);
    }

    function _setKeyPairAddr(uint256 adrs, uint32 kp) internal pure returns (uint256) {
        return (adrs & ~(uint256(0xffffffff) << 64)) | (uint256(kp) << 64);
    }

    function _setChainAddr(uint256 adrs, uint32 c) internal pure returns (uint256) {
        return (adrs & ~(uint256(0xffffffff) << 32)) | (uint256(c) << 32);
    }

    function _setHashAddr(uint256 adrs, uint32 h) internal pure returns (uint256) {
        return (adrs & ~uint256(0xffffffff)) | uint256(h);
    }

    function _setTreeHeight(uint256 adrs, uint32 h) internal pure returns (uint256) {
        return _setChainAddr(adrs, h);
    }

    function _setTreeIndex(uint256 adrs, uint32 idx) internal pure returns (uint256) {
        return _setHashAddr(adrs, idx);
    }

    function _getTreeIndex(uint256 adrs) internal pure returns (uint32) {
        return uint32(adrs & 0xffffffff);
    }
}
