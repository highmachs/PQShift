// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.39;

/// @title FrameMLDSAVerifier
/// @notice M9 Stretch #2: builds and deploys a self-contained reverting EIP-8141 proof-frame ML-DSA verifier
/// with the verified eth-act/ml-dsa-fv engine inlined (zero external CALL/STATICCALL, reverts on 0 or short calldata).
library FrameMLDSAVerifier {
    error EnginePatternNotFound();
    error CreateFailed();

    /// @notice Patches `optRuntime` (`MlDsaOpt/{44,65,87}/opt.hex`) in-place without shifting any jump PCs:
    ///   - First `60205ff3` (final_hash RETURN) -> `61 <trailer_pc> 56` (JUMP to trailer checking M[0]==1)
    ///   - Second `60205ff3` (short calldata RETURN 0) -> `60205ffd` (REVERT)
    function buildRevertingInlinedBytecode(bytes memory optRuntime)
        internal
        pure
        returns (bytes memory out)
    {
        uint256 n = optRuntime.length;
        uint256 firstOff = type(uint256).max;
        uint256 secondOff = type(uint256).max;

        for (uint256 i = 0; i + 4 <= n; ++i) {
            if (
                optRuntime[i] == 0x60
                    && optRuntime[i + 1] == 0x20
                    && optRuntime[i + 2] == 0x5f
                    && optRuntime[i + 3] == 0xf3
            ) {
                if (firstOff == type(uint256).max) {
                    firstOff = i;
                } else if (secondOff == type(uint256).max) {
                    secondOff = i;
                    break;
                }
            }
        }
        if (firstOff == type(uint256).max || secondOff == type(uint256).max) {
            revert EnginePatternNotFound();
        }

        // Trailer at PC = n (14 bytes):
        //   n+0:  5b       JUMPDEST
        //   n+1:  5f       PUSH0
        //   n+2:  51       MLOAD
        //   n+3:  15       ISZERO
        //   n+4:  61 rr ss PUSH2 (n+11)
        //   n+7:  57       JUMPI
        //   n+8:  60 20    PUSH1 32
        //   n+10: 5f       PUSH0
        //   n+11: f3       RETURN
        // Wait: revert JUMPDEST is at n+12! Let's lay out exactly:
        //   n+0:  5b (JUMPDEST)
        //   n+1:  5f (PUSH0)
        //   n+2:  51 (MLOAD)
        //   n+3:  15 (ISZERO)
        //   n+4:  61 <n+12> (PUSH2 revPc)
        //   n+7:  57 (JUMPI)
        //   n+8:  60 20 (PUSH1 32)
        //   n+10: 5f (PUSH0)
        //   n+11: f3 (RETURN)
        //   n+12: 5b (JUMPDEST)
        //   n+13: 60 20 (PUSH1 32)
        //   n+15: 5f (PUSH0)
        //   n+16: fd (REVERT)
        uint16 trailerPc = uint16(n);
        uint16 revPc = uint16(n + 12);

        out = new bytes(n + 17);
        for (uint256 i = 0; i < n; ++i) {
            out[i] = optRuntime[i];
        }
        // Patch first RETURN -> PUSH2 trailerPc; JUMP
        out[firstOff] = 0x61;
        out[firstOff + 1] = bytes1(uint8(trailerPc >> 8));
        out[firstOff + 2] = bytes1(uint8(trailerPc));
        out[firstOff + 3] = 0x56;

        // Patch second (short calldata) RETURN -> REVERT
        out[secondOff + 3] = 0xfd;

        // Append trailer
        out[n] = 0x5b;
        out[n + 1] = 0x5f;
        out[n + 2] = 0x51;
        out[n + 3] = 0x15;
        out[n + 4] = 0x61;
        out[n + 5] = bytes1(uint8(revPc >> 8));
        out[n + 6] = bytes1(uint8(revPc));
        out[n + 7] = 0x57;
        out[n + 8] = 0x60;
        out[n + 9] = 0x20;
        out[n + 10] = 0x5f;
        out[n + 11] = 0xf3;
        out[n + 12] = 0x5b;
        out[n + 13] = 0x60;
        out[n + 14] = 0x20;
        out[n + 15] = 0x5f;
        out[n + 16] = 0xfd;
    }

    function deployRevertingInlined(bytes memory optRuntime) internal returns (address deployed) {
        bytes memory rt = buildRevertingInlinedBytecode(optRuntime);
        uint256 len = rt.length;
        bytes memory init = abi.encodePacked(
            hex"63", uint32(len), hex"80600e6000396000f3", rt
        );
        assembly {
            deployed := create(0, add(init, 32), mload(init))
        }
        if (deployed == address(0)) revert CreateFailed();
    }
}
