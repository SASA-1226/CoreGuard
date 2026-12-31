// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * CoreGuardRangeVerifier — on-chain verifier for the SIGMA_PSL_MODP14 range
 * proof used on the CoreGuard EVM / Core DAO path.
 *
 * SCOPE
 *   Verifies the cryptographic range part of a CG-ZK/1 PSL proof:
 *     - three 64-bit Cramer-Damgård-Schoenmakers OR proofs over RFC 3526
 *       MODP-14 Pedersen commitments (spendAmount, limitValue, difference);
 *     - the commitment relation limitCommitment / spendCommitment ==
 *       commitmentDifference (checked as difference * spend == limit);
 *     - the Fiat-Shamir master challenge recomputed from the statement digest
 *       and every first-round message, plus the per-range and per-bit
 *       challenges derived from it (exactly the off-chain transcript);
 *     - the product of each range's bit commitments equals its target
 *       commitment.
 *
 * INPUT FORMAT (bytes, exactly 295744 bytes)
 *   [0..31]       statementDigest      sha256 digest bytes (without "sha256:")
 *   [32..63]      challenge            master challenge (32-byte big-endian)
 *   [64..319]     spendCommitment      2048-bit big-endian
 *   [320..575]    limitCommitment      2048-bit big-endian
 *   [576..831]    commitmentDifference 2048-bit big-endian
 *   [832..]       3 ranges x 64 bits x 6 fields (c, r0, r1, e0, z0, z1),
 *                 each field 256 bytes big-endian.
 *   Range order: spendAmount, limitValue, difference.
 *
 * BOUNDARY
 *   - The contract verifies only the range/order part. The off-chain PSL proof
 *     carries in-circuit algebraic policy/receipt document-commitment opening
 *     proofs; this Solidity verifier does not check those openings, so the
 *     caller must pin statementDigest to the authorized policy/receipt/domain
 *     context (the off-chain proof layer, or a future on-chain binder). This
 *     verifier binds the range proof to that statement digest and to the
 *     supplied commitments.
 *   - Protocol status stays RESEARCH; this is self-reviewed only, not an
 *     independent audit. A valid range proof is not a legal, tax or safety
 *     opinion. VERIFIED != SAFE.
 *   - Arithmetic uses the EVM modexp precompile for exponentiation and the
 *     identity 2ab = (a+b)^2 - a^2 - b^2 mod p for multiplication. It is an
 *     exact implementation of the off-chain verifier, not a new proof system.
 *   - Proof size and verifier gas exceed the pre-registered 4 KiB / 300k gas
 *     thresholds. Measurements are published, not hidden.
 */
contract CoreGuardRangeVerifier {
    uint256 internal constant RANGE_BITS = 64;
    uint256 internal constant RANGE_COUNT = 3;
    uint256 internal constant HEADER_BYTES = 832;
    uint256 internal constant BIT_BYTES = 6 * 256;
    uint256 internal constant RANGE_BYTES = RANGE_BITS * BIT_BYTES;
    uint256 internal constant TOTAL_BYTES = HEADER_BYTES + RANGE_COUNT * RANGE_BYTES;
    uint256 internal constant TOTAL_TRANSCRIPT_BYTES = 298873;

    bytes internal constant HEX = "0123456789abcdef";
    string internal constant RANGE_SPEND = "spendAmount";
    string internal constant RANGE_LIMIT = "limitValue";
    string internal constant RANGE_DIFFERENCE = "difference";

    string internal constant PREFIX_HEAD = "CoreGuard/CG-ZK-1/SIGMA-PSL/challenge/v1|RFC3526-2048-MODP-14|";
    string internal constant PREFIX_TAIL = "|cgzk1-sigma-psl/0.2|cgzk1/psl-policy/modp14/0.3.0|sha256:";

    struct Big {
        uint256[8] w;
    }

    struct Env {
        Big p;
        Big q;
        Big h;
    }

    struct BitData {
        Big c;
        Big r0;
        Big r1;
        Big e0;
        Big z0;
        Big z1;
    }

    struct Ctx {
        Env env;
        Big spend;
        Big limit;
        Big difference;
        bytes32 challenge;
    }

    /* ------------------------------------------------------------ constants */

    function _one() internal pure returns (Big memory r) {
        r.w[7] = 1;
    }

    function _two() internal pure returns (Big memory r) {
        r.w[7] = 2;
    }

    function _g() internal pure returns (Big memory r) {
        r.w[7] = 4;
    }

    function _p() internal pure returns (Big memory r) {
        r.w[0] = uint256(0xffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74);
        r.w[1] = uint256(0x020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f1437);
        r.w[2] = uint256(0x4fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed);
        r.w[3] = uint256(0xee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf05);
        r.w[4] = uint256(0x98da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb);
        r.w[5] = uint256(0x9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3b);
        r.w[6] = uint256(0xe39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf695581718);
        r.w[7] = uint256(0x3995497cea956ae515d2261898fa051015728e5a8aacaa68ffffffffffffffff);
    }

    function _q() internal pure returns (Big memory r) {
        r.w[0] = uint256(0x7fffffffffffffffe487ed5110b4611a62633145c06e0e68948127044533e63a);
        r.w[1] = uint256(0x0105df531d89cd9128a5043cc71a026ef7ca8cd9e69d218d98158536f92f8a1b);
        r.w[2] = uint256(0xa7f09ab6b6a8e122f242dabb312f3f637a262174d31bf6b585ffae5b7a035bf6);
        r.w[3] = uint256(0xf71c35fdad44cfd2d74f9208be258ff324943328f6722d9ee1003e5c50b1df82);
        r.w[4] = uint256(0xcc6d241b0e2ae9cd348b1fd47e9267afc1b2ae91ee51d6cb0e3179ab1042a95d);
        r.w[5] = uint256(0xcf6a9483b84b4b36b3861aa7255e4c0278ba3604650c10be19482f23171b671d);
        r.w[6] = uint256(0xf1cf3b960c074301cd93c1d17603d147dae2aef837a62964ef15e5fb4aac0b8c);
        r.w[7] = uint256(0x1ccaa4be754ab5728ae9130c4c7d02880ab9472d455655347fffffffffffffff);
    }

    function _h() internal pure returns (Big memory r) {
        r.w[0] = uint256(0x0);
        r.w[1] = uint256(0x0);
        r.w[2] = uint256(0x0);
        r.w[3] = uint256(0x0);
        r.w[4] = uint256(0x975a9cf23e610cba77325900cec112b94c2fb77d9244c5a690a9bdcdd1735d04);
        r.w[5] = uint256(0xb7f8ddeac319fead91cfa3a875b580405c521b51c05534d30e2a6fb85a225130);
        r.w[6] = uint256(0x788293cc8656673fabd6a7fbf98710da7f8e2c0ffe7516f0e6ed3e34cbef0d30);
        r.w[7] = uint256(0x40797b6fed4ca29ba6ba819ea232e74893e4b65ada85e7ddd072ee1eed3633e9);
    }

    function _gInv() internal pure returns (Big memory r) {
        r.w[0] = uint256(0x3ffffffffffffffff243f6a8885a308d313198a2e03707344a4093822299f31d);
        r.w[1] = uint256(0x0082efa98ec4e6c89452821e638d01377be5466cf34e90c6cc0ac29b7c97c50d);
        r.w[2] = uint256(0xd3f84d5b5b54709179216d5d98979fb1bd1310ba698dfb5ac2ffd72dbd01adfb);
        r.w[3] = uint256(0x7b8e1afed6a267e96ba7c9045f12c7f9924a19947b3916cf70801f2e2858efc1);
        r.w[4] = uint256(0x6636920d871574e69a458fea3f4933d7e0d95748f728eb658718bcd5882154ae);
        r.w[5] = uint256(0xe7b54a41dc25a59b59c30d5392af26013c5d1b023286085f0ca417918b8db38e);
        r.w[6] = uint256(0xf8e79dcb0603a180e6c9e0e8bb01e8a3ed71577c1bd314b2778af2fda55605c6);
        r.w[7] = uint256(0x0e65525f3aa55ab945748986263e8144055ca396a2ab2a9a4000000000000000);
    }

    function _env() internal pure returns (Env memory env) {
        env.p = _p();
        env.q = _q();
        env.h = _h();
    }

    /* -------------------------------------------------------- bigint basics */

    function _isZero(Big memory a) internal pure returns (bool) {
        for (uint256 i = 0; i < 8; i++) {
            if (a.w[i] != 0) return false;
        }
        return true;
    }

    function _eq(Big memory a, Big memory b) internal pure returns (bool) {
        for (uint256 i = 0; i < 8; i++) {
            if (a.w[i] != b.w[i]) return false;
        }
        return true;
    }

    function _lt(Big memory a, Big memory b) internal pure returns (bool) {
        for (uint256 i = 0; i < 8; i++) {
            if (a.w[i] != b.w[i]) return a.w[i] < b.w[i];
        }
        return false;
    }

    function _addRaw(Big memory a, Big memory b) internal pure returns (Big memory r, uint256 carry) {
        carry = 0;
        for (uint256 k = 0; k < 8; k++) {
            uint256 idx = 7 - k;
            uint256 x = a.w[idx];
            uint256 y = b.w[idx];
            uint256 s;
            uint256 c1;
            assembly {
                s := add(x, y)
                c1 := lt(s, x)
            }
            uint256 s2;
            uint256 c2;
            assembly {
                s2 := add(s, carry)
                c2 := or(c1, lt(s2, s))
            }
            r.w[idx] = s2;
            carry = c2;
        }
    }

    function _sub(Big memory a, Big memory b) internal pure returns (Big memory r) {
        uint256 borrow = 0;
        for (uint256 k = 0; k < 8; k++) {
            uint256 idx = 7 - k;
            uint256 x = a.w[idx];
            uint256 y = b.w[idx];
            uint256 d;
            uint256 b1;
            assembly {
                d := sub(x, y)
                b1 := lt(x, y)
            }
            uint256 d2;
            uint256 b2;
            assembly {
                d2 := sub(d, borrow)
                b2 := lt(d, borrow)
            }
            r.w[idx] = d2;
            borrow = b1 | b2;
        }
    }

    function _addMod(Big memory a, Big memory b, Big memory mod) internal pure returns (Big memory) {
        Big memory remaining = _sub(mod, b);
        if (!_lt(a, remaining)) return _sub(a, remaining);
        (Big memory s, ) = _addRaw(a, b);
        return s;
    }

    function _subMod(Big memory a, Big memory b, Big memory mod) internal pure returns (Big memory) {
        if (!_lt(a, b)) return _sub(a, b);
        return _sub(mod, _sub(b, a));
    }

    function _halfModP(Big memory x) internal pure returns (Big memory r) {
        if ((x.w[7] & 1) == 1) {
            Big memory sum;
            uint256 topCarry;
            (sum, topCarry) = _addRaw(x, _p());
            for (uint256 i = 0; i < 8; i++) {
                uint256 v = sum.w[i];
                r.w[i] = (topCarry << 255) | (v >> 1);
                topCarry = v & 1;
            }
            return r;
        }
        uint256 carry = 0;
        for (uint256 i = 0; i < 8; i++) {
            uint256 v = x.w[i];
            r.w[i] = (carry << 255) | (v >> 1);
            carry = v & 1;
        }
    }

    function _fromUint(uint256 x) internal pure returns (Big memory r) {
        r.w[7] = x;
    }

    function _isField(Big memory x, Big memory p) internal pure returns (bool) {
        return !_isZero(x) && _lt(x, p);
    }

    function _isScalar(Big memory x, Big memory q) internal pure returns (bool) {
        return _lt(x, q);
    }

    /* ------------------------------------------------------------- precompile */

    function _expByteLength(Big memory e) internal pure returns (uint256 len) {
        for (uint256 i = 0; i < 8; i++) {
            uint256 x = e.w[i];
            if (x != 0) {
                uint256 n = 0;
                while (x != 0) {
                    x >>= 8;
                    n++;
                }
                return (7 - i) * 32 + n;
            }
        }
        return 0;
    }

    function _modexp(Big memory base, Big memory exponent, Big memory modulus) internal view returns (Big memory r) {
        if (_isZero(exponent)) return _one();
        uint256 expLen = _expByteLength(exponent);
        uint256 dataLen = 96 + 256 + expLen + 256;
        bytes memory input = new bytes(dataLen);
        assembly {
            mstore(add(input, 32), 256)
            mstore(add(input, 64), expLen)
            mstore(add(input, 96), 256)
        }
        for (uint256 i = 0; i < 8; i++) {
            uint256 word = base.w[i];
            assembly {
                mstore(add(add(input, 32), add(96, mul(i, 32))), word)
            }
        }
        bytes memory tmp = new bytes(320);
        for (uint256 i = 0; i < 8; i++) {
            uint256 word = exponent.w[i];
            assembly {
                mstore(add(add(tmp, 32), mul(i, 32)), word)
            }
        }
        assembly {
            let src := add(add(tmp, 32), sub(256, expLen))
            for { let i := 0 } lt(i, expLen) { i := add(i, 1) } {
                mstore8(add(add(input, 32), add(352, i)), byte(0, mload(add(src, i))))
            }
        }
        for (uint256 i = 0; i < 8; i++) {
            uint256 word = modulus.w[i];
            assembly {
                mstore(add(add(input, 32), add(add(352, expLen), mul(i, 32))), word)
            }
        }
        bytes memory out = new bytes(256);
        bool ok;
        assembly {
            ok := staticcall(gas(), 5, add(input, 32), dataLen, add(out, 32), 256)
        }
        require(ok, "MODEXP_FAIL");
        for (uint256 i = 0; i < 8; i++) {
            uint256 word;
            assembly {
                word := mload(add(out, add(32, mul(i, 32))))
            }
            r.w[i] = word;
        }
    }

    function _squareModP(Big memory a) internal view returns (Big memory) {
        return _modexp(a, _two(), _p());
    }

    /// @dev a*b mod p via 2ab = (a+b)^2 - a^2 - b^2 mod p (p is odd).
    function _mulModP(Big memory a, Big memory b) internal view returns (Big memory) {
        Big memory p = _p();
        Big memory sum = _addMod(a, b, p);
        Big memory s2 = _squareModP(sum);
        Big memory a2 = _squareModP(a);
        Big memory b2 = _squareModP(b);
        Big memory t = _subMod(s2, a2, p);
        Big memory t2 = _subMod(t, b2, p);
        return _halfModP(t2);
    }

    function _sha256(bytes memory data) internal view returns (bytes32 h) {
        bytes32[1] memory out;
        bool ok;
        assembly {
            ok := staticcall(gas(), 2, add(data, 32), mload(data), out, 32)
        }
        require(ok, "SHA256_FAIL");
        h = out[0];
    }

    /* --------------------------------------------------------- proof parsing */

    function _readBig(bytes calldata data, uint256 offset) internal pure returns (Big memory b) {
        for (uint256 i = 0; i < 8; i++) {
            uint256 word;
            assembly {
                word := calldataload(add(add(data.offset, offset), mul(i, 32)))
            }
            b.w[i] = word;
        }
    }

    function _readBytes32(bytes calldata data, uint256 offset) internal pure returns (bytes32 h) {
        assembly {
            h := calldataload(add(data.offset, offset))
        }
    }

    /* ------------------------------------------------------ hex / transcript */

    function _toString(uint256 value) internal pure returns (bytes memory) {
        if (value == 0) return bytes("0");
        uint256 temp = value;
        uint256 digits = 0;
        while (temp != 0) {
            digits++;
            temp /= 10;
        }
        bytes memory out = new bytes(digits);
        while (value != 0) {
            digits--;
            out[digits] = bytes1(uint8(48 + (value % 10)));
            value /= 10;
        }
        return out;
    }

    function _writeAscii(bytes memory buf, uint256 pos, bytes memory s) internal pure returns (uint256) {
        for (uint256 i = 0; i < s.length; i++) {
            buf[pos] = s[i];
            pos++;
        }
        return pos;
    }

    function _writeHexBytes32(bytes memory buf, uint256 pos, bytes32 h) internal pure returns (uint256) {
        uint256 x = uint256(h);
        for (uint256 i = 0; i < 32; i++) {
            uint8 b = uint8(x >> (248 - 8 * i));
            buf[pos] = HEX[b >> 4];
            buf[pos + 1] = HEX[b & 0x0f];
            pos += 2;
        }
        return pos;
    }

    function _writeHexBig(bytes memory buf, uint256 pos, Big memory value) internal pure returns (uint256) {
        for (uint256 limb = 0; limb < 8; limb++) {
            uint256 w = value.w[limb];
            for (uint256 j = 0; j < 32; j++) {
                uint8 b = uint8(w >> (248 - 8 * j));
                buf[pos] = HEX[b >> 4];
                buf[pos + 1] = HEX[b & 0x0f];
                pos += 2;
            }
        }
        return pos;
    }

    function _hex512Uint(uint256 value) internal pure returns (bytes memory out) {
        out = new bytes(512);
        for (uint256 i = 0; i < 448; i++) out[i] = bytes1(uint8(48));
        _writeHexBytes32(out, 448, bytes32(value));
    }

    function _rangeName(uint256 rangeIndex) internal pure returns (string memory) {
        if (rangeIndex == 0) return RANGE_SPEND;
        if (rangeIndex == 1) return RANGE_LIMIT;
        return RANGE_DIFFERENCE;
    }

    function _writePrefix(bytes memory out) internal pure returns (uint256 pos) {
        pos = _writeAscii(out, 0, bytes(PREFIX_HEAD));
        pos = _writeHexBig(out, pos, _g());
        out[pos] = "|";
        pos++;
        pos = _writeHexBig(out, pos, _h());
        return _writeAscii(out, pos, bytes(PREFIX_TAIL));
    }

    function _buildTranscript(bytes32 statementDigest, bytes calldata proof) internal pure returns (bytes memory) {
        bytes memory out = new bytes(TOTAL_TRANSCRIPT_BYTES);
        uint256 pos = _writePrefix(out);
        pos = _writeHexBytes32(out, pos, statementDigest);
        for (uint256 r = 0; r < RANGE_COUNT; r++) {
            string memory name = _rangeName(r);
            bytes memory token = bytes.concat("|", bytes(name), "|");
            uint256 rangeOffset = HEADER_BYTES + r * RANGE_BYTES;
            for (uint256 i = 0; i < RANGE_BITS; i++) {
                uint256 bitOffset = rangeOffset + i * BIT_BYTES;
                pos = _writeAscii(out, pos, token);
                pos = _writeHexBig(out, pos, _readBig(proof, bitOffset));
                out[pos] = "|";
                pos++;
                pos = _writeHexBig(out, pos, _readBig(proof, bitOffset + 256));
                out[pos] = "|";
                pos++;
                pos = _writeHexBig(out, pos, _readBig(proof, bitOffset + 512));
            }
        }
        require(pos == TOTAL_TRANSCRIPT_BYTES, "TRANSCRIPT_LEN");
        return out;
    }

    /* ----------------------------------------------------------- bit checks */

    function _readBit(bytes calldata proof, uint256 bitOffset, Env memory env) internal pure returns (BitData memory b) {
        b.c = _readBig(proof, bitOffset);
        b.r0 = _readBig(proof, bitOffset + 256);
        b.r1 = _readBig(proof, bitOffset + 512);
        b.e0 = _readBig(proof, bitOffset + 768);
        b.z0 = _readBig(proof, bitOffset + 1024);
        b.z1 = _readBig(proof, bitOffset + 1280);
        require(
            _isField(b.c, env.p) && _isField(b.r0, env.p) && _isField(b.r1, env.p),
            "FIELD_INVALID"
        );
        require(_isScalar(b.e0, env.q) && _isScalar(b.z0, env.q) && _isScalar(b.z1, env.q), "SCALAR_INVALID");
    }

    function _checkBranch0(BitData memory b, Env memory env) internal view returns (bool) {
        Big memory lhs = _modexp(env.h, b.z0, env.p);
        Big memory cE0 = _modexp(b.c, b.e0, env.p);
        Big memory rhs = _mulModP(b.r0, cE0);
        return _eq(lhs, rhs);
    }

    function _checkBranch1(BitData memory b, Env memory env, uint256 e, Big memory invBase) internal view returns (bool) {
        Big memory e1 = _subMod(_fromUint(e), b.e0, env.q);
        Big memory cDivG = _mulModP(b.c, invBase);
        Big memory cdE1 = _modexp(cDivG, e1, env.p);
        Big memory rhs = _mulModP(b.r1, cdE1);
        Big memory lhs = _modexp(env.h, b.z1, env.p);
        return _eq(lhs, rhs);
    }

    /* ---------------------------------------------------------------- verify */

    function _verifyBit(
        bytes calldata proof,
        uint256 bitOffset,
        Env memory env,
        bytes memory eRangeHex,
        uint256 index,
        Big memory invBase
    ) internal view returns (bool ok, Big memory c) {
        BitData memory b = _readBit(proof, bitOffset, env);
        uint256 e = uint256(
            _sha256(bytes.concat(eRangeHex, bytes("|bit|"), bytes(_toString(index))))
        );
        if (!_checkBranch0(b, env)) return (false, b.c);
        if (!_checkBranch1(b, env, e, invBase)) return (false, b.c);
        return (true, b.c);
    }

    function _verifyRange(
        bytes calldata proof,
        Ctx memory ctx,
        uint256 rangeIndex,
        bytes memory masterHex
    ) internal view returns (bool ok, string memory code) {
        bytes32 eRange = _sha256(
            bytes.concat(masterHex, bytes("|range|"), bytes(_rangeName(rangeIndex)))
        );
        bytes memory eRangeHex = _hex512Uint(uint256(eRange));
        Big memory product = _one();
        Big memory invBase = _gInv();
        uint256 rangeOffset = HEADER_BYTES + rangeIndex * RANGE_BYTES;
        for (uint256 i = 0; i < RANGE_BITS; i++) {
            (bool bitOk, Big memory c) = _verifyBit(
                proof,
                rangeOffset + i * BIT_BYTES,
                ctx.env,
                eRangeHex,
                i,
                invBase
            );
            if (!bitOk) return (false, "BIT_PROOF_INVALID");
            product = _mulModP(product, c);
            invBase = _squareModP(invBase);
        }
        Big memory target = ctx.difference;
        if (rangeIndex == 0) target = ctx.spend;
        else if (rangeIndex == 1) target = ctx.limit;
        if (!_eq(product, target)) return (false, "RANGE_PRODUCT_MISMATCH");
        return (true, "");
    }

    function _verifyRanges(
        bytes calldata proof,
        Ctx memory ctx
    ) internal view returns (bool ok, string memory code) {
        bytes memory masterHex = _hex512Uint(uint256(ctx.challenge));
        for (uint256 r = 0; r < RANGE_COUNT; r++) {
            (bool rangeOk, string memory rangeCode) = _verifyRange(proof, ctx, r, masterHex);
            if (!rangeOk) return (false, rangeCode);
        }
        return (true, "");
    }

    function _precheck(
        bytes calldata proof,
        Ctx memory ctx
    ) internal view returns (bool ok, string memory code) {
        if (
            !_isField(ctx.spend, ctx.env.p) ||
            !_isField(ctx.limit, ctx.env.p) ||
            !_isField(ctx.difference, ctx.env.p)
        ) return (false, "COMMITMENT_MALFORMED");
        if (_sha256(_buildTranscript(_readBytes32(proof, 0), proof)) != ctx.challenge) {
            return (false, "CHALLENGE_MISMATCH");
        }
        if (!_eq(_mulModP(ctx.difference, ctx.spend), ctx.limit)) {
            return (false, "COMMITMENTS_INCONSISTENT");
        }
        return (true, "");
    }

    function verifyRangeProof(bytes calldata proof)
        external
        view
        returns (bool valid, string memory code)
    {
        if (proof.length != TOTAL_BYTES) return (false, "PROOF_MALFORMED");
        Ctx memory ctx = Ctx({
            env: _env(),
            spend: _readBig(proof, 64),
            limit: _readBig(proof, 320),
            difference: _readBig(proof, 576),
            challenge: _readBytes32(proof, 32)
        });
        (bool precheckOk, string memory precheckCode) = _precheck(proof, ctx);
        if (!precheckOk) return (false, precheckCode);
        (bool rangesOk, string memory rangesCode) = _verifyRanges(proof, ctx);
        if (!rangesOk) return (false, rangesCode);
        return (true, "PROOF_VALID");
    }
}
