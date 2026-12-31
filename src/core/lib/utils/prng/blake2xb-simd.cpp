//==================================================================================
// BSD 2-Clause License
//
// Copyright (c) 2014-2026, NJIT, Duality Technologies Inc. and other contributors
//
// All rights reserved.
//
// Author TPOC: contact@openfhe.org
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this
//    list of conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice,
//    this list of conditions and the following disclaimer in the documentation
//    and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
// AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
// DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
// FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
// DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
// SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
// CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
// OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
// OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
//==================================================================================
#include "utils/prng/blake2xb-simd.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "utils/prng/blake2-impl.h"
#include "utils/prng/blake2.h"

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__)) && !defined(_MSC_VER)
    #define OPENFHE_BLAKE2XB_X86
    #include <immintrin.h>
#endif

namespace default_prng {

namespace {

static_assert(sizeof(Blake2xbKey) == sizeof(blake2b_state::h), "a prepared key is a BLAKE2b chaining value");

/**
 * @brief Starts a blake2xb() hash after the key block of a prepared key and absorbs the input
 * @return 0 on success and -1 if the arguments are not valid
 */
int Resume(blake2xb_state* S, size_t outlen, const void* in, size_t inlen, const Blake2xbKey& key) {
    if (nullptr == in || inlen == 0)
        return -1;
    if (blake2xb_init(S, outlen) < 0)
        return -1;
    std::memcpy(S->S->h, key.data(), sizeof(S->S->h));
    S->S->t[0] = BLAKE2B_BLOCKBYTES;
    return blake2xb_update(S, in, inlen);
}

/**
 * @brief blake2xb() with a prepared key, computed by the reference implementation
 */
int Blake2xbReference(void* out, size_t outlen, const void* in, size_t inlen, const Blake2xbKey& key) {
    blake2xb_state S[1];
    int rc{Resume(S, outlen, in, inlen, key)};
    if (rc == 0)
        rc = blake2xb_final(S, out, outlen);
    secure_zero_memory(S, sizeof(S));
    return rc;
}

}  // namespace

#if defined(OPENFHE_BLAKE2XB_X86)
namespace {

constexpr size_t MAX_LANES{8};

constexpr uint64_t blake2b_IV[8] = {0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL,
                                    0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
                                    0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL};

constexpr uint8_t blake2b_sigma[12][16] = {
        {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}, {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
        {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4}, {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
        {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13}, {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
        {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11}, {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
        {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5}, {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
        {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}, {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3}};

// G and ROUND of blake2b-ref.c on vectors that hold one compression per 64-bit lane. ADD, XOR and the rotations
// are defined for the vector type of each implementation.
    #define G(r, i, a, b, c, d)                                 \
        do {                                                    \
            a = ADD(ADD(a, b), m[blake2b_sigma[r][2 * i + 0]]); \
            d = ROT32(XOR(d, a));                               \
            c = ADD(c, d);                                      \
            b = ROT24(XOR(b, c));                               \
            a = ADD(ADD(a, b), m[blake2b_sigma[r][2 * i + 1]]); \
            d = ROT16(XOR(d, a));                               \
            c = ADD(c, d);                                      \
            b = ROT63(XOR(b, c));                               \
        } while (0)

    #define ROUND(r)                           \
        do {                                   \
            G(r, 0, v[0], v[4], v[8], v[12]);  \
            G(r, 1, v[1], v[5], v[9], v[13]);  \
            G(r, 2, v[2], v[6], v[10], v[14]); \
            G(r, 3, v[3], v[7], v[11], v[15]); \
            G(r, 4, v[0], v[5], v[10], v[15]); \
            G(r, 5, v[1], v[6], v[11], v[12]); \
            G(r, 6, v[2], v[7], v[8], v[13]);  \
            G(r, 7, v[3], v[4], v[9], v[14]);  \
        } while (0)

    #define ROUNDS()   \
        do {           \
            ROUND(0);  \
            ROUND(1);  \
            ROUND(2);  \
            ROUND(3);  \
            ROUND(4);  \
            ROUND(5);  \
            ROUND(6);  \
            ROUND(7);  \
            ROUND(8);  \
            ROUND(9);  \
            ROUND(10); \
            ROUND(11); \
        } while (0)

/**
 * @brief Computes consecutive output blocks of the BLAKE2Xb expansion of root, one per 64-bit lane. Each block is
 *        the BLAKE2b hash of root, a single compression whose message words 8-15 are zero, under the parameter
 *        block P with the node offset and the digest length of that block.
 * @param out receives the blocks, BLAKE2B_OUTBYTES bytes each
 * @param root the BLAKE2B_OUTBYTES bytes of the root hash
 * @param P parameter block of the expansion nodes with node_offset and digest_length set to zero
 * @param node offset of the first block
 * @param digest digest length of every block
 */
using ExpandFunction = void (*)(uint8_t* out, const uint8_t* root, const blake2b_param* P, uint32_t node,
                                const uint8_t* digest);

    #define ADD(x, y) _mm256_add_epi64((x), (y))
    #define XOR(x, y) _mm256_xor_si256((x), (y))
    #define ROT32(x)  _mm256_shuffle_epi32((x), _MM_SHUFFLE(2, 3, 0, 1))
    #define ROT24(x)  _mm256_shuffle_epi8((x), r24)
    #if defined(__clang__)
        #define ROT16(x) _mm256_or_si256(_mm256_srli_epi64((x), 16), _mm256_slli_epi64((x), 48))
    #else
        #define ROT16(x) _mm256_shuffle_epi8((x), r16)
    #endif
    #define ROT63(x) _mm256_or_si256(_mm256_srli_epi64((x), 63), _mm256_add_epi64((x), (x)))

/**
 * @brief ExpandFunction for four blocks
 */
__attribute__((target("avx2"))) void ExpandAvx2(uint8_t* out, const uint8_t* root, const blake2b_param* P,
                                                uint32_t node, const uint8_t* digest) {
    const __m256i r24 = _mm256_setr_epi8(3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13, 14, 15, 8, 9, 10, 3, 4, 5, 6, 7, 0, 1, 2,
                                         11, 12, 13, 14, 15, 8, 9, 10);
    #if !defined(__clang__)
    const __m256i r16 = _mm256_setr_epi8(2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12, 13, 14, 15, 8, 9, 2, 3, 4, 5, 6, 7, 0, 1,
                                         10, 11, 12, 13, 14, 15, 8, 9);
    #endif
    const auto* p = reinterpret_cast<const uint8_t*>(P);
    __m256i m[16], h[8], v[16];

    for (size_t i = 0; i < 8; ++i) {
        m[i] = _mm256_set1_epi64x(static_cast<int64_t>(load64(root + 8 * i)));
        m[i + 8] = _mm256_setzero_si256();
        h[i] = _mm256_set1_epi64x(static_cast<int64_t>(blake2b_IV[i] ^ load64(p + 8 * i)));
    }
    // digest_length is byte 0 and node_offset bytes 8-11 of the parameter block
    h[0] = XOR(h[0], _mm256_setr_epi64x(digest[0], digest[1], digest[2], digest[3]));
    h[1] = XOR(h[1], _mm256_setr_epi64x(node, node + 1, node + 2, node + 3));

    for (size_t i = 0; i < 8; ++i) {
        v[i] = h[i];
        v[i + 8] = _mm256_set1_epi64x(static_cast<int64_t>(blake2b_IV[i]));
    }
    // the counter t is the BLAKE2B_OUTBYTES bytes of root, and the finalization flag f[0] is set
    v[12] = XOR(v[12], _mm256_set1_epi64x(BLAKE2B_OUTBYTES));
    v[14] = XOR(v[14], _mm256_set1_epi64x(-1));

    ROUNDS();

    for (size_t i = 0; i < 8; ++i)
        h[i] = XOR(h[i], XOR(v[i], v[i + 8]));

    // h[i] holds word i of the four blocks: transpose so that every block is contiguous
    for (size_t i = 0; i < 8; i += 4) {
        const __m256i t0 = _mm256_unpacklo_epi64(h[i], h[i + 1]);
        const __m256i t1 = _mm256_unpackhi_epi64(h[i], h[i + 1]);
        const __m256i t2 = _mm256_unpacklo_epi64(h[i + 2], h[i + 3]);
        const __m256i t3 = _mm256_unpackhi_epi64(h[i + 2], h[i + 3]);
        uint8_t* dst = out + 8 * i;
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst), _mm256_permute2x128_si256(t0, t2, 0x20));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst + BLAKE2B_OUTBYTES),
                            _mm256_permute2x128_si256(t1, t3, 0x20));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst + 2 * BLAKE2B_OUTBYTES),
                            _mm256_permute2x128_si256(t0, t2, 0x31));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst + 3 * BLAKE2B_OUTBYTES),
                            _mm256_permute2x128_si256(t1, t3, 0x31));
    }
}

    #undef ROT63
    #undef ROT16
    #undef ROT24
    #undef ROT32
    #undef XOR
    #undef ADD

    #define ADD(x, y) _mm512_add_epi64((x), (y))
    #define XOR(x, y) _mm512_xor_si512((x), (y))
    #define ROT32(x)  _mm512_ror_epi64((x), 32)
    #define ROT24(x)  _mm512_ror_epi64((x), 24)
    #define ROT16(x)  _mm512_ror_epi64((x), 16)
    #define ROT63(x)  _mm512_ror_epi64((x), 63)

/**
 * @brief Writes every second block of eight, starting at out. The 128-bit lane j of a, b, c and d holds words
 *        0-1, 2-3, 4-5 and 6-7 of the j-th block written.
 */
__attribute__((target("avx512f"))) void StoreAlternateBlocks(uint8_t* out, __m512i a, __m512i b, __m512i c, __m512i d) {
    const __m512i ab02 = _mm512_shuffle_i64x2(a, b, 0x88);
    const __m512i ab13 = _mm512_shuffle_i64x2(a, b, 0xdd);
    const __m512i cd02 = _mm512_shuffle_i64x2(c, d, 0x88);
    const __m512i cd13 = _mm512_shuffle_i64x2(c, d, 0xdd);
    _mm512_storeu_si512(out, _mm512_shuffle_i64x2(ab02, cd02, 0x88));
    _mm512_storeu_si512(out + 2 * BLAKE2B_OUTBYTES, _mm512_shuffle_i64x2(ab13, cd13, 0x88));
    _mm512_storeu_si512(out + 4 * BLAKE2B_OUTBYTES, _mm512_shuffle_i64x2(ab02, cd02, 0xdd));
    _mm512_storeu_si512(out + 6 * BLAKE2B_OUTBYTES, _mm512_shuffle_i64x2(ab13, cd13, 0xdd));
}

/**
 * @brief ExpandFunction for eight blocks
 */
__attribute__((target("avx512f"))) void ExpandAvx512(uint8_t* out, const uint8_t* root, const blake2b_param* P,
                                                     uint32_t node, const uint8_t* digest) {
    const auto* p = reinterpret_cast<const uint8_t*>(P);
    __m512i m[16], h[8], v[16];

    for (size_t i = 0; i < 8; ++i) {
        m[i] = _mm512_set1_epi64(static_cast<int64_t>(load64(root + 8 * i)));
        m[i + 8] = _mm512_setzero_si512();
        h[i] = _mm512_set1_epi64(static_cast<int64_t>(blake2b_IV[i] ^ load64(p + 8 * i)));
    }
    // digest_length is byte 0 and node_offset bytes 8-11 of the parameter block
    h[0] = XOR(h[0], _mm512_setr_epi64(digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6],
                                       digest[7]));
    h[1] = XOR(h[1], _mm512_setr_epi64(node, node + 1, node + 2, node + 3, node + 4, node + 5, node + 6, node + 7));

    for (size_t i = 0; i < 8; ++i) {
        v[i] = h[i];
        v[i + 8] = _mm512_set1_epi64(static_cast<int64_t>(blake2b_IV[i]));
    }
    // the counter t is the BLAKE2B_OUTBYTES bytes of root, and the finalization flag f[0] is set
    v[12] = XOR(v[12], _mm512_set1_epi64(BLAKE2B_OUTBYTES));
    v[14] = XOR(v[14], _mm512_set1_epi64(-1));

    ROUNDS();

    for (size_t i = 0; i < 8; ++i)
        h[i] = XOR(h[i], XOR(v[i], v[i + 8]));

    // h[i] holds word i of the eight blocks: transpose so that every block is contiguous
    StoreAlternateBlocks(out, _mm512_unpacklo_epi64(h[0], h[1]), _mm512_unpacklo_epi64(h[2], h[3]),
                         _mm512_unpacklo_epi64(h[4], h[5]), _mm512_unpacklo_epi64(h[6], h[7]));
    StoreAlternateBlocks(out + BLAKE2B_OUTBYTES, _mm512_unpackhi_epi64(h[0], h[1]), _mm512_unpackhi_epi64(h[2], h[3]),
                         _mm512_unpackhi_epi64(h[4], h[5]), _mm512_unpackhi_epi64(h[6], h[7]));
}

    #undef ROT63
    #undef ROT16
    #undef ROT24
    #undef ROT32
    #undef XOR
    #undef ADD
    #undef ROUNDS
    #undef ROUND
    #undef G

/**
 * @brief blake2xb() with a prepared key and the output blocks computed by an ExpandFunction
 * @param expand the function
 * @param lanes number of blocks expand computes, at most MAX_LANES
 */
int Blake2xbExpand(ExpandFunction expand, size_t lanes, void* out, size_t outlen, const void* in, size_t inlen,
                   const Blake2xbKey& key) {
    if (nullptr == out)
        return -1;

    blake2xb_state S[1];
    uint8_t root[BLAKE2B_OUTBYTES];
    int rc{Resume(S, outlen, in, inlen, key)};
    if (rc == 0)
        rc = blake2b_final(S->S, root, BLAKE2B_OUTBYTES);
    if (rc == 0) {
        // the parameter block blake2xb_final() gives the expansion nodes; expand adds node_offset and digest_length
        blake2b_param P[1];
        std::memcpy(P, S->P, sizeof(blake2b_param));
        P->digest_length = 0;
        P->key_length = 0;
        P->fanout = 0;
        P->depth = 0;
        P->leaf_length = BLAKE2B_OUTBYTES;
        P->node_offset = 0;
        P->node_depth = 0;
        P->inner_length = BLAKE2B_OUTBYTES;

        const size_t stride{lanes * BLAKE2B_OUTBYTES};
        auto* dst = static_cast<uint8_t*>(out);
        uint8_t digest[MAX_LANES];
        std::memset(digest, BLAKE2B_OUTBYTES, sizeof(digest));

        uint32_t node{0};
        for (; outlen >= stride; node += lanes, dst += stride, outlen -= stride)
            expand(dst, root, P, node, digest);

        if (outlen > 0) {
            // the last block may be shorter than BLAKE2B_OUTBYTES; the lanes past it are computed and discarded
            for (size_t j = 0; j < lanes; ++j) {
                const size_t done{j * BLAKE2B_OUTBYTES};
                if (outlen > done && outlen - done < BLAKE2B_OUTBYTES)
                    digest[j] = static_cast<uint8_t>(outlen - done);
            }
            uint8_t tail[MAX_LANES * BLAKE2B_OUTBYTES];
            expand(tail, root, P, node, digest);
            std::memcpy(dst, tail, outlen);
            secure_zero_memory(tail, sizeof(tail));
        }
        secure_zero_memory(P, sizeof(P));
    }

    secure_zero_memory(root, sizeof(root));
    secure_zero_memory(S, sizeof(S));
    return rc;
}

struct CpuFeatures {
    bool avx2;
    bool avx512f;
    bool avx512vbmi2;
};

const CpuFeatures& Cpu() {
    static const CpuFeatures features = [] {
        __builtin_cpu_init();
        return CpuFeatures{__builtin_cpu_supports("avx2") != 0, __builtin_cpu_supports("avx512f") != 0,
                           __builtin_cpu_supports("avx512vbmi2") != 0};
    }();
    return features;
}

}  // namespace
#endif  // OPENFHE_BLAKE2XB_X86

bool Blake2xbSupported(Blake2xbImpl impl) {
    switch (impl) {
        case Blake2xbImpl::REFERENCE:
            return true;
#if defined(OPENFHE_BLAKE2XB_X86)
        case Blake2xbImpl::AVX2:
            return Cpu().avx2;
        case Blake2xbImpl::AVX512:
            return Cpu().avx512f;
#endif
        default:
            return false;
    }
}

Blake2xbImpl Blake2xbPreferred() {
#if defined(OPENFHE_BLAKE2XB_X86)
    if (Cpu().avx512f && Cpu().avx512vbmi2)
        return Blake2xbImpl::AVX512;
    if (Cpu().avx2)
        return Blake2xbImpl::AVX2;
#endif
    return Blake2xbImpl::REFERENCE;
}

int Blake2xbKeySetup(Blake2xbKey& prepared, size_t outlen, const void* key, size_t keylen) {
    if (nullptr == key || keylen == 0)
        return -1;

    blake2xb_state S[1];
    if (blake2xb_init_key(S, outlen, key, keylen) < 0)
        return -1;
    // blake2xb_update() compresses the key block when input follows it
    const uint8_t next{0};
    blake2xb_update(S, &next, sizeof(next));
    std::memcpy(prepared.data(), S->S->h, sizeof(S->S->h));
    secure_zero_memory(S, sizeof(S));
    return 0;
}

int Blake2xbSimd(Blake2xbImpl impl, void* out, size_t outlen, const void* in, size_t inlen, const Blake2xbKey& key) {
    if (!Blake2xbSupported(impl))
        return -1;
    switch (impl) {
#if defined(OPENFHE_BLAKE2XB_X86)
        case Blake2xbImpl::AVX2:
            return Blake2xbExpand(ExpandAvx2, 4, out, outlen, in, inlen, key);
        case Blake2xbImpl::AVX512:
            return Blake2xbExpand(ExpandAvx512, 8, out, outlen, in, inlen, key);
#endif
        default:
            return Blake2xbReference(out, outlen, in, inlen, key);
    }
}

int Blake2xbSimd(void* out, size_t outlen, const void* in, size_t inlen, const Blake2xbKey& key) {
    return Blake2xbSimd(Blake2xbPreferred(), out, outlen, in, inlen, key);
}

}  // namespace default_prng
