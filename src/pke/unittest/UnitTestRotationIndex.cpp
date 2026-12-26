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

/*
  Tests for the rotation indices accepted by EvalAtIndexKeyGen, EvalAtIndex and EvalFastRotation
  (https://github.com/openfheorg/openfhe-development/issues/1254): every int32_t index is mapped
  to an automorphism index, INT_MIN and INT_MAX included.
  - BGV/BFV: an index i with |i| < N/2 rotates both rows by i; an index with N/2 <= |i| < N
    swaps the rows and rotates them by i mod N/2.
  - CKKS: an index i with |i| < N rotates by i mod N/2.
  - An index with |i| >= N must generate a key and rotate without an error. Which rotation it
    gives is not checked, so that such indices can be rejected later without changing a tested
    behaviour (in CKKS, 2N - 1 is the conjugation).
 */

#include <cstdint>
#include <cstdlib>
#include <limits>
#include <string>
#include <vector>

#include "UnitTestUtils.h"
#include "cryptocontext.h"
#include "gen-cryptocontext.h"
#include "gtest/gtest.h"
#include "scheme/bfvrns/gen-cryptocontext-bfvrns.h"
#include "scheme/bgvrns/gen-cryptocontext-bgvrns.h"
#include "scheme/ckksrns/gen-cryptocontext-ckksrns.h"

using namespace lbcrypto;

namespace {

constexpr int64_t RING_DIM = 1 << 8;
constexpr int32_t INDEX_MIN = std::numeric_limits<int32_t>::min();
constexpr int32_t INDEX_MAX = std::numeric_limits<int32_t>::max();

template <typename Params>
CryptoContext<DCRTPoly> MakeContext(Params parameters) {
    parameters.SetMultiplicativeDepth(1);
    parameters.SetSecurityLevel(HEStd_NotSet);
    parameters.SetRingDim(RING_DIM);

    auto cc = GenCryptoContext(parameters);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);
    return cc;
}

CryptoContext<DCRTPoly> MakeBFVContext() {
    CCParams<CryptoContextBFVRNS> parameters;
    parameters.SetPlaintextModulus(65537);
    return MakeContext(parameters);
}

CryptoContext<DCRTPoly> MakeBGVContext() {
    CCParams<CryptoContextBGVRNS> parameters;
    parameters.SetPlaintextModulus(65537);
    return MakeContext(parameters);
}

CryptoContext<DCRTPoly> MakeCKKSContext() {
    CCParams<CryptoContextCKKSRNS> parameters;
    parameters.SetScalingModSize(50);
    return MakeContext(parameters);
}

int64_t Mod(int64_t a, int64_t n) {
    return ((a % n) + n) % n;
}

// BGV/BFV packing: two rows of N/2 slots; a rotation by index rotates both rows and, from N/2 on, swaps them
void TestPackedRotations(const CryptoContext<DCRTPoly>& cc, const std::string& failmsg) {
    const int64_t half = RING_DIM / 2;
    const std::vector<int32_t> indices = {1,
                                          -1,
                                          5,
                                          static_cast<int32_t>(half - 1),
                                          static_cast<int32_t>(half),
                                          static_cast<int32_t>(half + 3),
                                          static_cast<int32_t>(-half - 3),
                                          static_cast<int32_t>(4 * half + 3),
                                          INDEX_MAX,
                                          INDEX_MIN};

    auto keys = cc->KeyGen();
    cc->EvalAtIndexKeyGen(keys.secretKey, indices);

    std::vector<int64_t> x(RING_DIM);
    for (int64_t j = 0; j < RING_DIM; ++j)
        x[j] = j + 1;
    auto ciphertext = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext(x));
    auto digits = cc->EvalFastRotationPrecompute(ciphertext);

    for (auto index : indices) {
        const std::vector<Ciphertext<DCRTPoly>> rotations = {
                cc->EvalAtIndex(ciphertext, index), cc->EvalFastRotation(ciphertext, index, 2 * RING_DIM, digits)};
        if (std::abs(static_cast<int64_t>(index)) >= RING_DIM)
            continue;

        const int64_t swap = (std::abs(static_cast<int64_t>(index)) >= half) ? 1 : 0;
        std::vector<int64_t> expected(RING_DIM);
        for (int64_t row = 0; row < 2; ++row)
            for (int64_t j = 0; j < half; ++j)
                expected[row * half + j] = x[(row ^ swap) * half + Mod(j + index, half)];

        for (const auto& rotated : rotations) {
            Plaintext result;
            cc->Decrypt(keys.secretKey, rotated, &result);
            result->SetLength(RING_DIM);
            EXPECT_EQ(result->GetPackedValue(), expected) << failmsg << " index " << index;
        }
    }
}

}  // namespace

TEST(UTGENERAL_ROTATION_INDEX, BFV) {
    TestPackedRotations(MakeBFVContext(), "BFV");
}

TEST(UTGENERAL_ROTATION_INDEX, BGV) {
    TestPackedRotations(MakeBGVContext(), "BGV");
}

// CKKS packing: one cycle of N/2 slots
TEST(UTGENERAL_ROTATION_INDEX, CKKS) {
    const int64_t slots = RING_DIM / 2;
    const std::vector<int32_t> indices = {1,
                                          -1,
                                          5,
                                          static_cast<int32_t>(slots - 1),
                                          static_cast<int32_t>(slots),
                                          static_cast<int32_t>(slots + 3),
                                          static_cast<int32_t>(-slots - 3),
                                          static_cast<int32_t>(4 * slots + 3),
                                          INDEX_MAX,
                                          INDEX_MIN};

    auto cc = MakeCKKSContext();
    auto keys = cc->KeyGen();
    cc->EvalAtIndexKeyGen(keys.secretKey, indices);

    std::vector<double> x(slots);
    for (int64_t j = 0; j < slots; ++j)
        x[j] = 0.01 * (j + 1);
    auto ciphertext = cc->Encrypt(keys.publicKey, cc->MakeCKKSPackedPlaintext(x));
    auto digits = cc->EvalFastRotationPrecompute(ciphertext);

    for (auto index : indices) {
        const std::vector<Ciphertext<DCRTPoly>> rotations = {
                cc->EvalAtIndex(ciphertext, index), cc->EvalFastRotation(ciphertext, index, 2 * RING_DIM, digits)};
        if (std::abs(static_cast<int64_t>(index)) >= RING_DIM)
            continue;

        std::vector<double> expected(slots);
        for (int64_t j = 0; j < slots; ++j)
            expected[j] = x[Mod(j + index, slots)];

        for (const auto& rotated : rotations) {
            Plaintext result;
            cc->Decrypt(keys.secretKey, rotated, &result);
            result->SetLength(slots);
            EXPECT_TRUE(checkEquality(result->GetRealPackedValue(), expected, 1e-6)) << "CKKS index " << index;
        }
    }
}

TEST(UTGENERAL_ROTATION_INDEX, FindAutomorphismIndices) {
    auto cc = MakeCKKSContext();
    const std::vector<uint32_t> expected = {cc->FindAutomorphismIndex(1), cc->FindAutomorphismIndex(-1)};
    EXPECT_EQ(cc->FindAutomorphismIndices({1, -1}), expected);
    EXPECT_EQ(cc->FindAutomorphismIndices(std::vector<int32_t>{1, -1}), expected);
    EXPECT_EQ(cc->FindAutomorphismIndices(std::vector<uint32_t>{1, static_cast<uint32_t>(-1)}), expected);
}
