//==================================================================================
// BSD 2-Clause License
//
// Copyright (c) 2014-2022, NJIT, Duality Technologies Inc. and other contributors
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

#include <cstdint>
#include <iostream>
#include <random>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include "cryptocontext.h"
#include "encoding/encodings.h"
#include "gen-cryptocontext.h"
#include "gtest/gtest.h"
#include "scheme/bfvrns/gen-cryptocontext-bfvrns.h"
#include "utils/debug.h"

using namespace lbcrypto;

class UTBFVRNS_DECRYPT : public ::testing::TestWithParam<std::tuple<uint32_t, uint32_t>> {
  protected:
    void SetUp() {
        OpenFHEParallelControls.UnitTestStart();
    }

    void TearDown() {
        CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
        OpenFHEParallelControls.UnitTestStop();
    }

  public:
};

/**
 * This function checks whether vectors of numbers a and b are equal.
 *
 * @param vectorSize The length of the two vectors.
 * @param failmsg Debug message to display upon failure.
 */
static void checkEquality(const std::vector<int64_t>& a, const std::vector<int64_t>& b, int vectorSize,
                          const std::string& failmsg) {
    std::vector<uint32_t> allTrue(vectorSize);
    std::vector<uint32_t> tmp(vectorSize);
    for (int i = 0; i < vectorSize; i++) {
        allTrue[i] = 1;
        tmp[i] = (a[i] == b[i]);
    }
    EXPECT_TRUE(tmp == allTrue) << failmsg;
}

// static std::vector<uint32_t> ptm_args{2, 65537, 5308417};
// static std::vector<uint32_t> dcrtbit_args{30, 40, 50, 60};

TEST_P(UTBFVRNS_DECRYPT, BFVrns_Decrypt) {
    uint32_t ptm = std::get<0>(GetParam());
    uint32_t dcrtBits = std::get<1>(GetParam());

    CCParams<CryptoContextBFVRNS> parameters;
    parameters.SetPlaintextModulus(ptm);
    parameters.SetScalingModSize(dcrtBits);

    CryptoContext<DCRTPoly> cc = GenCryptoContext(parameters);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);

    KeyPair<DCRTPoly> kp = cc->KeyGen();

    uint32_t vecsize = 8;
    std::vector<int64_t> vectorOfInts(8);
    for (uint32_t i = 0; i < vecsize; ++i) {
        if (ptm == 2) {
            vectorOfInts[i] = rand() % ptm;  // NOLINT
        } else {
            vectorOfInts[i] = (rand() % ptm) / 2;  // NOLINT
        }
    }

    Plaintext plaintext;
    if (!(ptm & (ptm - 1)))
        plaintext = cc->MakeCoefPackedPlaintext(vectorOfInts);
    else
        plaintext = cc->MakePackedPlaintext(vectorOfInts);
    Plaintext result;
    Ciphertext<DCRTPoly> ciphertext = cc->Encrypt(kp.publicKey, plaintext);
    cc->Decrypt(kp.secretKey, ciphertext, &result);

    if (!(ptm & (ptm - 1))) {
        auto tmp_a = plaintext->GetCoefPackedValue();
        auto tmp_b = result->GetCoefPackedValue();
        checkEquality(tmp_a, tmp_b, vecsize, "BFVrns Decrypt fails");
    } else {
        auto tmp_a = plaintext->GetPackedValue();
        auto tmp_b = result->GetPackedValue();
        checkEquality(tmp_a, tmp_b, vecsize, "BFVrns Decrypt fails");
    }
}

/*
 * Our tuples are (t, qMSB)
 * We test several instances:
 * - t is a power of two: 2, 2^15, 2^31
 * - t is not a power of two: 65537, 5308417, 3221225473
 * with CRT moduli of 30 to 60 bits
 *
 * log2(65537) = 16.00002
 * log2(5308417) = 22.34
 * log2(3221225473) = 31.58
 */
// clang-format off
INSTANTIATE_TEST_SUITE_P(
    BFVrns_Decrypt, UTBFVRNS_DECRYPT,
    ::testing::Values(std::make_tuple(1 << 1, 30),
                      std::make_tuple(1 << 15, 30),
                      std::make_tuple(1 << 31, 30),
                      std::make_tuple(1 << 1, 35),
                      std::make_tuple(1 << 15, 35),
                      std::make_tuple(1 << 31, 35),
                      std::make_tuple(1 << 1, 40),
                      std::make_tuple(1 << 15, 40),
                      std::make_tuple(1 << 31, 40),
                      std::make_tuple(1 << 1, 45),
                      std::make_tuple(1 << 15, 45),
                      std::make_tuple(1 << 31, 45),
                      std::make_tuple(1 << 1, 50),
                      std::make_tuple(1 << 15, 50),
                      std::make_tuple(1 << 31, 50),
                      std::make_tuple(1 << 1, 55),
                      std::make_tuple(1 << 15, 55),
                      std::make_tuple(1 << 31, 55),
                      std::make_tuple(1 << 1, 60),
                      std::make_tuple(1 << 15, 60),
                      std::make_tuple(1 << 31, 60),
                      std::make_tuple(65537, 30),
                      std::make_tuple(5308417, 30),
                      std::make_tuple(65537, 35),
                      std::make_tuple(5308417, 35),
                      std::make_tuple(3221225473, 35),
                      std::make_tuple(65537, 40),
                      std::make_tuple(5308417, 40),
                      std::make_tuple(3221225473, 40),
                      std::make_tuple(65537, 45),
                      std::make_tuple(5308417, 45),
                      std::make_tuple(3221225473, 45),
                      std::make_tuple(65537, 50),
                      std::make_tuple(5308417, 50),
                      std::make_tuple(3221225473, 50),
                      std::make_tuple(65537, 55),
                      std::make_tuple(5308417, 55),
                      std::make_tuple(3221225473, 55),
                      std::make_tuple(65537, 60),
                      std::make_tuple(5308417, 60),
                      std::make_tuple(3221225473, 60)));
// clang-format on

// (plaintext modulus, multiplicative depth, scaling mod size (0 for the default))
class UTBFVRNS_DECRYPT_EXACT : public ::testing::TestWithParam<std::tuple<uint64_t, uint32_t, uint32_t>> {
  protected:
    void SetUp() {
        OpenFHEParallelControls.UnitTestStart();
    }

    void TearDown() {
        CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
        OpenFHEParallelControls.UnitTestStop();
    }
};

// compares DCRTPoly::ScaleAndRound for x uniform in [0, Q) with round(t*x/Q) mod t computed with big integers
TEST_P(UTBFVRNS_DECRYPT_EXACT, BFVrns_ScaleAndRound) {
    uint64_t ptm = std::get<0>(GetParam());
    uint32_t depth = std::get<1>(GetParam());
    uint32_t dcrtBits = std::get<2>(GetParam());

    CCParams<CryptoContextBFVRNS> parameters;
    parameters.SetPlaintextModulus(ptm);
    parameters.SetMultiplicativeDepth(depth);
    if (dcrtBits != 0)
        parameters.SetScalingModSize(dcrtBits);
    parameters.SetSecurityLevel(HEStd_NotSet);
    parameters.SetRingDim(1 << 11);

    CryptoContext<DCRTPoly> cc = GenCryptoContext(parameters);
    const auto elementParams = cc->GetElementParams();
    uint32_t n = cc->GetRingDimension();

    DCRTPoly x(elementParams, Format::COEFFICIENT, true);
    std::mt19937_64 rng(1);
    for (size_t i = 0; i < x.GetNumOfElements(); ++i) {
        NativePoly xi = x.GetElementAtIndex(i);
        for (uint32_t j = 0; j < n; ++j) {
            NativeInteger v(rng());
#if NATIVEINT == 128
            v = v.LShift(64).Add(NativeInteger(rng()));
#endif
            xi[j] = v.Mod(xi.GetModulus());
        }
        x.SetElementAtIndex(i, std::move(xi));
    }

    NativePoly result = x.ScaleAndRound(NativeInteger(ptm));

    Poly xBig = x.CRTInterpolate();
    const BigInteger Q = elementParams->GetModulus();
    const BigInteger t(ptm);
    const BigInteger halfQ = Q >> 1;
    uint32_t wrong = 0;
    for (uint32_t j = 0; j < n; ++j) {
        uint64_t expected = (xBig[j] * t + halfQ).DividedBy(Q).Mod(t).ConvertToInt<uint64_t>();
        wrong += (result[j].ConvertToInt<uint64_t>() != expected);
    }
    EXPECT_EQ(wrong, 0U) << "BFVrns ScaleAndRound fails for t = " << ptm << " and " << x.GetNumOfElements()
                         << " towers of " << elementParams->GetParams()[0]->GetModulus().GetMSB() << " bits";
}

// clang-format off
INSTANTIATE_TEST_SUITE_P(
    BFVrns_Decrypt, UTBFVRNS_DECRYPT_EXACT,
    ::testing::Values(std::make_tuple(65537, 2, 0),
                      std::make_tuple(65536, 2, 0),
                      std::make_tuple(65537, 10, 0),
                      std::make_tuple(65537, 39, 46),
                      std::make_tuple(65536, 39, 46),
                      std::make_tuple(65537, 4, 30),
                      std::make_tuple(1099512938497, 8, 46),
                      std::make_tuple(1125899915231233, 3, 0),
                      std::make_tuple(1ULL << 50, 3, 0),
                      std::make_tuple(9007199255658497, 3, 0)));

#if NATIVEINT == 128
// CRT moduli above 60 bits, with 64-bit and with 128-bit words
INSTANTIATE_TEST_SUITE_P(
    BFVrns_Decrypt_Wide, UTBFVRNS_DECRYPT_EXACT,
    ::testing::Values(std::make_tuple(65537, 2, 63),
                      std::make_tuple(65537, 2, 64),
                      std::make_tuple(9007199255658497, 3, 64),
                      std::make_tuple(65537, 4, 100),
                      std::make_tuple(65536, 4, 100),
                      std::make_tuple(9007199255658497, 3, 100)));
#endif
// clang-format on
