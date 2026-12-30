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
  Product of a plaintext matrix and an encrypted vector (EvalLinearTransform)
 */

#include <algorithm>
#include <cmath>
#include <complex>
#include <cstdint>
#include <memory>
#include <ostream>
#include <string>
#include <vector>

#include "cryptocontext.h"
#include "gen-cryptocontext.h"
#include "gtest/gtest.h"
#include "scheme/ckksrns/ckksrns-cryptoparameters.h"
#include "scheme/ckksrns/gen-cryptocontext-ckksrns.h"

using namespace lbcrypto;

namespace {

using Vector = std::vector<std::complex<double>>;
using Matrix = std::vector<Vector>;

constexpr uint32_t RING_DIM = 1 << 8;
constexpr uint32_t DEPTH = 4;
constexpr double TOLERANCE = 1e-6;

struct LTTestCase {
    ScalingTechnique scalTech;
    uint32_t scalingModSize;
    uint32_t firstModSize;
    uint32_t registerWordSize;  // 0 = not set (composite scaling only)
    std::string name;
};

std::ostream& operator<<(std::ostream& os, const LTTestCase& tc) {
    return os << tc.name;
}

const std::vector<LTTestCase> testCases = {
        {FIXEDMANUAL, 50, 60, 0, "FIXEDMANUAL"},
        {FIXEDAUTO, 50, 60, 0, "FIXEDAUTO"},
#if NATIVEINT != 128
        {FLEXIBLEAUTO, 50, 60, 0, "FLEXIBLEAUTO"},
        {FLEXIBLEAUTOEXT, 50, 60, 0, "FLEXIBLEAUTOEXT"},
        {COMPOSITESCALINGAUTO, 52, 64, 32, "COMPOSITESCALINGAUTO"},
#endif
};

CryptoContext<DCRTPoly> MakeContext(const LTTestCase& tc, uint32_t slots, KeySwitchTechnique ksTech = HYBRID) {
    CCParams<CryptoContextCKKSRNS> parameters;
    parameters.SetSecurityLevel(HEStd_NotSet);
    parameters.SetRingDim(RING_DIM);
    parameters.SetMultiplicativeDepth(DEPTH);
    parameters.SetScalingModSize(tc.scalingModSize);
    parameters.SetFirstModSize(tc.firstModSize);
    parameters.SetScalingTechnique(tc.scalTech);
    parameters.SetKeySwitchTechnique(ksTech);
    parameters.SetBatchSize(slots);
    parameters.SetCKKSDataType(COMPLEX);
    if (tc.registerWordSize != 0)
        parameters.SetRegisterWordSize(tc.registerWordSize);

    auto cc = GenCryptoContext(parameters);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);
    cc->Enable(ADVANCEDSHE);
    return cc;
}

uint32_t LevelsPerMult(const CryptoContext<DCRTPoly>& cc) {
    return std::dynamic_pointer_cast<CryptoParametersCKKSRNS>(cc->GetCryptoParameters())->GetCompositeDegree();
}

Vector MakeVector(uint32_t slots) {
    Vector x(slots);
    for (uint32_t i = 0; i < slots; ++i)
        x[i] = {std::cos(1.0 + i), std::sin(2.0 * i)};
    return x;
}

// no symmetry between rows, columns and diagonals, so that a misplaced diagonal changes the product
Matrix MakeMatrix(uint32_t slots) {
    Matrix A(slots, Vector(slots));
    for (uint32_t i = 0; i < slots; ++i)
        for (uint32_t j = 0; j < slots; ++j)
            A[i][j] = std::complex<double>(std::sin(1.0 + 3.0 * i + 7.0 * j * j), std::cos(5.0 * i * j + j)) /
                      static_cast<double>(slots);
    return A;
}

Vector Multiply(const Matrix& A, const Vector& x) {
    Vector y(A.size());
    for (size_t i = 0; i < A.size(); ++i)
        for (size_t j = 0; j < x.size(); ++j)
            y[i] += A[i][j] * x[j];
    return y;
}

void ExpectDecryptsTo(const CryptoContext<DCRTPoly>& cc, const PrivateKey<DCRTPoly>& sk, const Ciphertext<DCRTPoly>& ct,
                      const Vector& expected) {
    Plaintext result;
    cc->Decrypt(sk, ct, &result);
    result->SetLength(expected.size());
    const auto actual = result->GetCKKSPackedValue();
    ASSERT_EQ(actual.size(), expected.size());
    double error = 0;
    for (size_t i = 0; i < expected.size(); ++i)
        error = std::max(error, std::abs(actual[i] - expected[i]));
    EXPECT_LT(error, TOLERANCE);
}

class UTCKKSRNS_LINEAR_TRANSFORM : public ::testing::TestWithParam<LTTestCase> {
  protected:
    void TearDown() override {
        CryptoContextImpl<DCRTPoly>::ClearEvalMultKeys();
        CryptoContextImpl<DCRTPoly>::ClearEvalAutomorphismKeys();
        CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
    }
};

std::string TestName(const ::testing::TestParamInfo<LTTestCase>& info) {
    return info.param.name;
}

}  // namespace

// full and sparse packing, and every kind of baby-step count: default, one, uneven last giant step, all slots
TEST_P(UTCKKSRNS_LINEAR_TRANSFORM, MatchesPlaintextProduct) {
    for (uint32_t slots : {RING_DIM / 2, 8U, 2U, 1U}) {
        auto cc = MakeContext(GetParam(), slots);
        auto keys = cc->KeyGen();
        const auto x = MakeVector(slots);
        const auto A = MakeMatrix(slots);
        const auto ct = cc->Encrypt(keys.publicKey, cc->MakeCKKSPackedPlaintext(x));

        for (uint32_t dim1 : {0U, 1U, 3U, slots}) {
            if (dim1 > slots)
                continue;
            SCOPED_TRACE(::testing::Message() << "slots = " << slots << ", dim1 = " << dim1);
            CryptoContextImpl<DCRTPoly>::ClearEvalAutomorphismKeys();
            cc->EvalLinearTransformKeyGen(keys.secretKey, slots, dim1);
            const auto precom = cc->EvalLinearTransformPrecompute(A, dim1);
            auto y = cc->EvalLinearTransform(ct, precom);
            ExpectDecryptsTo(cc, keys.secretKey, y, Multiply(A, x));
        }
    }
}

// the input at the level of the matrix, below it, and with a pending rescaling
TEST_P(UTCKKSRNS_LINEAR_TRANSFORM, Levels) {
    constexpr uint32_t slots = 16;
    auto cc = MakeContext(GetParam(), slots);
    auto keys = cc->KeyGen();
    cc->EvalMultKeyGen(keys.secretKey);

    const bool manual = GetParam().scalTech == FIXEDMANUAL;
    const uint32_t perMult = LevelsPerMult(cc);
    const uint32_t first = (GetParam().scalTech == FLEXIBLEAUTOEXT) ? 1 : 0;

    const auto x = MakeVector(slots);
    const auto A = MakeMatrix(slots);
    const auto y = Multiply(A, x);
    Vector x2(slots);
    for (uint32_t i = 0; i < slots; ++i)
        x2[i] = x[i] * x[i];

    const auto fresh = cc->Encrypt(keys.publicKey, cc->MakeCKKSPackedPlaintext(x));
    auto square = cc->EvalSquare(fresh);
    cc->RescaleInPlace(square);

    const uint32_t level = first + perMult;
    // keys without the towers the transform does not use
    cc->EvalLinearTransformKeyGen(keys.secretKey, slots, 0, level);
    const auto precom = cc->EvalLinearTransformPrecompute(A, 0, level);
    {
        SCOPED_TRACE("fresh ciphertext");
        ExpectDecryptsTo(cc, keys.secretKey, cc->EvalLinearTransform(fresh, precom), y);
    }
    {
        SCOPED_TRACE("after a multiplication");
        ExpectDecryptsTo(cc, keys.secretKey, cc->EvalLinearTransform(square, precom), Multiply(A, x2));
    }
    {
        SCOPED_TRACE("two transforms in a row, two levels below the input, then an addition");
        const auto next = cc->EvalLinearTransformPrecompute(A, 0, level + 2 * perMult);
        auto ct = cc->EvalLinearTransform(fresh, precom);
        cc->RescaleInPlace(ct);
        ct = cc->EvalLinearTransform(ct, next);
        cc->RescaleInPlace(ct);
        auto expected = Multiply(A, y);
        for (uint32_t i = 0; i < slots; ++i)
            expected[i] += x[i];
        ExpectDecryptsTo(cc, keys.secretKey, cc->EvalAdd(ct, fresh), expected);
    }
    {
        SCOPED_TRACE("inputs are not modified");
        EXPECT_EQ(fresh->GetLevel(), 0U);
        ExpectDecryptsTo(cc, keys.secretKey, fresh, x);
    }

    // a ciphertext below the level of the matrix, by its level or by its pending rescaling
    const auto top = cc->EvalLinearTransformPrecompute(A);
    if (manual) {
        EXPECT_THROW(cc->EvalLinearTransform(square, top), OpenFHEException);
    } else {
        EXPECT_THROW(cc->EvalLinearTransform(cc->EvalSquare(fresh), top), OpenFHEException);
    }
}

TEST_P(UTCKKSRNS_LINEAR_TRANSFORM, RealMatrix) {
    constexpr uint32_t slots = 8;
    auto cc = MakeContext(GetParam(), slots);
    auto keys = cc->KeyGen();
    // the keys can also be generated from the list of indices
    cc->EvalRotateKeyGen(keys.secretKey, cc->FindLinearTransformRotationIndices(slots));

    std::vector<std::vector<double>> A(slots, std::vector<double>(slots));
    Matrix complexA(slots, Vector(slots));
    for (uint32_t i = 0; i < slots; ++i)
        for (uint32_t j = 0; j < slots; ++j)
            complexA[i][j] = A[i][j] = std::sin(1.0 + 3.0 * i + 7.0 * j * j);

    const auto x = MakeVector(slots);
    auto ct = cc->Encrypt(keys.publicKey, cc->MakeCKKSPackedPlaintext(x));
    ExpectDecryptsTo(cc, keys.secretKey, cc->EvalLinearTransform(ct, cc->EvalLinearTransformPrecompute(A)),
                     Multiply(complexA, x));
}

TEST_P(UTCKKSRNS_LINEAR_TRANSFORM, InvalidInputs) {
    constexpr uint32_t slots = 8;
    auto cc = MakeContext(GetParam(), slots);
    auto keys = cc->KeyGen();
    const auto A = MakeMatrix(slots);
    const auto precom = cc->EvalLinearTransformPrecompute(A);
    const auto ct = cc->Encrypt(keys.publicKey, cc->MakeCKKSPackedPlaintext(MakeVector(slots)));

    // no rotation keys
    EXPECT_THROW(cc->EvalLinearTransform(ct, precom), OpenFHEException);
    cc->EvalLinearTransformKeyGen(keys.secretKey, slots);
    EXPECT_NO_THROW(cc->EvalLinearTransform(ct, precom));

    auto ragged = A;
    ragged.back().pop_back();
    EXPECT_THROW(cc->EvalLinearTransformPrecompute(ragged), OpenFHEException);
    EXPECT_THROW(cc->EvalLinearTransformPrecompute(Matrix()), OpenFHEException);
    EXPECT_THROW(cc->EvalLinearTransformPrecompute(MakeMatrix(6)), OpenFHEException);
    EXPECT_THROW(cc->EvalLinearTransformPrecompute(MakeMatrix(RING_DIM)), OpenFHEException);
    EXPECT_THROW(cc->EvalLinearTransformPrecompute(A, slots + 1), OpenFHEException);
    EXPECT_THROW(cc->EvalLinearTransformKeyGen(keys.secretKey, slots, slots + 1), OpenFHEException);
    EXPECT_THROW(cc->EvalLinearTransformKeyGen(keys.secretKey, 6), OpenFHEException);

    // no level left for the multiplication
    const uint32_t towers = cc->GetElementParams()->GetParams().size();
    EXPECT_THROW(cc->EvalLinearTransformPrecompute(A, 0, towers - LevelsPerMult(cc)), OpenFHEException);
    EXPECT_THROW(cc->EvalLinearTransformPrecompute(A, 0, UINT32_MAX), OpenFHEException);

    // matrix of another size, and no matrix
    EXPECT_THROW(cc->EvalLinearTransform(ct, cc->EvalLinearTransformPrecompute(MakeMatrix(2 * slots))),
                 OpenFHEException);
    EXPECT_THROW(cc->EvalLinearTransform(ct, nullptr), OpenFHEException);
}

INSTANTIATE_TEST_SUITE_P(UnitTests, UTCKKSRNS_LINEAR_TRANSFORM, ::testing::ValuesIn(testCases), TestName);

TEST(UTCKKSRNS_LINEAR_TRANSFORM_KEYSWITCH, HybridOnly) {
    auto cc = MakeContext(testCases[0], 8, BV);
    EXPECT_THROW(cc->EvalLinearTransformPrecompute(MakeMatrix(8)), OpenFHEException);
    CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
}
