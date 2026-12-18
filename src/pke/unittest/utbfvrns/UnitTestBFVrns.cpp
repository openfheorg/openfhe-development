//==================================================================================
// BSD 2-Clause License
//
// Copyright (c) 2014-2023, NJIT, Duality Technologies Inc. and other contributors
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
#include <iterator>
#include <random>
#include <sstream>
#include <string>
#include <vector>

#include "UnitTestCCParams.h"
#include "UnitTestCryptoContext.h"
#include "UnitTestUtils.h"
#include "gtest/gtest.h"

using namespace lbcrypto;

//===========================================================================================================
enum TEST_CASE_TYPE : int {
    EVAL_FAST_ROTATION = 0,
    COMPRESSED_BFV = 1,
    PACKED_SMALL_Q0 = 2,
    NORELIN_ADD_SUB = 3,
};

static std::ostream& operator<<(std::ostream& os, const TEST_CASE_TYPE& type) {
    std::string typeName;
    switch (type) {
        case EVAL_FAST_ROTATION:
            typeName = "EVAL_FAST_ROTATION";
            break;
        case COMPRESSED_BFV:
            typeName = "COMPRESSED_BFV";
            break;
        case PACKED_SMALL_Q0:
            typeName = "PACKED_SMALL_Q0";
            break;
        case NORELIN_ADD_SUB:
            typeName = "NORELIN_ADD_SUB";
            break;
        default:
            typeName = "UNKNOWN";
            break;
    }
    return os << typeName;
}
//===========================================================================================================
struct TEST_CASE_UTBFVRNS {
    TEST_CASE_TYPE testCaseType;
    // test case description - MUST BE UNIQUE
    std::string description;

    UnitTestCCParams params;

    // additional test case data
    // ........

    std::string buildTestName() const {
        std::stringstream ss;
        ss << testCaseType << "_" << description;
        return ss.str();
    }
    std::string toString() const {
        std::stringstream ss;
        ss << "testCaseType [" << testCaseType << "], " << params.toString();
        return ss.str();
    }
};

// this lambda provides a name to be printed for every test run by INSTANTIATE_TEST_SUITE_P.
// the name MUST be constructed from digits, letters and '_' only
static auto testName = [](const testing::TestParamInfo<TEST_CASE_UTBFVRNS>& test) {
    return test.param.buildTestName();
};

static std::ostream& operator<<(std::ostream& os, const TEST_CASE_UTBFVRNS& test) {
    return os << test.toString();
}
//===========================================================================================================
constexpr uint32_t MULDEPTH = 7;
constexpr uint32_t PTM = 65537;
// clang-format off
static std::vector<TEST_CASE_UTBFVRNS> testCases = {
    // TestType,         Descr,  Scheme,        RDim, MultDepth, SModSize, DSize, BatchSz, SecKeyDist, MaxRelinSkDeg, FModSize, SecLvl, KSTech, ScalTech, LDigits, PtMod, StdDev, EvalAddCt, KSCt, MultTech,         EncTech, PREMode
    { EVAL_FAST_ROTATION, "01", {BFVRNS_SCHEME, DFLT, MULDEPTH,  DFLT,     DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   BV,     DFLT,     DFLT,    PTM,   DFLT,   DFLT,      DFLT, HPSPOVERQLEVELED, DFLT,    DFLT}},
    { EVAL_FAST_ROTATION, "02", {BFVRNS_SCHEME, DFLT, MULDEPTH,  DFLT,     DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   HYBRID, DFLT,     DFLT,    PTM,   DFLT,   DFLT,      DFLT, HPSPOVERQLEVELED, DFLT,    DFLT}},
    { EVAL_FAST_ROTATION, "03", {BFVRNS_SCHEME, DFLT, MULDEPTH,  DFLT,     DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   BV,     DFLT,     DFLT,    PTM,   DFLT,   DFLT,      DFLT, HPSPOVERQ, DFLT,    DFLT}},
    { EVAL_FAST_ROTATION, "04", {BFVRNS_SCHEME, DFLT, MULDEPTH,  DFLT,     DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   HYBRID, DFLT,     DFLT,    PTM,   DFLT,   DFLT,      DFLT, HPSPOVERQ, DFLT,    DFLT}},
    { EVAL_FAST_ROTATION, "05", {BFVRNS_SCHEME, DFLT, MULDEPTH,  DFLT,     DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   BV,     DFLT,     DFLT,    PTM,   DFLT,   DFLT,      DFLT, HPS, DFLT,    DFLT}},
    { EVAL_FAST_ROTATION, "06", {BFVRNS_SCHEME, DFLT, MULDEPTH,  DFLT,     DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   HYBRID, DFLT,     DFLT,    PTM,   DFLT,   DFLT,      DFLT, HPS, DFLT,    DFLT}},
    { EVAL_FAST_ROTATION, "07", {BFVRNS_SCHEME, DFLT, MULDEPTH,  DFLT,     DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   BV,     DFLT,     DFLT,    PTM,   DFLT,   DFLT,      DFLT, BEHZ, DFLT,    DFLT}},
    { EVAL_FAST_ROTATION, "08", {BFVRNS_SCHEME, DFLT, MULDEPTH,  DFLT,     DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   HYBRID, DFLT,     DFLT,    PTM,   DFLT,   DFLT,      DFLT, BEHZ, DFLT,    DFLT}},
    { COMPRESSED_BFV,     "01", {BFVRNS_SCHEME, DFLT, MULDEPTH,  DFLT,     DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   BV,     DFLT,     DFLT,    PTM,   DFLT,   DFLT,      DFLT, HPSPOVERQLEVELED, DFLT,    DFLT}},
    { COMPRESSED_BFV,     "02", {BFVRNS_SCHEME, DFLT, MULDEPTH,  DFLT,     DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   HYBRID, DFLT,     DFLT,    PTM,   DFLT,   DFLT,      DFLT, HPSPOVERQLEVELED, DFLT,    DFLT}},
    { COMPRESSED_BFV,     "03", {BFVRNS_SCHEME, DFLT, MULDEPTH,  DFLT,     DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   BV,     DFLT,     DFLT,    PTM,   DFLT,   DFLT,      DFLT, HPSPOVERQ, DFLT,    DFLT}},
    { COMPRESSED_BFV,     "04", {BFVRNS_SCHEME, DFLT, MULDEPTH,  DFLT,     DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   HYBRID, DFLT,     DFLT,    PTM,   DFLT,   DFLT,      DFLT, HPSPOVERQ, DFLT,    DFLT}},
    // ==========================================
    // packed encoding when t - 1 > floor(q0/2): q0 = 2056193 for 21 bits and q0 = 4079617 for 22 bits (ring dimension chosen by OpenFHE)
    // TestType,         Descr,  Scheme,        RDim, MultDepth, SModSize, DSize, BatchSz, SecKeyDist, MaxRelinSkDeg, FModSize, SecLvl, KSTech, ScalTech, LDigits, PtMod,   StdDev, EvalAddCt, KSCt, MultTech,         EncTech, PREMode
    { PACKED_SMALL_Q0,    "01", {BFVRNS_SCHEME, DFLT, 2,         21,       DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   DFLT,   DFLT,     DFLT,    1179649, DFLT,   DFLT,      DFLT, DFLT,             DFLT,    DFLT}},
    { PACKED_SMALL_Q0,    "02", {BFVRNS_SCHEME, DFLT, 2,         22,       DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   DFLT,   DFLT,     DFLT,    2752513, DFLT,   DFLT,      DFLT, DFLT,             DFLT,    DFLT}},
    // ==========================================
    // TestType,         Descr,  Scheme,        RDim, MultDepth, SModSize, DSize, BatchSz, SecKeyDist, MaxRelinSkDeg, FModSize, SecLvl, KSTech, ScalTech, LDigits, PtMod, StdDev, EvalAddCt, KSCt, MultTech,         EncTech, PREMode
    { NORELIN_ADD_SUB,    "01", {BFVRNS_SCHEME, DFLT, 2,         DFLT,     DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   BV,     DFLT,     DFLT,    PTM,   DFLT,   DFLT,      DFLT, HPSPOVERQLEVELED, DFLT,    DFLT}},
    { NORELIN_ADD_SUB,    "02", {BFVRNS_SCHEME, DFLT, 2,         DFLT,     DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   HYBRID, DFLT,     DFLT,    PTM,   DFLT,   DFLT,      DFLT, HPSPOVERQLEVELED, DFLT,    DFLT}},
    { NORELIN_ADD_SUB,    "03", {BFVRNS_SCHEME, DFLT, 2,         DFLT,     DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   BV,     DFLT,     DFLT,    PTM,   DFLT,   DFLT,      DFLT, HPSPOVERQ,        DFLT,    DFLT}},
    { NORELIN_ADD_SUB,    "04", {BFVRNS_SCHEME, DFLT, 2,         DFLT,     DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   HYBRID, DFLT,     DFLT,    PTM,   DFLT,   DFLT,      DFLT, HPSPOVERQ,        DFLT,    DFLT}},
    { NORELIN_ADD_SUB,    "05", {BFVRNS_SCHEME, DFLT, 2,         DFLT,     DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   BV,     DFLT,     DFLT,    PTM,   DFLT,   DFLT,      DFLT, HPS,              DFLT,    DFLT}},
    { NORELIN_ADD_SUB,    "06", {BFVRNS_SCHEME, DFLT, 2,         DFLT,     DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   HYBRID, DFLT,     DFLT,    PTM,   DFLT,   DFLT,      DFLT, HPS,              DFLT,    DFLT}},
    { NORELIN_ADD_SUB,    "07", {BFVRNS_SCHEME, DFLT, 2,         DFLT,     DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   BV,     DFLT,     DFLT,    PTM,   DFLT,   DFLT,      DFLT, BEHZ,             DFLT,    DFLT}},
    { NORELIN_ADD_SUB,    "08", {BFVRNS_SCHEME, DFLT, 2,         DFLT,     DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   HYBRID, DFLT,     DFLT,    PTM,   DFLT,   DFLT,      DFLT, BEHZ,             DFLT,    DFLT}},
};
// clang-format on
//===========================================================================================================
static void CheckDecrypt(const CryptoContext<DCRTPoly>& cc, const PrivateKey<DCRTPoly>& sk,
                         const Ciphertext<DCRTPoly>& ct, const std::vector<int64_t>& expected, int64_t t,
                         const std::string& what) {
    Plaintext pt;
    cc->Decrypt(sk, ct, &pt);
    pt->SetLength(expected.size());
    const auto& got = pt->GetPackedValue();
    size_t wrong = 0;
    for (size_t i = 0; i < expected.size(); ++i) {
        if ((((got[i] - expected[i]) % t) + t) % t != 0)
            ++wrong;
    }
    EXPECT_EQ(wrong, 0u) << what << ": " << wrong << " of " << expected.size() << " slots wrong";
}
//===========================================================================================================
class UTBFVRNS : public ::testing::TestWithParam<TEST_CASE_UTBFVRNS> {
    using Element = DCRTPoly;

    // The precision after which we consider two values equal.
    // This is necessary because BFV works for approximate numbers.
    const double eps = EPSILON;

  protected:
    void SetUp() {
        OpenFHEParallelControls.UnitTestStart();
    }

    void TearDown() {
        CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
        OpenFHEParallelControls.UnitTestStop();
    }

    void UnitTest_EvalFastRotation(const TEST_CASE_UTBFVRNS& testData, const std::string& failmsg = std::string()) {
        try {
            CryptoContext<Element> cc(UnitTestGenerateContext(testData.params));

            KeyPair<DCRTPoly> keyPair = cc->KeyGen();

            // Generate the relinearization key
            cc->EvalMultKeyGen(keyPair.secretKey);

            // Generate the rotation evaluation keys
            cc->EvalRotateKeyGen(keyPair.secretKey, {1, 2, -1, -2});

            std::vector<int64_t> vectorOfInts1 = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
            Plaintext plaintext1 = cc->MakePackedPlaintext(vectorOfInts1);
            auto ciphertext1 = cc->Encrypt(keyPair.publicKey, plaintext1);

            std::vector<int64_t> vectorOfInts2 = {3, 2, 1, 4, 5, 6, 7, 8, 9, 10, 11, 12};
            Plaintext plaintext2 = cc->MakePackedPlaintext(vectorOfInts2);
            auto ciphertext2 = cc->Encrypt(keyPair.publicKey, plaintext2);

            std::vector<int64_t> vectorOfInts3 = {1, 2, 5, 2, 5, 6, 7, 8, 9, 10, 11, 12};
            Plaintext plaintext3 = cc->MakePackedPlaintext(vectorOfInts3);
            auto ciphertext3 = cc->Encrypt(keyPair.publicKey, plaintext3);

            // Homomorphic multiplications (do enough to drop some levels)
            auto ciphertextMul12 = cc->EvalMult(ciphertext1, ciphertext2);
            auto ciphertextMultResult = cc->EvalMult(ciphertextMul12, ciphertext3);
            ciphertextMultResult = cc->EvalSquare(ciphertextMultResult);
            ciphertextMultResult = cc->EvalSquare(ciphertextMultResult);

            auto digits = cc->EvalFastRotationPrecompute(ciphertextMul12);
            auto digits2 = cc->EvalFastRotationPrecompute(ciphertextMultResult);
            const uint32_t M = cc->GetCyclotomicOrder();

            auto ciphertextRot1 = cc->EvalFastRotation(ciphertextMul12, 1, M, digits);
            auto ciphertextRot2 = cc->EvalFastRotation(ciphertextMul12, -1, M, digits);
            auto ciphertextRot3 = cc->EvalFastRotation(ciphertextMultResult, 2, M, digits2);
            auto ciphertextRot4 = cc->EvalFastRotation(ciphertextMultResult, -2, M, digits2);

            // EvalFastRotate +1 (left rotation)
            std::vector<int64_t> expectedResults1 = {4, 3, 16, 25, 36, 49, 64, 81, 100, 121, 144, 0};
            Plaintext plaintextRot1;
            cc->Decrypt(keyPair.secretKey, ciphertextRot1, &plaintextRot1);
            plaintextRot1->SetLength(vectorOfInts1.size());
            auto results1 = plaintextRot1->GetPackedValue();
            checkEquality(results1, expectedResults1, eps, failmsg + " EvalFastRotation(+1) failed");

            // EvalFastRotate -1 (right rotation)
            std::vector<int64_t> expectedResults2 = {0, 3, 4, 3, 16, 25, 36, 49, 64, 81, 100, 121};
            Plaintext plaintextRot2;
            cc->Decrypt(keyPair.secretKey, ciphertextRot2, &plaintextRot2);
            plaintextRot2->SetLength(vectorOfInts1.size());
            auto results2 = plaintextRot2->GetPackedValue();
            checkEquality(results2, expectedResults2, eps, failmsg + " EvalFastRotation(-1) failed");

            // EvalFastRotate +2 (left rotation)
            std::vector<int64_t> expectedResults3 = {-14912, -16,   15300, -29119, 3875, 16,
                                                     -2298,  15428, -8061, 5916,   0,    0};
            Plaintext plaintextRot3;
            cc->Decrypt(keyPair.secretKey, ciphertextRot3, &plaintextRot3);
            plaintextRot3->SetLength(vectorOfInts1.size());
            auto results3 = plaintextRot3->GetPackedValue();
            checkEquality(results3, expectedResults3, eps, failmsg + " EvalFastRotation(+2) failed");

            // EvalFastRotate -2 (right rotation)
            std::vector<int64_t> expectedResults4 = {0,     0,      81,   4096, -14912, -16,
                                                     15300, -29119, 3875, 16,   -2298,  15428};
            Plaintext plaintextRot4;
            cc->Decrypt(keyPair.secretKey, ciphertextRot4, &plaintextRot4);
            plaintextRot4->SetLength(vectorOfInts1.size());
            auto results4 = plaintextRot4->GetPackedValue();
            checkEquality(results4, expectedResults4, eps, failmsg + " EvalFastRotation(-2) failed");
        } catch (std::exception& e) {
            std::cerr << "Exception thrown from " << __func__ << "(): " << e.what() << std::endl;
            // make it fail
            EXPECT_TRUE(0 == 1) << failmsg;
        } catch (...) {
            UNIT_TEST_HANDLE_ALL_EXCEPTIONS;
        }
    }

    void UnitTest_CompressedBFV(const TEST_CASE_UTBFVRNS& testData, const std::string& failmsg = std::string()) {
        try {
            CryptoContext<Element> cc(UnitTestGenerateContext(testData.params));

            KeyPair<DCRTPoly> keyPair = cc->KeyGen();

            // Generate the relinearization key
            cc->EvalMultKeyGen(keyPair.secretKey);

            // Generate the rotation evaluation keys
            cc->EvalRotateKeyGen(keyPair.secretKey, {1});

            std::vector<int64_t> vectorOfInts1 = {1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 11, 12};
            Plaintext plaintext1 = cc->MakePackedPlaintext(vectorOfInts1, 1, 1);
            auto ciphertext1 = cc->Encrypt(keyPair.publicKey, plaintext1);

            std::vector<int64_t> vectorOfInts2 = {3, 2, 1, 4, 5, 6, 7, 8, 9, 10, 11, 12};
            Plaintext plaintext2 = cc->MakePackedPlaintext(vectorOfInts2, 1, 1);
            auto ciphertext2 = cc->Encrypt(keyPair.publicKey, plaintext2);

            std::vector<int64_t> vectorOfInts3 = {1, 2, 5, 2, 5, 6, 7, 8, 9, 9, 11, 12};
            Plaintext plaintext3 = cc->MakePackedPlaintext(vectorOfInts3, 1, 1);
            auto ciphertext3 = cc->Encrypt(keyPair.publicKey, plaintext3);

            // Homomorphic multiplications (do enough to drop some levels)
            auto ciphertextMul12 = cc->EvalMult(ciphertext1, ciphertext2);
            auto ciphertextMultResult = cc->EvalMult(ciphertextMul12, ciphertext3);
            auto ciphertextMultCompressed1 = cc->Compress(ciphertextMultResult, 1);
            auto ciphertextMultCompressed2 = cc->Compress(ciphertextMultResult, 2);
            auto ciphertextSquareResult = cc->EvalSquare(ciphertext1);

            auto digits = cc->EvalFastRotationPrecompute(ciphertextMul12);
            const uint32_t M = cc->GetCyclotomicOrder();

            auto ciphertextRot1 = cc->EvalFastRotation(ciphertextMul12, 1, M, digits);
            auto ciphertextRot2 = cc->EvalRotate(ciphertextMul12, 1);

            auto ciphertextPtxtMult = cc->EvalMult(ciphertext1, plaintext2);

            auto ciphertextPtxtAdd = cc->EvalAdd(ciphertext1, plaintext2);

            // Multiplication
            std::vector<int64_t> expectedResults1 = {3, 8, 15, 32, 125, 216, 343, 512, 729, 990, 1331, 1728};
            Plaintext plaintextMult;
            cc->Decrypt(keyPair.secretKey, ciphertextMultResult, &plaintextMult);
            plaintextMult->SetLength(vectorOfInts1.size());
            auto results1 = plaintextMult->GetPackedValue();
            checkEquality(results1, expectedResults1, eps, failmsg + " EvalMult failed");

            // Squaring
            expectedResults1 = {1, 4, 9, 16, 25, 36, 49, 64, 81, 121, 121, 144};
            Plaintext plaintextSquare;
            cc->Decrypt(keyPair.secretKey, ciphertextSquareResult, &plaintextSquare);
            plaintextSquare->SetLength(vectorOfInts1.size());
            results1 = plaintextSquare->GetPackedValue();
            checkEquality(results1, expectedResults1, eps, failmsg + " EvalSquare failed");

            // Fast Rotation
            expectedResults1 = {4, 3, 16, 25, 36, 49, 64, 81, 110, 121, 144, 0};
            Plaintext plaintextRot1;
            cc->Decrypt(keyPair.secretKey, ciphertextRot1, &plaintextRot1);
            plaintextRot1->SetLength(vectorOfInts1.size());
            results1 = plaintextRot1->GetPackedValue();
            checkEquality(results1, expectedResults1, eps, failmsg + " EvalFastRotation failed");

            // Rotation
            expectedResults1 = {4, 3, 16, 25, 36, 49, 64, 81, 110, 121, 144, 0};
            Plaintext plaintextRot2;
            cc->Decrypt(keyPair.secretKey, ciphertextRot2, &plaintextRot2);
            plaintextRot2->SetLength(vectorOfInts1.size());
            results1 = plaintextRot2->GetPackedValue();
            checkEquality(results1, expectedResults1, eps, failmsg + " EvalRotate failed");

            // Multiplication by plaintext
            expectedResults1 = {3, 4, 3, 16, 25, 36, 49, 64, 81, 110, 121, 144};
            Plaintext plaintextPtxtMult;
            cc->Decrypt(keyPair.secretKey, ciphertextPtxtMult, &plaintextPtxtMult);
            plaintextPtxtMult->SetLength(vectorOfInts1.size());
            results1 = plaintextPtxtMult->GetPackedValue();
            checkEquality(results1, expectedResults1, eps, failmsg + " EvalMult with plaintext failed");

            // Addition of a plaintext
            expectedResults1 = {4, 4, 4, 8, 10, 12, 14, 16, 18, 21, 22, 24};
            Plaintext plaintextPtxtAdd;
            cc->Decrypt(keyPair.secretKey, ciphertextPtxtAdd, &plaintextPtxtAdd);
            plaintextPtxtAdd->SetLength(vectorOfInts1.size());
            results1 = plaintextPtxtAdd->GetPackedValue();
            checkEquality(results1, expectedResults1, eps, failmsg + " EvalAdd with plaintext failed");

            // Multiplication - compressed to 1
            expectedResults1 = {3, 8, 15, 32, 125, 216, 343, 512, 729, 990, 1331, 1728};
            Plaintext plaintextMultComp1;
            cc->Decrypt(keyPair.secretKey, ciphertextMultCompressed1, &plaintextMultComp1);
            plaintextMultComp1->SetLength(vectorOfInts1.size());
            results1 = plaintextMultComp1->GetPackedValue();
            checkEquality(results1, expectedResults1, eps, failmsg + " EvalMult compressed to 1 RNS limb failed");

            // Multiplication - compressed to 2
            expectedResults1 = {3, 8, 15, 32, 125, 216, 343, 512, 729, 990, 1331, 1728};
            Plaintext plaintextMultComp2;
            cc->Decrypt(keyPair.secretKey, ciphertextMultCompressed2, &plaintextMultComp2);
            plaintextMultComp2->SetLength(vectorOfInts1.size());
            results1 = plaintextMultComp2->GetPackedValue();
            checkEquality(results1, expectedResults1, eps, failmsg + " EvalMult compressed to 2 RNS limbs failed");
        } catch (std::exception& e) {
            std::cerr << "Exception thrown from " << __func__ << "(): " << e.what() << std::endl;
            // make it fail
            EXPECT_TRUE(0 == 1) << failmsg;
        } catch (...) {
            UNIT_TEST_HANDLE_ALL_EXCEPTIONS;
        }
    }

    // BFV packed encoding when the plaintext modulus t is larger than half of the first RNS modulus q0
    // (t - 1 > floor(q0/2)): every RNS limb of the encoded plaintext must hold the same integer.
    void UnitTest_PackedSmallQ0(const TEST_CASE_UTBFVRNS& testData, const std::string& failmsg = std::string()) {
        try {
            CryptoContext<Element> cc(UnitTestGenerateContext(testData.params));

            const uint64_t t = cc->GetCryptoParameters()->GetPlaintextModulus();
            const uint64_t q0 = cc->GetElementParams()->GetParams()[0]->GetModulus().ConvertToInt<uint64_t>();
            ASSERT_GT(t - 1, q0 / 2) << failmsg;  // the case under test

            auto kp = cc->KeyGen();
            const size_t n = cc->GetRingDimension();
            const int64_t ti = static_cast<int64_t>(t);
            std::mt19937_64 rng(1);
            std::vector<int64_t> a(n), b(n), sum(n), prod(n);
            for (size_t i = 0; i < n; ++i) {
                a[i] = static_cast<int64_t>(rng() % t) - ti / 2;
                b[i] = static_cast<int64_t>(rng() % t) - ti / 2;
                sum[i] = (a[i] + b[i]) % ti;
                prod[i] = static_cast<int64_t>((static_cast<int128_t>(a[i]) * b[i]) % ti);
            }
            auto pa = cc->MakePackedPlaintext(a);
            auto pb = cc->MakePackedPlaintext(b);
            auto ca = cc->Encrypt(kp.publicKey, pa);
            auto cb = cc->Encrypt(kp.publicKey, pb);

            CheckDecrypt(cc, kp.secretKey, ca, a, ti, failmsg + " Decrypt(Encrypt(a))");
            CheckDecrypt(cc, kp.secretKey, cc->Encrypt(kp.secretKey, pa), a, ti, failmsg + " Decrypt(Encrypt(sk, a))");
            CheckDecrypt(cc, kp.secretKey, cc->EvalAdd(ca, cb), sum, ti, failmsg + " EvalAdd(ct, ct)");
            CheckDecrypt(cc, kp.secretKey, cc->EvalAdd(ca, pb), sum, ti, failmsg + " EvalAdd(ct, pt)");
            CheckDecrypt(cc, kp.secretKey, cc->EvalMult(ca, pb), prod, ti, failmsg + " EvalMult(ct, pt)");
        } catch (std::exception& e) {
            std::cerr << "Exception thrown from " << __func__ << "(): " << e.what() << std::endl;
            // make it fail
            EXPECT_TRUE(0 == 1) << failmsg;
        } catch (...) {
            UNIT_TEST_HANDLE_ALL_EXCEPTIONS;
        }
    }

    // The output of EvalMultNoRelin and of the scheme-level EvalSquare without a key can be added to and subtracted
    // from regular ciphertexts and plaintexts, in either order, and multiplied by a plaintext.
    void UnitTest_NoRelinAddSub(const TEST_CASE_UTBFVRNS& testData, const std::string& failmsg = std::string()) {
        try {
            CryptoContext<Element> cc(UnitTestGenerateContext(testData.params));

            auto kp = cc->KeyGen();
            cc->EvalMultKeyGen(kp.secretKey);

            const int64_t t = static_cast<int64_t>(cc->GetCryptoParameters()->GetPlaintextModulus());
            const std::vector<int64_t> a = {1, 2, 3, 4, 5, 6, 7, 8};
            const std::vector<int64_t> sqPlusA = {2, 6, 12, 20, 30, 42, 56, 72};
            const std::vector<int64_t> sqMinusA = {0, 2, 6, 12, 20, 30, 42, 56};
            const std::vector<int64_t> aMinusSq = {0, -2, -6, -12, -20, -30, -42, -56};
            const std::vector<int64_t> cube = {1, 8, 27, 64, 125, 216, 343, 512};
            const std::vector<int64_t> cubePlusSq = {2, 12, 36, 80, 150, 252, 392, 576};
            const std::vector<int64_t> twoSqPlusA = {3, 10, 21, 36, 55, 78, 105, 136};

            auto pt = cc->MakePackedPlaintext(a);
            auto ct = cc->Encrypt(kp.publicKey, pt);
            auto ct3 = cc->EvalMultNoRelin(ct, ct);

            CheckDecrypt(cc, kp.secretKey, cc->EvalAdd(ct3, ct), sqPlusA, t, failmsg + " EvalAdd(ct3, ct)");
            CheckDecrypt(cc, kp.secretKey, cc->EvalAdd(ct, ct3), sqPlusA, t, failmsg + " EvalAdd(ct, ct3)");
            CheckDecrypt(cc, kp.secretKey, cc->EvalSub(ct3, ct), sqMinusA, t, failmsg + " EvalSub(ct3, ct)");
            CheckDecrypt(cc, kp.secretKey, cc->EvalSub(ct, ct3), aMinusSq, t, failmsg + " EvalSub(ct, ct3)");
            CheckDecrypt(cc, kp.secretKey, cc->Relinearize(cc->EvalAdd(ct3, ct)), sqPlusA, t,
                         failmsg + " Relinearize(EvalAdd(ct3, ct))");
            CheckDecrypt(cc, kp.secretKey, cc->Relinearize(cc->EvalAdd(cc->EvalAdd(ct3, ct3), ct)), twoSqPlusA, t,
                         failmsg + " Relinearize(EvalAdd(EvalAdd(ct3, ct3), ct))");

            CheckDecrypt(cc, kp.secretKey, cc->EvalAdd(ct3, pt), sqPlusA, t, failmsg + " EvalAdd(ct3, pt)");
            CheckDecrypt(cc, kp.secretKey, cc->EvalSub(ct3, pt), sqMinusA, t, failmsg + " EvalSub(ct3, pt)");
            CheckDecrypt(cc, kp.secretKey, cc->EvalSub(pt, ct3), aMinusSq, t, failmsg + " EvalSub(pt, ct3)");
            CheckDecrypt(cc, kp.secretKey, cc->EvalMult(ct3, pt), cube, t, failmsg + " EvalMult(ct3, pt)");
            CheckDecrypt(cc, kp.secretKey, cc->EvalMult(cc->EvalAdd(ct3, ct), pt), cubePlusSq, t,
                         failmsg + " EvalMult(EvalAdd(ct3, ct), pt)");

            auto sq = cc->GetScheme()->EvalSquare(ct);
            CheckDecrypt(cc, kp.secretKey, cc->EvalAdd(sq, ct), sqPlusA, t, failmsg + " EvalAdd(EvalSquare(ct), ct)");
            CheckDecrypt(cc, kp.secretKey, cc->EvalSub(ct, sq), aMinusSq, t, failmsg + " EvalSub(ct, EvalSquare(ct))");
        } catch (std::exception& e) {
            std::cerr << "Exception thrown from " << __func__ << "(): " << e.what() << std::endl;
            // make it fail
            EXPECT_TRUE(0 == 1) << failmsg;
        } catch (...) {
            UNIT_TEST_HANDLE_ALL_EXCEPTIONS;
        }
    }
};
//===========================================================================================================
TEST_P(UTBFVRNS, BFVRNS) {
    setupSignals();
    auto test = GetParam();

    switch (test.testCaseType) {
        case EVAL_FAST_ROTATION:
            UnitTest_EvalFastRotation(test, test.buildTestName());
            break;
        case COMPRESSED_BFV:
            UnitTest_CompressedBFV(test, test.buildTestName());
            break;
        case PACKED_SMALL_Q0:
            UnitTest_PackedSmallQ0(test, test.buildTestName());
            break;
        case NORELIN_ADD_SUB:
            UnitTest_NoRelinAddSub(test, test.buildTestName());
            break;
        default:
            break;
    }
}

INSTANTIATE_TEST_SUITE_P(UnitTests, UTBFVRNS, ::testing::ValuesIn(testCases), testName);
