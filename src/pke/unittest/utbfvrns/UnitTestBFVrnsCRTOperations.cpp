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

#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <random>
#include <string>
#include <vector>

#include "UnitTestCCParams.h"
#include "UnitTestCryptoContext.h"
#include "UnitTestUtils.h"
#include "cryptocontext.h"
#include "encoding/encodings.h"
#include "gen-cryptocontext.h"
#include "gtest/gtest.h"
#include "scheme/bfvrns/gen-cryptocontext-bfvrns.h"
#include "utils/debug.h"

using namespace lbcrypto;

class UTBFVRNS_CRT : public ::testing::Test {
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

void BFVrns_TestMultiplicativeDepthLimitation(MultiplicationTechnique multiplicationTechnique,
                                              uint32_t multiplicativeDepth) {
    CCParams<CryptoContextBFVRNS> parameters;
    const uint64_t ptm = 786433;

    parameters.SetPlaintextModulus(ptm);
    parameters.SetMultiplicativeDepth(multiplicativeDepth);

    parameters.SetMultiplicationTechnique(multiplicationTechnique);

    // For speed
    parameters.SetSecurityLevel(SecurityLevel::HEStd_NotSet);
    parameters.SetRingDim(32);

    CryptoContext<DCRTPoly> cryptoContext = GenCryptoContext(parameters);
    // Enable features that you wish to use
    cryptoContext->Enable(PKE);
    cryptoContext->Enable(KEYSWITCH);
    cryptoContext->Enable(LEVELEDSHE);

    // Initialize Public Key Containers
    KeyPair<DCRTPoly> keyPair;

    // Generate a public/private key pair
    keyPair = cryptoContext->KeyGen();

    // Generate the relinearization key

    cryptoContext->EvalMultKeyGen(keyPair.secretKey);

    // First plaintext vector is encoded
    std::vector<int64_t> vectorOfInts1 = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    Plaintext plaintext1 = cryptoContext->MakePackedPlaintext(vectorOfInts1);
    // Second plaintext vector is encoded
    std::vector<int64_t> vectorOfInts2 = {3, 2, 1, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    Plaintext plaintext2 = cryptoContext->MakePackedPlaintext(vectorOfInts2);

    size_t expectedResultSize =
            (vectorOfInts1.size() < vectorOfInts2.size()) ? vectorOfInts1.size() : vectorOfInts2.size();
    std::vector<int64_t> expectedResult(expectedResultSize);
    for (size_t i = 0; i < expectedResultSize; ++i) {
        expectedResult[i] = vectorOfInts1[i] * vectorOfInts2[i];
    }
    Plaintext expectedPlaintext = cryptoContext->MakePackedPlaintext(expectedResult);

    // The encoded vectors are encrypted
    auto ciphertext1 = cryptoContext->Encrypt(keyPair.publicKey, plaintext1);
    auto ciphertext2 = cryptoContext->Encrypt(keyPair.publicKey, plaintext2);

    // Homomorphic multiplications
    auto ciphertextMul12 = cryptoContext->EvalMult(ciphertext1, ciphertext2);

    // Decrypt the result of multiplications
    Plaintext plaintextMultResult;
    cryptoContext->Decrypt(keyPair.secretKey, ciphertextMul12, &plaintextMultResult);
    plaintextMultResult->SetLength(expectedResultSize);
    std::vector<int64_t> decvec = plaintextMultResult->GetPackedValue();
    Plaintext dRes = cryptoContext->MakePackedPlaintext(decvec);

    EXPECT_EQ(plaintextMultResult, expectedPlaintext);
}
TEST_F(UTBFVRNS_CRT, BFVrns_TestMultiplicativeDepthLimitation_BEHZ) {
    BFVrns_TestMultiplicativeDepthLimitation(BEHZ, 32);
    BFVrns_TestMultiplicativeDepthLimitation(BEHZ, 33);
    BFVrns_TestMultiplicativeDepthLimitation(BEHZ, 34);

    if (MATHBACKEND != 2) {
        BFVrns_TestMultiplicativeDepthLimitation(BEHZ, 65);
        BFVrns_TestMultiplicativeDepthLimitation(BEHZ, 66);
        BFVrns_TestMultiplicativeDepthLimitation(BEHZ, 67);
        BFVrns_TestMultiplicativeDepthLimitation(BEHZ, 68);
        BFVrns_TestMultiplicativeDepthLimitation(BEHZ, 99);
        BFVrns_TestMultiplicativeDepthLimitation(BEHZ, 100);
        BFVrns_TestMultiplicativeDepthLimitation(BEHZ, 101);
        BFVrns_TestMultiplicativeDepthLimitation(BEHZ, 102);
        BFVrns_TestMultiplicativeDepthLimitation(BEHZ, 132);
        BFVrns_TestMultiplicativeDepthLimitation(BEHZ, 133);
        BFVrns_TestMultiplicativeDepthLimitation(BEHZ, 134);
        BFVrns_TestMultiplicativeDepthLimitation(BEHZ, 135);
    }
}
TEST_F(UTBFVRNS_CRT, BFVrns_TestMultiplicativeDepthLimitation_HPS) {
    BFVrns_TestMultiplicativeDepthLimitation(HPS, 33);
    BFVrns_TestMultiplicativeDepthLimitation(HPS, 32);
    BFVrns_TestMultiplicativeDepthLimitation(HPS, 34);

    if (MATHBACKEND != 2) {
        BFVrns_TestMultiplicativeDepthLimitation(HPS, 65);
        BFVrns_TestMultiplicativeDepthLimitation(HPS, 66);
        BFVrns_TestMultiplicativeDepthLimitation(HPS, 67);
        BFVrns_TestMultiplicativeDepthLimitation(HPS, 68);
        BFVrns_TestMultiplicativeDepthLimitation(HPS, 99);
        BFVrns_TestMultiplicativeDepthLimitation(HPS, 100);
        BFVrns_TestMultiplicativeDepthLimitation(HPS, 101);
        BFVrns_TestMultiplicativeDepthLimitation(HPS, 102);
        BFVrns_TestMultiplicativeDepthLimitation(HPS, 132);
        BFVrns_TestMultiplicativeDepthLimitation(HPS, 133);
        BFVrns_TestMultiplicativeDepthLimitation(HPS, 134);
        BFVrns_TestMultiplicativeDepthLimitation(HPS, 135);
    }
}
TEST_F(UTBFVRNS_CRT, BFVrns_TestMultiplicativeDepthLimitation_HPSPOVERQ) {
    BFVrns_TestMultiplicativeDepthLimitation(HPSPOVERQ, 32);
    BFVrns_TestMultiplicativeDepthLimitation(HPSPOVERQ, 33);
    BFVrns_TestMultiplicativeDepthLimitation(HPSPOVERQ, 34);

    if (MATHBACKEND != 2) {
        BFVrns_TestMultiplicativeDepthLimitation(HPSPOVERQ, 65);
        BFVrns_TestMultiplicativeDepthLimitation(HPSPOVERQ, 66);
        BFVrns_TestMultiplicativeDepthLimitation(HPSPOVERQ, 67);
        BFVrns_TestMultiplicativeDepthLimitation(HPSPOVERQ, 68);
        BFVrns_TestMultiplicativeDepthLimitation(HPSPOVERQ, 99);
        BFVrns_TestMultiplicativeDepthLimitation(HPSPOVERQ, 100);
        BFVrns_TestMultiplicativeDepthLimitation(HPSPOVERQ, 134);
        BFVrns_TestMultiplicativeDepthLimitation(HPSPOVERQ, 135);
    }
}
TEST_F(UTBFVRNS_CRT, BFVrns_TestMultiplicativeDepthLimitation_HPSPOVERQLEVELED) {
    BFVrns_TestMultiplicativeDepthLimitation(HPSPOVERQLEVELED, 32);
    BFVrns_TestMultiplicativeDepthLimitation(HPSPOVERQLEVELED, 33);
    BFVrns_TestMultiplicativeDepthLimitation(HPSPOVERQLEVELED, 34);

    if (MATHBACKEND != 2) {
        BFVrns_TestMultiplicativeDepthLimitation(HPSPOVERQLEVELED, 65);
        BFVrns_TestMultiplicativeDepthLimitation(HPSPOVERQLEVELED, 66);
        BFVrns_TestMultiplicativeDepthLimitation(HPSPOVERQLEVELED, 67);
        BFVrns_TestMultiplicativeDepthLimitation(HPSPOVERQLEVELED, 68);
        BFVrns_TestMultiplicativeDepthLimitation(HPSPOVERQLEVELED, 99);
        BFVrns_TestMultiplicativeDepthLimitation(HPSPOVERQLEVELED, 100);
        BFVrns_TestMultiplicativeDepthLimitation(HPSPOVERQLEVELED, 134);
        BFVrns_TestMultiplicativeDepthLimitation(HPSPOVERQLEVELED, 135);
    }
}

// EvalMult and EvalSquare for the largest plaintext modulus of ptmBits bits and CRT moduli of dcrtBits bits. The CRT
// moduli are the largest primes of dcrtBits bits, so for ptmBits = dcrtBits the plaintext modulus is taken below them
void BFVrns_TestMultLargePlaintextModulus(MultiplicationTechnique technique, uint32_t ptmBits, uint32_t dcrtBits,
                                          KeySwitchTechnique ksTech = BV) {
    const uint32_t ringDim = 1 << 10;
    NativeInteger t = LastPrime<NativeInteger>(ptmBits, 2 * ringDim);
    for (uint32_t i = 0; ptmBits == dcrtBits && i < 8; ++i)
        t = PreviousPrime<NativeInteger>(t, 2 * ringDim);
    const uint64_t ptm = t.ConvertToInt<uint64_t>();

    CCParams<CryptoContextBFVRNS> parameters;
    parameters.SetPlaintextModulus(ptm);
    parameters.SetMultiplicativeDepth(1);
    parameters.SetScalingModSize(dcrtBits);
    parameters.SetMultiplicationTechnique(technique);
    parameters.SetKeySwitchTechnique(ksTech);
    parameters.SetSecurityLevel(SecurityLevel::HEStd_NotSet);
    parameters.SetRingDim(ringDim);

    CryptoContext<DCRTPoly> cryptoContext = GenCryptoContext(parameters);
    cryptoContext->Enable(PKE);
    cryptoContext->Enable(KEYSWITCH);
    cryptoContext->Enable(LEVELEDSHE);

    KeyPair<DCRTPoly> keyPair = cryptoContext->KeyGen();
    cryptoContext->EvalMultKeyGen(keyPair.secretKey);

    auto centered = [ptm](const NativeInteger& v) {
        const uint64_t u = v.ConvertToInt<uint64_t>();
        return (u > ptm / 2) ? -static_cast<int64_t>(ptm - u) : static_cast<int64_t>(u);
    };

    std::mt19937_64 rng(1);
    std::vector<int64_t> vectorOfInts1(ringDim), vectorOfInts2(ringDim), product(ringDim), square(ringDim);
    for (uint32_t i = 0; i < ringDim; ++i) {
        const NativeInteger a(rng() % ptm), b(rng() % ptm);
        vectorOfInts1[i] = centered(a);
        vectorOfInts2[i] = centered(b);
        product[i] = centered(a.ModMul(b, t));
        square[i] = centered(a.ModMul(a, t));
    }

    auto ciphertext1 = cryptoContext->Encrypt(keyPair.publicKey, cryptoContext->MakePackedPlaintext(vectorOfInts1));
    auto ciphertext2 = cryptoContext->Encrypt(keyPair.publicKey, cryptoContext->MakePackedPlaintext(vectorOfInts2));

    Plaintext result;
    uint32_t wrong = 0;
    cryptoContext->Decrypt(keyPair.secretKey, cryptoContext->EvalMult(ciphertext1, ciphertext2), &result);
    for (uint32_t i = 0; i < ringDim; ++i)
        wrong += (result->GetPackedValue()[i] != product[i]);
    EXPECT_EQ(wrong, 0U) << technique << " EvalMult fails for t = " << ptm << " and CRT moduli of " << dcrtBits
                         << " bits";

    wrong = 0;
    cryptoContext->Decrypt(keyPair.secretKey, cryptoContext->EvalSquare(ciphertext1), &result);
    for (uint32_t i = 0; i < ringDim; ++i)
        wrong += (result->GetPackedValue()[i] != square[i]);
    EXPECT_EQ(wrong, 0U) << technique << " EvalSquare fails for t = " << ptm << " and CRT moduli of " << dcrtBits
                         << " bits";
}

TEST_F(UTBFVRNS_CRT, BFVrns_HPSMult_LargePlaintextModulus) {
    BFVrns_TestMultLargePlaintextModulus(HPS, 57, 60);
    BFVrns_TestMultLargePlaintextModulus(HPS, 26, 30);
}

TEST_F(UTBFVRNS_CRT, BFVrns_BEHZMult_LargePlaintextModulus) {
    BFVrns_TestMultLargePlaintextModulus(BEHZ, 37, 40);
    BFVrns_TestMultLargePlaintextModulus(BEHZ, 27, 30);
}

TEST_F(UTBFVRNS_CRT, BFVrns_HPSMult_60BitPlaintextModulus) {
    BFVrns_TestMultLargePlaintextModulus(HPS, 60, 60);
    BFVrns_TestMultLargePlaintextModulus(HPSPOVERQ, 60, 60);
    BFVrns_TestMultLargePlaintextModulus(HPSPOVERQLEVELED, 60, 60);
    BFVrns_TestMultLargePlaintextModulus(HPSPOVERQLEVELED, 60, 60, HYBRID);
}

// Packed encoding, encryption and operations with a plaintext for a plaintext modulus above half of the first CRT modulus
void BFVrns_TestPackedLargePlaintextModulus(uint64_t ptm, uint32_t dcrtBits) {
    const uint32_t ringDim = 1 << 10;
    const NativeInteger t(ptm);

    CCParams<CryptoContextBFVRNS> parameters;
    parameters.SetPlaintextModulus(ptm);
    parameters.SetMultiplicativeDepth(1);
    parameters.SetScalingModSize(dcrtBits);
    parameters.SetSecurityLevel(SecurityLevel::HEStd_NotSet);
    parameters.SetRingDim(ringDim);

    CryptoContext<DCRTPoly> cryptoContext = GenCryptoContext(parameters);
    cryptoContext->Enable(PKE);
    cryptoContext->Enable(LEVELEDSHE);

    const uint64_t q0 = cryptoContext->GetElementParams()->GetParams()[0]->GetModulus().ConvertToInt<uint64_t>();
    ASSERT_GT(ptm - 1, q0 / 2);

    KeyPair<DCRTPoly> keyPair = cryptoContext->KeyGen();

    auto centered = [ptm](const NativeInteger& v) {
        const uint64_t u = v.ConvertToInt<uint64_t>();
        return (u > ptm / 2) ? -static_cast<int64_t>(ptm - u) : static_cast<int64_t>(u);
    };

    std::mt19937_64 rng(1);
    std::vector<int64_t> vectorOfInts1(ringDim), vectorOfInts2(ringDim), sum(ringDim), product(ringDim);
    for (uint32_t i = 0; i < ringDim; ++i) {
        const NativeInteger a(rng() % ptm), b(rng() % ptm);
        vectorOfInts1[i] = centered(a);
        vectorOfInts2[i] = centered(b);
        sum[i] = centered(a.ModAdd(b, t));
        product[i] = centered(a.ModMul(b, t));
    }

    auto ciphertext = cryptoContext->Encrypt(keyPair.publicKey, cryptoContext->MakePackedPlaintext(vectorOfInts1));
    auto plaintext = cryptoContext->MakePackedPlaintext(vectorOfInts2);

    Plaintext result;
    cryptoContext->Decrypt(keyPair.secretKey, ciphertext, &result);
    EXPECT_EQ(result->GetPackedValue(), vectorOfInts1) << "Decrypt fails for t = " << ptm << " and q0 = " << q0;

    cryptoContext->Decrypt(keyPair.secretKey, cryptoContext->EvalAdd(ciphertext, plaintext), &result);
    EXPECT_EQ(result->GetPackedValue(), sum) << "EvalAdd with a plaintext fails for t = " << ptm << " and q0 = " << q0;

    cryptoContext->Decrypt(keyPair.secretKey, cryptoContext->EvalMult(ciphertext, plaintext), &result);
    EXPECT_EQ(result->GetPackedValue(), product)
            << "EvalMult with a plaintext fails for t = " << ptm << " and q0 = " << q0;
}

TEST_F(UTBFVRNS_CRT, BFVrns_PackedEncoding_LargePlaintextModulus) {
    BFVrns_TestPackedLargePlaintextModulus(864691128459460609ULL, 60);
}

// Compress has to keep enough towers for the rounding noise it adds: with 40-bit moduli and a 35-bit plaintext
// modulus one tower is not enough
TEST_F(UTBFVRNS_CRT, BFVrns_Compress_TowersLeft) {
    const uint32_t ringDim = 1 << 10;
    const uint64_t ptm = 34359214081;

    CCParams<CryptoContextBFVRNS> parameters;
    parameters.SetPlaintextModulus(ptm);
    parameters.SetMultiplicativeDepth(2);
    parameters.SetScalingModSize(40);
    parameters.SetSecurityLevel(SecurityLevel::HEStd_NotSet);
    parameters.SetRingDim(ringDim);

    CryptoContext<DCRTPoly> cryptoContext = GenCryptoContext(parameters);
    cryptoContext->Enable(PKE);
    cryptoContext->Enable(LEVELEDSHE);

    KeyPair<DCRTPoly> keyPair = cryptoContext->KeyGen();

    std::mt19937_64 rng(1);
    std::vector<int64_t> vectorOfInts(ringDim);
    for (auto& v : vectorOfInts)
        v = static_cast<int64_t>(rng() % ptm) - static_cast<int64_t>(ptm / 2);

    auto ciphertext = cryptoContext->Encrypt(keyPair.publicKey, cryptoContext->MakePackedPlaintext(vectorOfInts));

    EXPECT_THROW(cryptoContext->Compress(ciphertext, 1), OpenFHEException);

    Plaintext result;
    cryptoContext->Decrypt(keyPair.secretKey, cryptoContext->Compress(ciphertext, 2), &result);
    EXPECT_EQ(result->GetPackedValue(), vectorOfInts);
}

// Decrypt after Compress rounds t*x/q0 with NativePoly::MultiplyAndRound, which has to be exact for a large plaintext modulus
TEST_F(UTBFVRNS_CRT, BFVrns_Compress_LargePlaintextModulus) {
    const uint32_t ringDim = 1 << 10;
    for (uint64_t ptm : {9007199255658497ULL, 288230376147386369ULL}) {
        CCParams<CryptoContextBFVRNS> parameters;
        parameters.SetPlaintextModulus(ptm);
        parameters.SetMultiplicativeDepth(3);
        parameters.SetSecurityLevel(SecurityLevel::HEStd_NotSet);
        parameters.SetRingDim(ringDim);

        CryptoContext<DCRTPoly> cryptoContext = GenCryptoContext(parameters);
        cryptoContext->Enable(PKE);
        cryptoContext->Enable(LEVELEDSHE);

        KeyPair<DCRTPoly> keyPair = cryptoContext->KeyGen();

        std::mt19937_64 rng(1);
        std::vector<int64_t> vectorOfInts(ringDim);
        for (auto& v : vectorOfInts)
            v = static_cast<int64_t>(rng() % ptm) - static_cast<int64_t>(ptm / 2);

        auto ciphertext = cryptoContext->Encrypt(keyPair.publicKey, cryptoContext->MakePackedPlaintext(vectorOfInts));

        Plaintext result;
        cryptoContext->Decrypt(keyPair.secretKey, cryptoContext->Compress(ciphertext, 2), &result);
        EXPECT_EQ(result->GetPackedValue(), vectorOfInts) << "Decrypt after Compress fails for t = " << ptm;
    }
}

// Decrypt of a compressed ciphertext keeps the fraction 1 - t/q0 of the noise budget, so Compress is limited to
// plaintext moduli of at most half of the CRT moduli
TEST_F(UTBFVRNS_CRT, BFVrns_Compress_PlaintextModulusLimit) {
    const uint32_t ringDim = 1 << 10;
    NativeInteger t = LastPrime<NativeInteger>(60, 2 * ringDim);
    for (uint32_t i = 0; i < 8; ++i)
        t = PreviousPrime<NativeInteger>(t, 2 * ringDim);
    const uint64_t ptm = t.ConvertToInt<uint64_t>();

    CCParams<CryptoContextBFVRNS> parameters;
    parameters.SetPlaintextModulus(ptm);
    parameters.SetMultiplicativeDepth(2);
    parameters.SetSecurityLevel(SecurityLevel::HEStd_NotSet);
    parameters.SetRingDim(ringDim);

    CryptoContext<DCRTPoly> cryptoContext = GenCryptoContext(parameters);
    cryptoContext->Enable(PKE);
    cryptoContext->Enable(LEVELEDSHE);
    ASSERT_GE(cryptoContext->GetElementParams()->GetParams().size(), 3U);

    KeyPair<DCRTPoly> keyPair = cryptoContext->KeyGen();

    std::mt19937_64 rng(1);
    std::vector<int64_t> vectorOfInts(ringDim);
    for (auto& v : vectorOfInts)
        v = static_cast<int64_t>(rng() % ptm) - static_cast<int64_t>(ptm / 2);

    auto ciphertext = cryptoContext->Encrypt(keyPair.publicKey, cryptoContext->MakePackedPlaintext(vectorOfInts));

    EXPECT_THROW(cryptoContext->Compress(ciphertext, 2), OpenFHEException);
    EXPECT_THROW(cryptoContext->Compress(ciphertext, 1), OpenFHEException);

    Plaintext result;
    cryptoContext->Decrypt(keyPair.secretKey, ciphertext, &result);
    EXPECT_EQ(result->GetPackedValue(), vectorOfInts);
}

#if NATIVEINT == 64
// BEHZ decryption works modulo t * 2^26 in native integers, so the plaintext modulus has at most 37 bits
TEST_F(UTBFVRNS_CRT, BFVrns_BEHZ_PlaintextModulusLimit) {
    const uint32_t ringDim = 1 << 10;

    auto parameters = [](uint64_t ptm) {
        CCParams<CryptoContextBFVRNS> p;
        p.SetPlaintextModulus(ptm);
        p.SetMultiplicativeDepth(1);
        p.SetMultiplicationTechnique(BEHZ);
        p.SetSecurityLevel(SecurityLevel::HEStd_NotSet);
        p.SetRingDim(ringDim);
        return p;
    };

    const NativeInteger t = LastPrime<NativeInteger>(37, 2 * ringDim);
    const uint64_t ptm = t.ConvertToInt<uint64_t>();

    CryptoContext<DCRTPoly> cryptoContext = GenCryptoContext(parameters(ptm));
    cryptoContext->Enable(PKE);
    cryptoContext->Enable(KEYSWITCH);
    cryptoContext->Enable(LEVELEDSHE);

    KeyPair<DCRTPoly> keyPair = cryptoContext->KeyGen();
    cryptoContext->EvalMultKeyGen(keyPair.secretKey);

    auto centered = [ptm](const NativeInteger& v) {
        const uint64_t u = v.ConvertToInt<uint64_t>();
        return (u > ptm / 2) ? -static_cast<int64_t>(ptm - u) : static_cast<int64_t>(u);
    };

    std::mt19937_64 rng(1);
    std::vector<int64_t> vectorOfInts1(ringDim), vectorOfInts2(ringDim), product(ringDim);
    for (uint32_t i = 0; i < ringDim; ++i) {
        const NativeInteger a(rng() % ptm), b(rng() % ptm);
        vectorOfInts1[i] = centered(a);
        vectorOfInts2[i] = centered(b);
        product[i] = centered(a.ModMul(b, t));
    }

    auto ciphertext1 = cryptoContext->Encrypt(keyPair.publicKey, cryptoContext->MakePackedPlaintext(vectorOfInts1));
    auto ciphertext2 = cryptoContext->Encrypt(keyPair.publicKey, cryptoContext->MakePackedPlaintext(vectorOfInts2));

    Plaintext result;
    cryptoContext->Decrypt(keyPair.secretKey, ciphertext1, &result);
    EXPECT_EQ(result->GetPackedValue(), vectorOfInts1) << "BEHZ Decrypt fails for t = " << ptm;

    cryptoContext->Decrypt(keyPair.secretKey, cryptoContext->EvalMult(ciphertext1, ciphertext2), &result);
    EXPECT_EQ(result->GetPackedValue(), product) << "BEHZ EvalMult fails for t = " << ptm;

    EXPECT_THROW(GenCryptoContext(parameters(1ULL << 37)), OpenFHEException);
    EXPECT_THROW(GenCryptoContext(parameters(LastPrime<NativeInteger>(38, 2 * ringDim).ConvertToInt<uint64_t>())),
                 OpenFHEException);
}
#endif

// The scheme-level Decrypt returns coefficients in [0, t): an encryption of 0 decrypts to 0 and never to t
TEST_F(UTBFVRNS_CRT, BFVrns_Decrypt_Zero) {
    for (auto technique : {BEHZ, HPS, HPSPOVERQ, HPSPOVERQLEVELED}) {
        for (uint64_t ptm : {65537, 65536}) {
            CCParams<CryptoContextBFVRNS> parameters;
            parameters.SetPlaintextModulus(ptm);
            parameters.SetMultiplicativeDepth(2);
            parameters.SetMultiplicationTechnique(technique);
            parameters.SetSecurityLevel(SecurityLevel::HEStd_NotSet);
            parameters.SetRingDim(1 << 10);

            CryptoContext<DCRTPoly> cryptoContext = GenCryptoContext(parameters);
            cryptoContext->Enable(PKE);
            KeyPair<DCRTPoly> keyPair = cryptoContext->KeyGen();

            ConstCiphertext<DCRTPoly> ciphertext = cryptoContext->Encrypt(
                    keyPair.publicKey, cryptoContext->MakeCoefPackedPlaintext(std::vector<int64_t>{0}));
            NativePoly result;
            cryptoContext->GetScheme()->Decrypt(ciphertext, keyPair.secretKey, &result);

            uint32_t nonZero = 0;
            for (uint32_t i = 0; i < result.GetLength(); ++i)
                nonZero += (result[i] != NativeInteger(0));
            EXPECT_EQ(nonZero, 0U) << technique << " Decrypt of an encryption of 0 fails for t = " << ptm;
        }
    }
}

// The plaintext modulus has to be smaller than every CRT modulus and, with EXTENDED encryption, than the modulus that
// encryption adds to them, which is the prime that follows the last CRT modulus
TEST_F(UTBFVRNS_CRT, BFVrns_PlaintextModulus_CRTModuli) {
    const uint32_t ringDim = 1 << 10;
    const uint32_t dcrtBits = 30;

    for (auto technique : {BEHZ, HPS, HPSPOVERQ, HPSPOVERQLEVELED}) {
        auto parameters = [technique](const NativeInteger& ptm, EncryptionTechnique encryption) {
            CCParams<CryptoContextBFVRNS> p;
            p.SetPlaintextModulus(ptm.ConvertToInt<uint64_t>());
            p.SetMultiplicativeDepth(1);
            p.SetScalingModSize(dcrtBits);
            p.SetMultiplicationTechnique(technique);
            p.SetEncryptionTechnique(encryption);
            p.SetSecurityLevel(SecurityLevel::HEStd_NotSet);
            p.SetRingDim(ringDim);
            return p;
        };

        const NativeInteger q0 = LastPrime<NativeInteger>(dcrtBits, 2 * ringDim);
        EXPECT_THROW(GenCryptoContext(parameters(q0, STANDARD)), OpenFHEException) << technique;
        EXPECT_THROW(GenCryptoContext(parameters(NativeInteger(uint64_t{1} << dcrtBits), STANDARD)), OpenFHEException)
                << technique;

        NativeInteger t = q0;
        for (uint32_t i = 0; i < 20; ++i)
            t = PreviousPrime<NativeInteger>(t, 2 * ringDim);
        const NativeInteger qLast =
                GenCryptoContext(parameters(t, STANDARD))->GetElementParams()->GetParams().back()->GetModulus();
        t = PreviousPrime<NativeInteger>(qLast, 2 * ringDim);
        const uint64_t ptm = t.ConvertToInt<uint64_t>();

        EXPECT_THROW(GenCryptoContext(parameters(t, EXTENDED)), OpenFHEException) << technique;

        CryptoContext<DCRTPoly> cryptoContext = GenCryptoContext(parameters(t, STANDARD));
        cryptoContext->Enable(PKE);
        cryptoContext->Enable(KEYSWITCH);
        cryptoContext->Enable(LEVELEDSHE);
        ASSERT_EQ(cryptoContext->GetElementParams()->GetParams().back()->GetModulus(), qLast);

        KeyPair<DCRTPoly> keyPair = cryptoContext->KeyGen();
        cryptoContext->EvalMultKeyGen(keyPair.secretKey);

        auto centered = [ptm](const NativeInteger& v) {
            const uint64_t u = v.ConvertToInt<uint64_t>();
            return (u > ptm / 2) ? -static_cast<int64_t>(ptm - u) : static_cast<int64_t>(u);
        };

        std::mt19937_64 rng(1);
        std::vector<int64_t> vectorOfInts(ringDim), square(ringDim);
        for (uint32_t i = 0; i < ringDim; ++i) {
            const NativeInteger a(rng() % ptm);
            vectorOfInts[i] = centered(a);
            square[i] = centered(a.ModMul(a, t));
        }

        auto ciphertext = cryptoContext->Encrypt(keyPair.publicKey, cryptoContext->MakePackedPlaintext(vectorOfInts));

        Plaintext result;
        cryptoContext->Decrypt(keyPair.secretKey, ciphertext, &result);
        EXPECT_EQ(result->GetPackedValue(), vectorOfInts) << technique << " Decrypt fails for t = " << ptm;

        cryptoContext->Decrypt(keyPair.secretKey, cryptoContext->EvalMult(ciphertext, ciphertext), &result);
        EXPECT_EQ(result->GetPackedValue(), square) << technique << " EvalMult fails for t = " << ptm;
    }
}

TEST_F(UTBFVRNS_CRT, BFVrns_FastBaseConvqToBskMontgomery) {
    UnitTestCCParams parameters;
    parameters.schemeId = BFVRNS_SCHEME;
    parameters.plaintextModulus = 65537;
    parameters.standardDeviation = 3.19;
    parameters.maxRelinSkDeg = 2;
    parameters.scalTech = NORESCALE;
    parameters.numLargeDigits = 0;
    parameters.multiplicativeDepth = 2;
    parameters.scalingModSize = 60;
    parameters.ksTech = BV;
    parameters.digitSize = 20;
    parameters.securityLevel = HEStd_NotSet;
    parameters.ringDimension = 8;
    parameters.firstModSize = 60;
    parameters.batchSize = 8;
    parameters.secretKeyDist = UNIFORM_TERNARY;
    parameters.multiplicationTechnique = BEHZ;

    CryptoContext<Element> cc(UnitTestGenerateContext(parameters));

    const std::shared_ptr<ILDCRTParams<BigInteger>> params = cc->GetCryptoParameters()->GetElementParams();

    const auto cryptoParams = std::dynamic_pointer_cast<CryptoParametersBFVRNS>(cc->GetCryptoParameters());

    // Generate the element "a" of the public key
    DCRTPoly a(params, Format::EVALUATION);

    uint32_t m1 = 16;
    NativeInteger modulus0 = 1152921504606846577;
    NativeInteger modulus1 = 1152921504606846097;
    NativeInteger rootOfUnity0(RootOfUnity(m1, modulus0));
    NativeInteger rootOfUnity1(RootOfUnity(m1, modulus1));

    ILNativeParams polyParams0(m1, modulus0, rootOfUnity0);
    ILNativeParams polyParams1(m1, modulus1, rootOfUnity1);
    auto x0p = std::make_shared<ILNativeParams>(polyParams0);
    auto x1p = std::make_shared<ILNativeParams>(polyParams1);

    NativePoly poly0(x0p, Format::EVALUATION);
    NativePoly poly1(x1p, Format::EVALUATION);
    poly0 = {611651427055975783, 739811248882229946, 790810915716521716, 536363726228107588,
             647651536262422014, 322042217691169971, 138609670727909932, 793736138075446811};
    poly1 = {846754661443099927,  602279558317502186, 342175723088143584, 904036735987820179,
             1124341799555345257, 885339199454111253, 417243638107713607, 548811148460128084};

    a.SetElementAtIndex(0, poly0);
    a.SetElementAtIndex(1, poly1);

    a.FastBaseConvqToBskMontgomery(
            cryptoParams->GetParamsQBsk(), cryptoParams->GetModuliQ(), cryptoParams->GetModuliBsk(),
            cryptoParams->GetModbskBarrettMu(), cryptoParams->GetmtildeQHatInvModq(),
            cryptoParams->GetmtildeQHatInvModqPrecon(), cryptoParams->GetQHatModbsk(), cryptoParams->GetQHatModmtilde(),
            cryptoParams->GetQModbsk(), cryptoParams->GetQModbskPrecon(), cryptoParams->GetNegQInvModmtilde(),
            cryptoParams->GetmtildeInvModbsk(), cryptoParams->GetmtildeInvModbskPrecon());

    NativeInteger modulus2 = 1152921504606845777;
    NativeInteger modulus3 = 1152921504606845473;
    NativeInteger modulus4 = 1152921504606844913;
    NativeInteger rootOfUnity2(RootOfUnity(m1, modulus2));
    NativeInteger rootOfUnity3(RootOfUnity(m1, modulus3));
    NativeInteger rootOfUnity4(RootOfUnity(m1, modulus4));

    ILNativeParams polyParams2(m1, modulus2, rootOfUnity2);
    ILNativeParams polyParams3(m1, modulus3, rootOfUnity3);
    ILNativeParams polyParams4(m1, modulus4, rootOfUnity4);
    auto x2p = std::make_shared<ILNativeParams>(polyParams2);
    auto x3p = std::make_shared<ILNativeParams>(polyParams3);
    auto x4p = std::make_shared<ILNativeParams>(polyParams4);
    NativePoly ans0(x0p, Format::EVALUATION);
    NativePoly ans1(x1p, Format::EVALUATION);
    NativePoly ans2(x2p, Format::EVALUATION);
    NativePoly ans3(x3p, Format::EVALUATION);
    NativePoly ans4(x4p, Format::EVALUATION);
    ans0 = {611651427055975783, 739811248882229946, 790810915716521716, 536363726228107588,
            647651536262422014, 322042217691169971, 138609670727909932, 793736138075446811};
    ans1 = {846754661443099927,  602279558317502186, 342175723088143584, 904036735987820179,
            1124341799555345257, 885339199454111253, 417243638107713607, 548811148460128084};
    ans2 = {524228833460429474, 692928367413813885, 465662343623521646, 107498520099165490,
            81602760285107383,  482417615916109741, 249076385001962496, 719980682178715834};
    ans3 = {474506930637362424, 723790960760608304, 7991172453764409,   738286918217632692,
            933904287195446155, 98490114749039532,  293617451261147895, 1050780276990075548};
    ans4 = {612459830520599999, 273948808875966259, 276211279884817131,  805184382328000673,
            605603488049806384, 756318612975583592, 1014214483788531002, 480836070509458175};

    EXPECT_EQ(a.GetElementAtIndex(0), ans0);
    EXPECT_EQ(a.GetElementAtIndex(1), ans1);
    EXPECT_EQ(a.GetElementAtIndex(2), ans2);
    EXPECT_EQ(a.GetElementAtIndex(3), ans3);
    EXPECT_EQ(a.GetElementAtIndex(4), ans4);
}

// TODO (dsuponit): review and fix multiple errors in this file
TEST_F(UTBFVRNS_CRT, BFVrns_FastExpandCRTBasisPloverQ) {
    CCParams<CryptoContextBFVRNS> parameters;
    parameters.SetPlaintextModulus(65537);
    parameters.SetRingDim(8);
    parameters.SetMultiplicativeDepth(2);
    parameters.SetDigitSize(20);
    parameters.SetBatchSize(8);
    parameters.SetSecurityLevel(HEStd_NotSet);
    parameters.SetMultiplicationTechnique(HPSPOVERQ);

    CryptoContext<DCRTPoly> cc = GenCryptoContext(parameters);

    const std::shared_ptr<ILDCRTParams<BigInteger>> params = cc->GetCryptoParameters()->GetElementParams();

    const auto cryptoParamsBFVrns = std::dynamic_pointer_cast<CryptoParametersBFVRNS>(cc->GetCryptoParameters());

    size_t sizeQ = 2;

    // Generate the element "a" of the public key
    DCRTPoly a(params, Format::COEFFICIENT);

    uint32_t m1 = 16;
    NativeInteger modulus0 = NativeInteger("1152921504606846577");
    NativeInteger modulus1 = NativeInteger("1152921504606846097");
    NativeInteger rootOfUnity0(RootOfUnity(m1, modulus0));
    NativeInteger rootOfUnity1(RootOfUnity(m1, modulus1));

    ILNativeParams polyParams0(m1, modulus0, rootOfUnity0);
    ILNativeParams polyParams1(m1, modulus1, rootOfUnity1);
    auto x0p = std::make_shared<ILNativeParams>(polyParams0);
    auto x1p = std::make_shared<ILNativeParams>(polyParams1);

    NativePoly poly0(x0p, Format::COEFFICIENT);
    NativePoly poly1(x1p, Format::COEFFICIENT);
    poly0 = {242947838436205858, 458804958636264704, 813208723994158017, 738376275125875131,
             269337450701982501, 633721177525656427, 406635995163024073, 763204304316606329};
    poly1 = {1024863409567898083, 845721255474383902,  537504300724180111, 1018489837930110795,
             112800627588840746,  1119710169440476902, 77894506676832730,  34149187620514595};

    a.SetElementAtIndex(0, poly0);
    a.SetElementAtIndex(1, poly1);

    auto param1 = cryptoParamsBFVrns->GetParamsQlRl(sizeQ - 1);
    auto param2 = cryptoParamsBFVrns->GetParamsRl(sizeQ - 1);
    auto param3 = cryptoParamsBFVrns->GetParamsQl(sizeQ - 1);
    auto param4 = cryptoParamsBFVrns->GetmNegRlQHatInvModq(sizeQ - 1);
    auto param5 = cryptoParamsBFVrns->GetmNegRlQHatInvModqPrecon(sizeQ - 1);
    auto param6 = cryptoParamsBFVrns->GetqInvModr();
    auto param7 = cryptoParamsBFVrns->GetModrBarrettMu();
    auto param8 = cryptoParamsBFVrns->GetRlHatInvModr(sizeQ - 1);
    auto param9 = cryptoParamsBFVrns->GetRlHatInvModrPrecon(sizeQ - 1);
    auto param10 = cryptoParamsBFVrns->GetRlHatModq(sizeQ - 1);
    auto param11 = cryptoParamsBFVrns->GetalphaRlModq(sizeQ - 1);
    auto param12 = cryptoParamsBFVrns->GetModqBarrettMu();
    auto param13 = cryptoParamsBFVrns->GetrInv();
    DCRTPoly::CRTBasisExtensionPrecomputations basisPQ(param1, param2, param3, param4, param5, param6, param7, param8,
                                                       param9, param10, param11, param12, param13);

    a.FastExpandCRTBasisPloverQ(basisPQ);

    NativeInteger modulus2 = NativeInteger("1152921504606845777");
    NativeInteger modulus3 = NativeInteger("1152921504606845473");
    NativeInteger rootOfUnity2(RootOfUnity(m1, modulus2));
    NativeInteger rootOfUnity3(RootOfUnity(m1, modulus3));

    ILNativeParams polyParams2(m1, modulus2, rootOfUnity2);
    ILNativeParams polyParams3(m1, modulus3, rootOfUnity3);
    auto x2p = std::make_shared<ILNativeParams>(polyParams2);
    auto x3p = std::make_shared<ILNativeParams>(polyParams3);
    NativePoly ans0(x0p, Format::COEFFICIENT);
    NativePoly ans1(x1p, Format::COEFFICIENT);
    NativePoly ans2(x2p, Format::COEFFICIENT);
    NativePoly ans3(x3p, Format::COEFFICIENT);

    ans0 = {805568738929329615, 1078766251747424581, 785656076316475931, 599125608237504783,
            541576441836927289, 152721755350883625,  574857357780891059, 1081393409810468824};
    ans1 = {434562805454153183, 312761043978375122, 509951653046700585, 879239171041671807,
            385039618723450974, 638710747265582660, 246115869294473636, 352338293114574370};
    ans2 = {955839852875274613,  186398073668078475, 710455872402389880, 1065981546244475423,
            1049296073052489282, 578396240339812091, 26954876970280154,  1019223053257416911};
    ans3 = {874592295621923163, 585167928946466636, 612704504638527026, 551633899923050544,
            758002500979691773, 694035684451390661, 625796987487151014, 96319544173820806};

    EXPECT_EQ(a.GetElementAtIndex(0), ans0);
    EXPECT_EQ(a.GetElementAtIndex(1), ans1);
    EXPECT_EQ(a.GetElementAtIndex(2), ans2);
    EXPECT_EQ(a.GetElementAtIndex(3), ans3);
}

TEST_F(UTBFVRNS_CRT, BFVrns_SwitchCRTBasis) {
    CCParams<CryptoContextBFVRNS> parameters;
    uint32_t ptm = 1 << 31;
    parameters.SetPlaintextModulus(ptm);
    parameters.SetMultiplicativeDepth(7);
    parameters.SetMaxRelinSkDeg(8);
    parameters.SetScalingModSize(60);
    parameters.SetMultiplicationTechnique(HPS);

    CryptoContext<DCRTPoly> cryptoContext = GenCryptoContext(parameters);

    const std::shared_ptr<ILDCRTParams<BigInteger>> params = cryptoContext->GetCryptoParameters()->GetElementParams();

    const auto cryptoParamsBFVrns =
            std::dynamic_pointer_cast<CryptoParametersBFVRNS>(cryptoContext->GetCryptoParameters());

    const std::shared_ptr<ILDCRTParams<BigInteger>> paramsR = cryptoParamsBFVrns->GetParamsRl();

    typename DCRTPoly::DugType dug;

    // Generate the element "a" of the public key
    const DCRTPoly a(dug, params, Format::COEFFICIENT);

    Poly resultA = a.CRTInterpolate();

    const DCRTPoly b = a.SwitchCRTBasis(paramsR, cryptoParamsBFVrns->GetQlHatInvModq(),
                                        cryptoParamsBFVrns->GetQlHatInvModqPrecon(), cryptoParamsBFVrns->GetQlHatModr(),
                                        cryptoParamsBFVrns->GetalphaQlModr(), cryptoParamsBFVrns->GetModrBarrettMu(),
                                        cryptoParamsBFVrns->GetqInv());

    Poly resultB = b.CRTInterpolate();

    BigInteger A0 = resultA.at(0);

    if (A0 > (params->GetModulus() >> 1))
        A0 = params->GetModulus() - A0;

    BigInteger B0 = resultB.at(0);

    if (B0 > (paramsR->GetModulus() >> 1))
        B0 = paramsR->GetModulus() - B0;

    EXPECT_EQ(A0, B0) << "SwitchCRTBasis produced incorrect results";
}

// TESTING POLYNOMIAL MULTIPLICATION - ONE TERM IS CONSTANT POLYNOMIAL
TEST_F(UTBFVRNS_CRT, BFVrns_Mult_by_Constant) {
    CCParams<CryptoContextBFVRNS> parameters;
    uint32_t ptm = 1 << 15;
    parameters.SetPlaintextModulus(ptm);
    parameters.SetScalingModSize(60);
    parameters.SetMultiplicationTechnique(HPS);

    CryptoContext<DCRTPoly> cryptoContext = GenCryptoContext(parameters);

    const std::shared_ptr<ILDCRTParams<BigInteger>> paramsQ = cryptoContext->GetCryptoParameters()->GetElementParams();

    const auto cryptoParamsBFVrns =
            std::dynamic_pointer_cast<CryptoParametersBFVRNS>(cryptoContext->GetCryptoParameters());

    const std::shared_ptr<ILDCRTParams<BigInteger>> paramsR = cryptoParamsBFVrns->GetParamsRl();

    const std::shared_ptr<ILDCRTParams<BigInteger>> paramsQR = cryptoParamsBFVrns->GetParamsQlRl();

    typename DCRTPoly::DugType dug;

    // Generate uninform element
    DCRTPoly a(dug, paramsQ, Format::COEFFICIENT);

    // Generate constant element
    DCRTPoly b(paramsQ, Format::COEFFICIENT, true);
    b = b + (uint64_t)1976860313128;
    b = b.Negate();

    Poly aPoly = a.CRTInterpolate();

    Poly bPoly = b.CRTInterpolate();

    a.ExpandCRTBasis(paramsQR, paramsR, cryptoParamsBFVrns->GetQlHatInvModq(),
                     cryptoParamsBFVrns->GetQlHatInvModqPrecon(), cryptoParamsBFVrns->GetQlHatModr(),
                     cryptoParamsBFVrns->GetalphaQlModr(), cryptoParamsBFVrns->GetModrBarrettMu(),
                     cryptoParamsBFVrns->GetqInv(), Format::EVALUATION);

    b.ExpandCRTBasis(paramsQR, paramsR, cryptoParamsBFVrns->GetQlHatInvModq(),
                     cryptoParamsBFVrns->GetQlHatInvModqPrecon(), cryptoParamsBFVrns->GetQlHatModr(),
                     cryptoParamsBFVrns->GetalphaQlModr(), cryptoParamsBFVrns->GetModrBarrettMu(),
                     cryptoParamsBFVrns->GetqInv(), Format::EVALUATION);

    auto tmp{b};
    tmp.SetFormat(Format::COEFFICIENT);
    Poly resultExpandedB = tmp.CRTInterpolate();

    BigInteger A0 = bPoly.at(0);

    if (A0 > (bPoly.GetModulus() >> 1))
        A0 = bPoly.GetModulus() - A0;

    BigInteger B0 = resultExpandedB.at(0);

    if (B0 > (resultExpandedB.GetModulus() >> 1))
        B0 = resultExpandedB.GetModulus() - B0;

    EXPECT_EQ(A0, B0) << "CRT expansion of polynomial b worked incorrectly";

    // a and b are already in evaluation representation after ExpandCRTBasis

    // Polynomial multiplication in Q*S CRT basis
    DCRTPoly c = a * b;

    c.SetFormat(Format::COEFFICIENT);

    Poly resultC = c.CRTInterpolate();

    // Starting multiprecision polynomial multiplication

    BigInteger modulus("1606938044258990275541962092341162602522202993782792836833281");
    BigInteger root("859703842628303907691187858658134128225754111718143879712783");
    uint32_t m = 8192;

    auto paramsPoly = std::make_shared<ILParams>(m, modulus, root);

    aPoly.SwitchModulus(modulus, root, 0, 0);
    bPoly.SwitchModulus(modulus, root, 0, 0);

    aPoly.SetFormat(Format::EVALUATION);
    bPoly.SetFormat(Format::EVALUATION);

    // Polynomial multiplication in Q*S CRT basis
    Poly cPoly = aPoly * bPoly;

    cPoly.SetFormat(Format::COEFFICIENT);

    // Ended multiprecision multiplication

    A0 = cPoly.at(0);

    if (A0 > (cPoly.GetModulus() >> 1))
        A0 = cPoly.GetModulus() - A0;

    B0 = resultC.at(0);

    if (B0 > (resultC.GetModulus() >> 1))
        B0 = resultC.GetModulus() - B0;

    EXPECT_EQ(A0, B0) << "Results of multiprecision and CRT multiplication do not match";

    DCRTPoly rounded =
            c.ScaleAndRound(paramsR, cryptoParamsBFVrns->GettRSHatInvModsDivsModr(),
                            cryptoParamsBFVrns->GettRSHatInvModsDivsFrac(), cryptoParamsBFVrns->GetModrBarrettMu());

    DCRTPoly roundedQ = rounded.SwitchCRTBasis(paramsQ, cryptoParamsBFVrns->GetRlHatInvModr(),
                                               cryptoParamsBFVrns->GetRlHatInvModrPrecon(),
                                               cryptoParamsBFVrns->GetRlHatModq(), cryptoParamsBFVrns->GetalphaRlModq(),
                                               cryptoParamsBFVrns->GetModqBarrettMu(), cryptoParamsBFVrns->GetrInv());

    Poly resultRoundedQ = roundedQ.CRTInterpolate();

    Poly roundedMP = cPoly.MultiplyAndRound(BigInteger(ptm), roundedQ.GetModulus());

    A0 = roundedMP.at(0);

    if (A0 > (roundedMP.GetModulus() >> 1))
        A0 = roundedMP.GetModulus() - A0;

    B0 = resultRoundedQ.at(0);

    if (B0 > (resultRoundedQ.GetModulus() >> 1))
        B0 = resultRoundedQ.GetModulus() - B0;

    // uint64_t result = (A0 + BigInteger(2) - B0).ConvertToInt();

    // EXPECT_TRUE((result >= 1) && (result <= 3)) << "Results of multiprecision
    // and CRT multiplication after scaling + rounding do not match";
}

// TESTING POLYNOMIAL MULTIPLICATION - UNIFORM AND GAUSSIAN RANDOM POLYNOMIALS
TEST_F(UTBFVRNS_CRT, BFVrns_Mult_by_Gaussian) {
    CCParams<CryptoContextBFVRNS> parameters;
    uint32_t ptm = 1 << 15;
    parameters.SetPlaintextModulus(ptm);
    parameters.SetScalingModSize(60);
    parameters.SetMultiplicationTechnique(HPS);

    CryptoContext<DCRTPoly> cryptoContext = GenCryptoContext(parameters);

    const std::shared_ptr<ILDCRTParams<BigInteger>> paramsQ = cryptoContext->GetCryptoParameters()->GetElementParams();

    const auto cryptoParamsBFVrns =
            std::dynamic_pointer_cast<CryptoParametersBFVRNS>(cryptoContext->GetCryptoParameters());

    const std::shared_ptr<ILDCRTParams<BigInteger>> paramsR = cryptoParamsBFVrns->GetParamsRl();

    const std::shared_ptr<ILDCRTParams<BigInteger>> paramsQR = cryptoParamsBFVrns->GetParamsQlRl();

    typename DCRTPoly::DugType dug;

    // Generate uninform element
    DCRTPoly a(dug, paramsQ, Format::COEFFICIENT);

    // dgg with distribution parameter 400000
    typename DCRTPoly::DggType dgg(400000);

    // Generate Discrete Gaussian element
    DCRTPoly b(dgg, paramsQ, Format::COEFFICIENT);

    Poly aPoly = a.CRTInterpolate();

    Poly bPoly = b.CRTInterpolate();

    a.ExpandCRTBasis(paramsQR, paramsR, cryptoParamsBFVrns->GetQlHatInvModq(),
                     cryptoParamsBFVrns->GetQlHatInvModqPrecon(), cryptoParamsBFVrns->GetQlHatModr(),
                     cryptoParamsBFVrns->GetalphaQlModr(), cryptoParamsBFVrns->GetModrBarrettMu(),
                     cryptoParamsBFVrns->GetqInv(), Format::EVALUATION);

    b.ExpandCRTBasis(paramsQR, paramsR, cryptoParamsBFVrns->GetQlHatInvModq(),
                     cryptoParamsBFVrns->GetQlHatInvModqPrecon(), cryptoParamsBFVrns->GetQlHatModr(),
                     cryptoParamsBFVrns->GetalphaQlModr(), cryptoParamsBFVrns->GetModrBarrettMu(),
                     cryptoParamsBFVrns->GetqInv(), Format::EVALUATION);

    auto tmp{b};
    tmp.SetFormat(Format::COEFFICIENT);
    Poly resultExpandedB = tmp.CRTInterpolate();

    BigInteger A0 = bPoly.at(0);

    if (A0 > (bPoly.GetModulus() >> 1))
        A0 = bPoly.GetModulus() - A0;

    BigInteger B0 = resultExpandedB.at(0);

    if (B0 > (resultExpandedB.GetModulus() >> 1))
        B0 = resultExpandedB.GetModulus() - B0;

    EXPECT_EQ(A0, B0) << "CRT expansion of polynomial b worked incorrectly";

    // a and b are already in evaluation representation after ExpandCRTBasis

    // Polynomial multiplication in Q*S CRT basis
    DCRTPoly c = a * b;

    c.SetFormat(Format::COEFFICIENT);

    Poly resultC = c.CRTInterpolate();

    // Starting multiprecision polynomial multiplication

    BigInteger modulus("1606938044258990275541962092341162602522202993782792836833281");
    BigInteger root("859703842628303907691187858658134128225754111718143879712783");
    uint32_t m = 8192;

    auto paramsPoly = std::make_shared<ILParams>(m, modulus, root);

    aPoly.SwitchModulus(modulus, root, 0, 0);
    bPoly.SwitchModulus(modulus, root, 0, 0);

    aPoly.SetFormat(Format::EVALUATION);
    bPoly.SetFormat(Format::EVALUATION);

    // Polynomial multiplication in Q*S CRT basis
    Poly cPoly = aPoly * bPoly;

    cPoly.SetFormat(Format::COEFFICIENT);

    // Ended multiprecision multiplication

    A0 = cPoly.at(0);

    if (A0 > (cPoly.GetModulus() >> 1))
        A0 = cPoly.GetModulus() - A0;

    B0 = resultC.at(0);

    if (B0 > (resultC.GetModulus() >> 1))
        B0 = resultC.GetModulus() - B0;

    // TODO (andrey) fix this part of the test
    //  EXPECT_EQ(A0, B0)
    //      << "Results of multiprecision and CRT multiplication do not match";

    DCRTPoly rounded =
            c.ScaleAndRound(paramsR, cryptoParamsBFVrns->GettRSHatInvModsDivsModr(),
                            cryptoParamsBFVrns->GettRSHatInvModsDivsFrac(), cryptoParamsBFVrns->GetModrBarrettMu());

    DCRTPoly roundedQ = rounded.SwitchCRTBasis(paramsQ, cryptoParamsBFVrns->GetRlHatInvModr(),
                                               cryptoParamsBFVrns->GetRlHatInvModrPrecon(),
                                               cryptoParamsBFVrns->GetRlHatModq(), cryptoParamsBFVrns->GetalphaRlModq(),
                                               cryptoParamsBFVrns->GetModqBarrettMu(), cryptoParamsBFVrns->GetrInv());

    Poly resultRoundedQ = roundedQ.CRTInterpolate();

    Poly roundedMP = cPoly.MultiplyAndRound(BigInteger(ptm), roundedQ.GetModulus());

    A0 = roundedMP.at(0);

    if (A0 > (roundedMP.GetModulus() >> 1))
        A0 = roundedMP.GetModulus() - A0;

    B0 = resultRoundedQ.at(0);

    if (B0 > (resultRoundedQ.GetModulus() >> 1))
        B0 = resultRoundedQ.GetModulus() - B0;

    // uint64_t result = (A0 + BigInteger(2) - B0).ConvertToInt();

    // EXPECT_TRUE((result >= 1) && (result <= 3)) <<  "Results of multiprecision
    // and CRT multiplication after scaling + rounding do not match";
}

// FastRNSFloorq returns (t * X - [t * X]_q) / q - e in the basis Bsk, with [.]_q the centered remainder and e the
// overflow of its base conversion. With l towers of q and signed remainders, |e| <= floor(l/2) and e has no mean;
// unsigned remainders give e in [0, l] with mean l/2.
TEST_F(UTBFVRNS_CRT, BFVrns_FastRNSFloorq_centered) {
    CCParams<CryptoContextBFVRNS> parameters;
    parameters.SetPlaintextModulus(65537);
    parameters.SetMultiplicativeDepth(4);
    parameters.SetScalingModSize(60);
    parameters.SetMultiplicationTechnique(BEHZ);
    parameters.SetSecurityLevel(HEStd_NotSet);
    parameters.SetRingDim(1 << 10);

    CryptoContext<DCRTPoly> cc = GenCryptoContext(parameters);
    const auto cryptoParams = std::dynamic_pointer_cast<CryptoParametersBFVRNS>(cc->GetCryptoParameters());
    const NativeInteger t(cryptoParams->GetPlaintextModulus());
    const auto& moduliQ = cryptoParams->GetModuliQ();
    const auto& moduliBsk = cryptoParams->GetModuliBsk();
    const uint32_t numQ = moduliQ.size();
    const uint32_t numBsk = moduliBsk.size();
    const uint32_t n = cc->GetRingDimension();
    ASSERT_GE(numQ, 2U);

    auto big = [](const NativeInteger& v) {
        return BigInteger(std::to_string(v.ConvertToInt<uint64_t>()));
    };

    // uniform residues from a fixed seed in the basis {q, Bsk}
    DCRTPoly x(cryptoParams->GetParamsQBsk(), Format::COEFFICIENT, true);
    std::mt19937_64 g(913);
    for (uint32_t i = 0; i < numQ + numBsk; ++i) {
        NativePoly tower(x.GetElementAtIndex(i));
        const uint64_t modulus = tower.GetModulus().ConvertToInt<uint64_t>();
        for (uint32_t r = 0; r < n; ++r)
            tower[r] = NativeInteger(g() % modulus);
        x.SetElementAtIndex(i, tower);
    }
    const auto bigX = x.CRTInterpolate();

    DCRTPoly y(x);
    y.FastRNSFloorq(t, moduliQ, moduliBsk, cryptoParams->GetModbskBarrettMu(), cryptoParams->GettQHatInvModq(),
                    cryptoParams->GettQHatInvModqPrecon(), cryptoParams->GetQHatModbsk(), cryptoParams->GetqInvModbsk(),
                    cryptoParams->GettQInvModbsk(), cryptoParams->GettQInvModbskPrecon());

    BigInteger q(1);
    for (const auto& qi : moduliQ)
        q = q * big(qi);
    const BigInteger halfq = q >> 1;
    const BigInteger bigt = big(t);
    std::vector<BigInteger> bigBsk;
    for (const auto& b : moduliBsk)
        bigBsk.push_back(big(b));

    const int64_t bound = numQ / 2;
    double sum = 0;
    uint32_t outside = 0, inconsistent = 0;
    for (uint32_t r = 0; r < n; ++r) {
        const BigInteger tX = bigt * bigX[r];
        const BigInteger rem = tX.Mod(q);
        BigInteger floorq = (tX - rem).DividedBy(q);
        if (rem > halfq)
            floorq = floorq + BigInteger(1);
        int64_t e = 0;
        for (uint32_t j = 0; j < numBsk; ++j) {
            const NativeInteger expected(floorq.Mod(bigBsk[j]).ConvertToInt<uint64_t>());
            const uint64_t bj = moduliBsk[j].ConvertToInt<uint64_t>();
            const uint64_t eu =
                    expected.ModSub(y.GetElementAtIndex(numQ + j)[r], moduliBsk[j]).ConvertToInt<uint64_t>();
            const int64_t ej = (eu > (bj >> 1)) ? -static_cast<int64_t>(bj - eu) : static_cast<int64_t>(eu);
            if (j == 0)
                e = ej;
            else if (ej != e)
                ++inconsistent;
        }
        if (std::llabs(e) > bound)
            ++outside;
        sum += static_cast<double>(e);
    }
    EXPECT_EQ(inconsistent, 0U) << "the towers of Bsk do not hold one integer";
    EXPECT_EQ(outside, 0U) << "overflow beyond floor(l/2) for l = " << numQ;
    EXPECT_LT(std::fabs(sum / n), 0.25) << "the overflow has a mean";
}

// HPSPOVERQLEVELED with BV key switching: the number of levels dropped before relinearizing a product must account
// for the key switching noise at the lower level. With two 60-bit moduli (HEStd_NotSet, small ring dimension),
// dropping to a single modulus before the second relinearization destroyed the ciphertext.
TEST_F(UTBFVRNS_CRT, BFVrns_RelinearizationAfterLevelDropBV) {
    for (uint32_t ringDim : {1024, 2048}) {
        CCParams<CryptoContextBFVRNS> parameters;
        parameters.SetPlaintextModulus(65537);
        parameters.SetMultiplicativeDepth(2);
        parameters.SetMultiplicationTechnique(HPSPOVERQLEVELED);
        parameters.SetKeySwitchTechnique(BV);
        parameters.SetSecurityLevel(HEStd_NotSet);
        parameters.SetRingDim(ringDim);

        CryptoContext<DCRTPoly> cc = GenCryptoContext(parameters);
        cc->Enable(PKE);
        cc->Enable(KEYSWITCH);
        cc->Enable(LEVELEDSHE);

        auto keyPair = cc->KeyGen();
        cc->EvalMultKeyGen(keyPair.secretKey);

        const int64_t t = 65537;
        std::vector<int64_t> x(ringDim);
        std::vector<int64_t> y(ringDim);
        std::vector<int64_t> expected(ringDim);
        for (uint32_t i = 0; i < ringDim; ++i) {
            x[i] = static_cast<int64_t>(i * 7 % 200) - 100;
            y[i] = static_cast<int64_t>(i * 13 % 150) - 75;
            int64_t xy = x[i] * y[i];
            int64_t xySq = (xy * xy) % t;
            expected[i] = xySq > t / 2 ? xySq - t : xySq;
        }

        auto ctX = cc->Encrypt(keyPair.publicKey, cc->MakePackedPlaintext(x));
        auto ctY = cc->Encrypt(keyPair.publicKey, cc->MakePackedPlaintext(y));
        auto ctXY = cc->EvalMult(ctX, ctY);
        auto ctXYSq = cc->EvalMult(ctXY, ctXY);

        Plaintext result;
        cc->Decrypt(keyPair.secretKey, ctXYSq, &result);
        result->SetLength(ringDim);
        EXPECT_EQ(expected, result->GetPackedValue()) << "ring dimension " << ringDim;
    }
}

// The same at the default security level: with t = 786433 and depth 6, the drops chosen with the multiplication
// criterion left too much key switching noise, and the last squaring decrypted to wrong values.
TEST_F(UTBFVRNS_CRT, BFVrns_RelinearizationAfterLevelDropBVDefaultSecurity) {
    const uint32_t depth = 6;
    const int64_t t = 786433;

    CCParams<CryptoContextBFVRNS> parameters;
    parameters.SetPlaintextModulus(t);
    parameters.SetMultiplicativeDepth(depth);
    parameters.SetMultiplicationTechnique(HPSPOVERQLEVELED);
    parameters.SetKeySwitchTechnique(BV);

    CryptoContext<DCRTPoly> cc = GenCryptoContext(parameters);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);

    auto keyPair = cc->KeyGen();
    cc->EvalMultKeyGen(keyPair.secretKey);

    const uint32_t n = cc->GetRingDimension();
    std::vector<int64_t> x(n);
    std::vector<int64_t> expected(n);
    for (uint32_t i = 0; i < n; ++i) {
        x[i] = static_cast<int64_t>(i % 1000) - 500;
        expected[i] = (x[i] % t + t) % t;
    }

    auto ct = cc->Encrypt(keyPair.publicKey, cc->MakePackedPlaintext(x));
    for (uint32_t k = 1; k <= depth; ++k) {
        ct = cc->EvalMult(ct, ct);
        for (auto& e : expected)
            e = e * e % t;

        Plaintext result;
        cc->Decrypt(keyPair.secretKey, ct, &result);
        result->SetLength(n);
        auto values = result->GetPackedValue();
        uint32_t wrong = 0;
        for (uint32_t i = 0; i < n; ++i)
            wrong += ((values[i] % t + t) % t) != expected[i];
        EXPECT_EQ(0u, wrong) << "squaring " << k;
    }
}

// DCRTPoly::TimesQovert has to return ceil(Q*m/t) for every coefficient m of a plaintext tower, over the basis Q and
// over the basis Q*r of the EXTENDED encryption.
TEST_F(UTBFVRNS_CRT, BFVrns_TimesQovert) {
    for (EncryptionTechnique encTech : {STANDARD, EXTENDED}) {
        CCParams<CryptoContextBFVRNS> parameters;
        parameters.SetPlaintextModulus(65537);
        parameters.SetMultiplicativeDepth(3);
        parameters.SetEncryptionTechnique(encTech);
        parameters.SetSecurityLevel(HEStd_NotSet);
        parameters.SetRingDim(64);

        CryptoContext<DCRTPoly> cc = GenCryptoContext(parameters);
        const auto cryptoParams = std::dynamic_pointer_cast<CryptoParametersBFVRNS>(cc->GetCryptoParameters());
        const bool extended = encTech == EXTENDED;
        const auto params = extended ? cryptoParams->GetParamsQr() : cryptoParams->GetElementParams();
        const auto& tInvModq = extended ? cryptoParams->GettInvModqr() : cryptoParams->GettInvModq();
        const NativeInteger negQModt = extended ? cryptoParams->GetNegQrModt() : cryptoParams->GetNegQModt();
        const NativeInteger negQModtPrecon =
                extended ? cryptoParams->GetNegQrModtPrecon() : cryptoParams->GetNegQModtPrecon();
        const uint64_t t = cryptoParams->GetPlaintextModulus();
        const BigInteger Q = params->GetModulus();
        const uint32_t n = cc->GetRingDimension();

        std::mt19937_64 gen(89);
        std::vector<uint64_t> m{0, 1, 2, t / 2, t / 2 + 1, t - 2, t - 1};
        while (m.size() < n)
            m.push_back(gen() % t);

        for (bool centered : {false, true}) {
            NativePoly tower(params->GetParams()[0], Format::COEFFICIENT, true);
            const uint64_t q0 = tower.GetModulus().ConvertToInt<uint64_t>();
            for (uint32_t j = 0; j < n; ++j)
                tower[j] = (centered && m[j] > t / 2) ? q0 - (t - m[j]) : m[j];
            DCRTPoly x(params, Format::COEFFICIENT, UninitializedTag{});
            x.TimesQovert(tower, tInvModq, t, negQModt, negQModtPrecon);
            const Poly scaled = x.CRTInterpolate();

            uint32_t wrong = 0;
            for (uint32_t j = 0; j < n; ++j)
                wrong += scaled[j] != (Q * BigInteger(m[j]) + BigInteger(t - 1)) / BigInteger(t);
            EXPECT_EQ(0u, wrong) << (extended ? "EXTENDED" : "STANDARD") << ", " << x.GetNumOfElements() << " towers, "
                                 << (centered ? "negative values as q - |m|" : "values in [0, t)");
        }
    }
}

// Multiplying by a plaintext of -1 must not cost noise: 16 such products exceed what the modulus allows when -1 is
// stored as t - 1
TEST_F(UTBFVRNS_CRT, BFVrns_Mult_By_Negative_Plaintext) {
    CCParams<CryptoContextBFVRNS> parameters;
    parameters.SetPlaintextModulus(65537);
    parameters.SetMultiplicativeDepth(1);
    parameters.SetSecurityLevel(HEStd_NotSet);
    parameters.SetRingDim(64);

    CryptoContext<DCRTPoly> cc = GenCryptoContext(parameters);
    cc->Enable(PKE);
    cc->Enable(LEVELEDSHE);
    KeyPair<DCRTPoly> keys = cc->KeyGen();
    const uint32_t n = cc->GetRingDimension();

    std::vector<int64_t> v(n);
    for (uint32_t j = 0; j < n; ++j)
        v[j] = static_cast<int64_t>(j) - n / 2;

    for (bool packed : {true, false}) {
        Plaintext input = packed ? cc->MakePackedPlaintext(v) : cc->MakeCoefPackedPlaintext(v);
        Plaintext minusOne = packed ? cc->MakePackedPlaintext(std::vector<int64_t>(n, -1)) :
                                      cc->MakeCoefPackedPlaintext(std::vector<int64_t>{-1});
        Ciphertext<DCRTPoly> ct = cc->Encrypt(keys.publicKey, input);
        for (uint32_t k = 0; k < 16; ++k)
            ct = cc->EvalMult(ct, minusOne);

        Plaintext result;
        cc->Decrypt(keys.secretKey, ct, &result);
        result->SetLength(n);
        EXPECT_EQ(v, packed ? result->GetPackedValue() : result->GetCoefPackedValue())
                << (packed ? "packed" : "coefficient-packed");
    }
}
