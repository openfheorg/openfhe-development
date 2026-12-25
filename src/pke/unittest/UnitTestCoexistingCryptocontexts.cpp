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
/***
 * Very qiuck unittest to verify that ringDim for the first cryptocontext is not overriden by
 * creation of another cryptocontext. This test's code should be as close to a regular user project
 * as possible
 */

#include <chrono>
#include <future>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "UnitTestUtils.h"
#include "include/gtest/gtest.h"
#include "openfhe.h"

using namespace lbcrypto;

class UTGENERAL_CRYPTOCONTEXTS : public ::testing::Test {
  protected:
    virtual void SetUp() {
        OpenFHEParallelControls.UnitTestStart();
    }

    virtual void TearDown() {
        CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
        OpenFHEParallelControls.UnitTestStop();
    }
};

TEST_F(UTGENERAL_CRYPTOCONTEXTS, coexisting_ckks_cryptocontexts) {
    // Setup crypto context 1
    CCParams<CryptoContextCKKSRNS> parameters1;
    parameters1.SetMultiplicativeDepth(2);
    parameters1.SetScalingModSize(40);
    parameters1.SetRingDim(4096 * 4);
    parameters1.SetBatchSize(32);

    CryptoContext<lbcrypto::DCRTPoly> cc1 = GenCryptoContext(parameters1);
    cc1->Enable(PKE);
    cc1->Enable(KEYSWITCH);
    cc1->Enable(LEVELEDSHE);
    lbcrypto::KeyPair<lbcrypto::DCRTPoly> key1 = cc1->KeyGen();

    // Setup crypto context 2 for testing (not used)
    CCParams<CryptoContextCKKSRNS> parameters2;
    parameters2.SetMultiplicativeDepth(1);
    parameters2.SetScalingModSize(30);
    parameters2.SetRingDim(16);
    parameters2.SetBatchSize(4);
    parameters2.SetSecurityLevel(HEStd_NotSet);

    CryptoContext<lbcrypto::DCRTPoly> cc2 = GenCryptoContext(parameters2);
    cc2->Enable(PKE);
    cc2->Enable(KEYSWITCH);
    cc2->Enable(LEVELEDSHE);
    lbcrypto::KeyPair<lbcrypto::DCRTPoly> key2 = cc2->KeyGen();

    // Setup crypto context 3 for testing (not used)
    CCParams<CryptoContextCKKSRNS> parameters3;
    parameters3.SetMultiplicativeDepth(2);
    parameters3.SetScalingModSize(50);
    parameters3.SetRingDim(2048);
    parameters3.SetDigitSize(3);
    parameters3.SetBatchSize(16);
    parameters3.SetSecurityLevel(HEStd_NotSet);
    parameters3.SetKeySwitchTechnique(BV);
    parameters3.SetScalingTechnique(FIXEDMANUAL);

    CryptoContext<lbcrypto::DCRTPoly> cc3 = GenCryptoContext(parameters3);
    cc3->Enable(PKE);
    cc3->Enable(KEYSWITCH);
    cc3->Enable(LEVELEDSHE);
    lbcrypto::KeyPair<lbcrypto::DCRTPoly> key3 = cc3->KeyGen();

    // Encrypt
    std::vector<double> values = {1.0, 1.1, 1.2};
    // const size_t dataSize = values.size();
    Plaintext ptxt = cc1->MakeCKKSPackedPlaintext(values);
    auto ciphertext = cc1->Encrypt(ptxt, key1.publicKey);

    // Decrypt
    Plaintext results;
    cc1->Decrypt(ciphertext, key1.secretKey, &results);
    results->SetLength(ptxt->GetLength());

    constexpr double epsilon = 0.0000001;
    EXPECT_TRUE(checkEquality(values, results->GetRealPackedValue(), epsilon))
            << "static data for the first cryptocontext may be overriden";
}

// A context generation that throws after estimating the size of P must not affect the contexts generated later
TEST_F(UTGENERAL_CRYPTOCONTEXTS, failed_cryptocontext_generation) {
    // HEStd_NotSet with an explicit ring dimension: the size of P is not estimated for this context
    CCParams<CryptoContextCKKSRNS> parametersCKKS;
    parametersCKKS.SetMultiplicativeDepth(25);
    parametersCKKS.SetScalingModSize(50);
    parametersCKKS.SetSecurityLevel(HEStd_NotSet);
    parametersCKKS.SetRingDim(1 << 12);

    // estimates the size of P and then fails on the batch size, which is larger than the ring dimension
    CCParams<CryptoContextBGVRNS> parametersBGV;
    parametersBGV.SetMultiplicativeDepth(1);
    parametersBGV.SetPlaintextModulus(65537);
    parametersBGV.SetBatchSize(1 << 20);
    EXPECT_THROW(GenCryptoContext(parametersBGV), OpenFHEException);

    CryptoContext<DCRTPoly> cc;
    EXPECT_NO_THROW(cc = GenCryptoContext(parametersCKKS));
    ASSERT_NE(cc, nullptr);

    const auto cryptoParams = std::dynamic_pointer_cast<CryptoParametersRNS>(cc->GetCryptoParameters());
    EXPECT_GT(cryptoParams->GetParamsP()->GetParams().size(), 1U);
}

namespace {

CryptoContext<DCRTPoly> GenerateBFVContext(uint32_t ringDim, PlaintextModulus ptm, uint32_t depth = 1) {
    CCParams<CryptoContextBFVRNS> parameters;
    parameters.SetPlaintextModulus(ptm);
    parameters.SetMultiplicativeDepth(depth);
    parameters.SetSecurityLevel(HEStd_NotSet);
    parameters.SetRingDim(ringDim);
    auto cc = GenCryptoContext(parameters);
    cc->Enable(PKE);
    return cc;
}

}  // namespace

// the thread is detached so that a deadlock (issue #1439) fails the test instead of hanging it
TEST_F(UTGENERAL_CRYPTOCONTEXTS, first_packed_encoding_on_new_thread) {
    auto cc = GenerateBFVContext(1 << 10, 61441);

    std::packaged_task<std::vector<int64_t>()> task([cc] {
        auto plaintext = cc->MakePackedPlaintext({1, -2, 3});
        return plaintext->GetPackedValue();
    });
    auto result = task.get_future();
    std::thread(std::move(task)).detach();

    ASSERT_EQ(result.wait_for(std::chrono::seconds(60)), std::future_status::ready) << "the encoding did not return";
    EXPECT_NO_THROW(result.get());
}

// 65537 has no root of unity of order 2^17
TEST_F(UTGENERAL_CRYPTOCONTEXTS, packed_encoding_without_root_of_unity) {
    auto cc = GenerateBFVContext(1 << 16, 65537);
    EXPECT_THROW(cc->MakePackedPlaintext({1, 2, 3}), OpenFHEException);
}

TEST_F(UTGENERAL_CRYPTOCONTEXTS, concurrent_first_packed_encodings) {
    const uint32_t numThreads = 8;
    for (uint32_t rep = 0; rep < 10; ++rep) {
        CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
        auto cc = GenerateBFVContext(1 << 10, 786433);
        auto keyPair = cc->KeyGen();

        std::vector<std::vector<int64_t>> values(numThreads);
        std::vector<Ciphertext<DCRTPoly>> ciphertexts(numThreads);
        std::vector<std::thread> threads;
        for (uint32_t i = 0; i < numThreads; ++i) {
            const int64_t v = i;
            values[i] = {v, -v - 1, 1000 + v, -7};
            threads.emplace_back(
                    [&, i] { ciphertexts[i] = cc->Encrypt(keyPair.publicKey, cc->MakePackedPlaintext(values[i])); });
        }
        for (auto& thread : threads)
            thread.join();

        for (uint32_t i = 0; i < numThreads; ++i) {
            Plaintext decrypted;
            cc->Decrypt(keyPair.secretKey, ciphertexts[i], &decrypted);
            decrypted->SetLength(values[i].size());
            EXPECT_EQ(decrypted->GetPackedValue(), values[i]) << "repetition " << rep << ", thread " << i;
        }
    }
}

namespace {

#if NATIVEINT == 128
constexpr ScalingTechnique AUTO_SCALTECH = FIXEDAUTO;
constexpr uint32_t SCALE = 78;
#else
constexpr ScalingTechnique AUTO_SCALTECH = FLEXIBLEAUTO;
constexpr uint32_t SCALE = 50;
#endif

CryptoContext<DCRTPoly> GenerateCKKSContext(uint32_t depth, uint32_t scalingModSize, uint32_t ringDim,
                                            ScalingTechnique scalTech) {
    CCParams<CryptoContextCKKSRNS> parameters;
    parameters.SetMultiplicativeDepth(depth);
    parameters.SetScalingModSize(scalingModSize);
    parameters.SetScalingTechnique(scalTech);
    parameters.SetSecurityLevel(HEStd_NotSet);
    parameters.SetRingDim(ringDim);
    parameters.SetBatchSize(8);
    auto cc = GenCryptoContext(parameters);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);
    cc->Enable(ADVANCEDSHE);
    return cc;
}

CryptoContext<DCRTPoly> GenerateBGVContext(PlaintextModulus ptm) {
    CCParams<CryptoContextBGVRNS> parameters;
    parameters.SetPlaintextModulus(ptm);
    parameters.SetMultiplicativeDepth(2);
    parameters.SetSecurityLevel(HEStd_NotSet);
    parameters.SetRingDim(1 << 10);
    auto cc = GenCryptoContext(parameters);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);
    cc->Enable(ADVANCEDSHE);
    return cc;
}

// every operation gets its own ciphertext and plaintext, as some of them modify their operands
template <typename MakePlaintextFn>
void ExpectPlaintextRejected(const CryptoContext<DCRTPoly>& cc, MakePlaintextFn makePlaintext,
                             const CryptoContext<DCRTPoly>& ccOther) {
    auto keyPair = cc->KeyGen();
    auto ctxt = [&] {
        return cc->Encrypt(keyPair.publicKey, makePlaintext(cc));
    };

    auto expectThrow = [&](const std::string& name, auto op) {
        auto c = ctxt();
        auto p = makePlaintext(ccOther);
        EXPECT_THROW(op(c, p), OpenFHEException) << name;
    };
    using C = Ciphertext<DCRTPoly>;
    expectThrow("EvalAdd", [&](C& c, Plaintext& p) { cc->EvalAdd(c, p); });
    expectThrow("EvalAddInPlace", [&](C& c, Plaintext& p) { cc->EvalAddInPlace(c, p); });
    expectThrow("EvalAddMutable", [&](C& c, Plaintext& p) { cc->EvalAddMutable(c, p); });
    expectThrow("EvalSub", [&](C& c, Plaintext& p) { cc->EvalSub(c, p); });
    expectThrow("EvalSub (plaintext minuend)", [&](C& c, Plaintext& p) { cc->EvalSub(p, c); });
    expectThrow("EvalSubInPlace", [&](C& c, Plaintext& p) { cc->EvalSubInPlace(c, p); });
    expectThrow("EvalSubMutable", [&](C& c, Plaintext& p) { cc->EvalSubMutable(c, p); });
    expectThrow("EvalMult", [&](C& c, Plaintext& p) { cc->EvalMult(c, p); });
    expectThrow("EvalMultMutable", [&](C& c, Plaintext& p) { cc->EvalMultMutable(c, p); });
    cc->EvalSumKeyGen(keyPair.secretKey);
    expectThrow("EvalInnerProduct", [&](C& c, Plaintext& p) { cc->EvalInnerProduct(c, p, 4); });
    expectThrow("Encrypt (public key)", [&](C& c, Plaintext& p) { cc->Encrypt(keyPair.publicKey, p); });
    expectThrow("Encrypt (secret key)", [&](C& c, Plaintext& p) { cc->Encrypt(keyPair.secretKey, p); });
}

Plaintext MakeTestCKKSPlaintext(const CryptoContext<DCRTPoly>& cc) {
    return cc->MakeCKKSPackedPlaintext(std::vector<double>{1, 2, 3, 4});
}

Plaintext MakeTestPackedPlaintext(const CryptoContext<DCRTPoly>& cc) {
    return cc->MakePackedPlaintext({1, 2, 3, 4});
}

}  // namespace

TEST_F(UTGENERAL_CRYPTOCONTEXTS, plaintext_from_mismatched_ckks_context) {
    for (auto scalTech : {FIXEDMANUAL, AUTO_SCALTECH}) {
        SCOPED_TRACE(scalTech);
        auto cc = GenerateCKKSContext(2, SCALE, 1 << 10, scalTech);
        {
            SCOPED_TRACE("larger depth");
            ExpectPlaintextRejected(cc, MakeTestCKKSPlaintext, GenerateCKKSContext(3, SCALE, 1 << 10, scalTech));
        }
        {
            SCOPED_TRACE("smaller depth");
            ExpectPlaintextRejected(cc, MakeTestCKKSPlaintext, GenerateCKKSContext(1, SCALE, 1 << 10, scalTech));
        }
        {
            SCOPED_TRACE("scaling modulus size");
            ExpectPlaintextRejected(cc, MakeTestCKKSPlaintext, GenerateCKKSContext(2, SCALE - 10, 1 << 10, scalTech));
        }
        {
            SCOPED_TRACE("ring dimension");
            ExpectPlaintextRejected(cc, MakeTestCKKSPlaintext, GenerateCKKSContext(2, SCALE, 1 << 11, scalTech));
        }
    }
}

TEST_F(UTGENERAL_CRYPTOCONTEXTS, plaintext_from_mismatched_bgv_context) {
    ExpectPlaintextRejected(GenerateBGVContext(65537), MakeTestPackedPlaintext, GenerateBGVContext(786433));
}

TEST_F(UTGENERAL_CRYPTOCONTEXTS, plaintext_from_mismatched_bfv_context) {
    auto cc = GenerateBFVContext(1 << 10, 65537);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);
    cc->Enable(ADVANCEDSHE);
    {
        SCOPED_TRACE("plaintext modulus");
        auto ccOther = GenerateBFVContext(1 << 10, 786433);
        ASSERT_EQ(*cc->GetElementParams(), *ccOther->GetElementParams());
        ExpectPlaintextRejected(cc, MakeTestPackedPlaintext, ccOther);
    }
    {
        SCOPED_TRACE("larger depth");
        auto ccOther = GenerateBFVContext(1 << 10, 65537, 4);
        ASSERT_GT(ccOther->GetElementParams()->GetParams().size(), cc->GetElementParams()->GetParams().size());
        ExpectPlaintextRejected(cc, MakeTestPackedPlaintext, ccOther);
    }
}

// FIXEDMANUAL and FIXEDAUTO give the same RNS moduli and the same scaling factor
TEST_F(UTGENERAL_CRYPTOCONTEXTS, plaintext_from_compatible_context) {
    auto cc1 = GenerateCKKSContext(2, SCALE, 1 << 10, FIXEDMANUAL);
    auto cc2 = GenerateCKKSContext(2, SCALE, 1 << 10, FIXEDAUTO);
    ASSERT_NE(cc1, cc2);
    ASSERT_EQ(*cc1->GetElementParams(), *cc2->GetElementParams());

    auto keyPair = cc1->KeyGen();
    auto ctxt = cc1->Encrypt(keyPair.publicKey, MakeTestCKKSPlaintext(cc1));
    auto ptxt = MakeTestCKKSPlaintext(cc2);

    constexpr double epsilon = 0.0000001;
    Plaintext result;
    cc1->Decrypt(keyPair.secretKey, cc1->EvalAdd(ctxt, ptxt), &result);
    result->SetLength(4);
    EXPECT_TRUE(checkEquality(std::vector<double>{2, 4, 6, 8}, result->GetRealPackedValue(), epsilon));
    cc1->Decrypt(keyPair.secretKey, cc1->EvalMult(ctxt, ptxt), &result);
    result->SetLength(4);
    EXPECT_TRUE(checkEquality(std::vector<double>{1, 4, 9, 16}, result->GetRealPackedValue(), epsilon));
}

#if NATIVEINT != 128
// FIXEDMANUAL and FLEXIBLEAUTO give the same RNS moduli but different scaling factors
TEST_F(UTGENERAL_CRYPTOCONTEXTS, plaintext_with_mismatched_scaling_factor) {
    auto cc1 = GenerateCKKSContext(2, SCALE, 1 << 10, FIXEDMANUAL);
    auto cc2 = GenerateCKKSContext(2, SCALE, 1 << 10, FLEXIBLEAUTO);
    ASSERT_EQ(*cc1->GetElementParams(), *cc2->GetElementParams());
    ASSERT_NE(MakeTestCKKSPlaintext(cc1)->GetScalingFactor(), MakeTestCKKSPlaintext(cc2)->GetScalingFactor());

    ExpectPlaintextRejected(cc1, MakeTestCKKSPlaintext, cc2);
    ExpectPlaintextRejected(cc2, MakeTestCKKSPlaintext, cc1);
}
#endif

// the towers that the ciphertext has dropped are compared with the towers of the crypto context
TEST_F(UTGENERAL_CRYPTOCONTEXTS, mismatched_plaintext_and_low_level_ciphertext) {
    auto cc = GenerateCKKSContext(3, SCALE, 1 << 10, FIXEDMANUAL);
    auto ccOther = GenerateCKKSContext(1, SCALE, 1 << 10, FIXEDMANUAL);
    const auto& towers = cc->GetElementParams()->GetParams();
    const auto& towersOther = ccOther->GetElementParams()->GetParams();
    ASSERT_EQ(towers[0]->GetModulus(), towersOther[0]->GetModulus());
    ASSERT_NE(towers[1]->GetModulus(), towersOther[1]->GetModulus());

    auto keyPair = cc->KeyGen();
    auto ctxt = cc->Compress(cc->Encrypt(keyPair.publicKey, MakeTestCKKSPlaintext(cc)), 1);
    auto ptxt = MakeTestCKKSPlaintext(ccOther);
    EXPECT_THROW(cc->EvalAdd(ctxt, ptxt), OpenFHEException);
    EXPECT_THROW(cc->EvalMult(ctxt, ptxt), OpenFHEException);

    // a plaintext of the same crypto context with more towers than the ciphertext is still accepted
    auto ptxtSame = MakeTestCKKSPlaintext(cc);
    Plaintext result;
    cc->Decrypt(keyPair.secretKey, cc->EvalAdd(ctxt, ptxtSame), &result);
    result->SetLength(4);
    EXPECT_TRUE(checkEquality(std::vector<double>{2, 4, 6, 8}, result->GetRealPackedValue(), 0.0000001));
}

// a decrypted plaintext has no encoded element and cannot be used as an operand
TEST_F(UTGENERAL_CRYPTOCONTEXTS, plaintext_without_encoded_element) {
    auto expectNoElement = [](const std::string& name, auto op) {
        try {
            op();
            ADD_FAILURE() << name << " did not throw";
        } catch (const OpenFHEException& e) {
            EXPECT_NE(std::string(e.what()).find("Plaintext has no encoded element"), std::string::npos)
                    << name << ": " << e.what();
        }
    };
    auto check = [&](const CryptoContext<DCRTPoly>& cc, const Plaintext& ptxt) {
        auto keyPair = cc->KeyGen();
        auto ctxt = cc->Encrypt(keyPair.publicKey, ptxt);
        Plaintext decrypted;
        cc->Decrypt(keyPair.secretKey, ctxt, &decrypted);
        expectNoElement("EvalAdd", [&] { cc->EvalAdd(ctxt, decrypted); });
        expectNoElement("EvalMult", [&] { cc->EvalMult(ctxt, decrypted); });
        expectNoElement("Encrypt", [&] { cc->Encrypt(keyPair.publicKey, decrypted); });
    };
    {
        SCOPED_TRACE("CKKS");
        auto cc = GenerateCKKSContext(2, SCALE, 1 << 10, FIXEDMANUAL);
        check(cc, MakeTestCKKSPlaintext(cc));
    }
    {
        SCOPED_TRACE("BGV");
        auto cc = GenerateBGVContext(65537);
        check(cc, MakeTestPackedPlaintext(cc));
    }
    {
        SCOPED_TRACE("BFV");
        auto cc = GenerateBFVContext(1 << 10, 65537);
        cc->Enable(LEVELEDSHE);
        check(cc, MakeTestPackedPlaintext(cc));
    }
}

TEST_F(UTGENERAL_CRYPTOCONTEXTS, plaintext_and_ciphertext_without_elements) {
    auto cc = GenerateCKKSContext(2, SCALE, 1 << 10, FIXEDMANUAL);
    auto ptxt = MakeTestCKKSPlaintext(cc);
    Ciphertext<DCRTPoly> ctxt = std::make_shared<CiphertextImpl<DCRTPoly>>(cc);
    ctxt->SetEncodingType(ptxt->GetEncodingType());
    EXPECT_THROW(cc->EvalAdd(ctxt, ptxt), OpenFHEException);
    EXPECT_THROW(cc->EvalMult(ctxt, ptxt), OpenFHEException);
}

TEST_F(UTGENERAL_CRYPTOCONTEXTS, plaintext_at_different_level) {
    for (auto scalTech : {FIXEDMANUAL, AUTO_SCALTECH}) {
        SCOPED_TRACE(scalTech);
        auto cc = GenerateCKKSContext(3, SCALE, 1 << 10, scalTech);
        auto keyPair = cc->KeyGen();
        auto low = cc->MakeCKKSPackedPlaintext(std::vector<double>{1, 2, 3, 4});
        auto high = cc->MakeCKKSPackedPlaintext(std::vector<double>{1, 2, 3, 4}, 1, 1);
        auto ctxt = cc->Encrypt(keyPair.publicKey, high);

        Plaintext result;
        cc->Decrypt(keyPair.secretKey, cc->EvalMult(ctxt, low), &result);
        result->SetLength(4);
        EXPECT_TRUE(checkEquality(std::vector<double>{1, 4, 9, 16}, result->GetRealPackedValue(), 0.0000001));
    }
}
