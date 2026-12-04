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

/*
  BGV with a plaintext modulus t >= 2^32. With FIXEDMANUAL and FIXEDAUTO every modulus must be 1 mod t,
  so parameter generation must not truncate t to 32 bits.
*/

#include <cstdint>
#include <vector>

#include "gtest/gtest.h"
#include "openfhe.h"

using namespace lbcrypto;

class UTBGVRNS_LARGE_PTM : public ::testing::TestWithParam<ScalingTechnique> {
  protected:
    void SetUp() {
        OpenFHEParallelControls.UnitTestStart();
    }

    void TearDown() {
        CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
        OpenFHEParallelControls.UnitTestStop();
    }

    static CryptoContext<DCRTPoly> GenContext(uint64_t t, ScalingTechnique scalTech) {
        CCParams<CryptoContextBGVRNS> parameters;
        parameters.SetPlaintextModulus(t);
        parameters.SetMultiplicativeDepth(2);
        parameters.SetScalingTechnique(scalTech);
        parameters.SetKeySwitchTechnique(HYBRID);
        parameters.SetRingDim(4096);
        parameters.SetSecurityLevel(HEStd_NotSet);
        auto cc = GenCryptoContext(parameters);
        cc->Enable(PKE);
        cc->Enable(KEYSWITCH);
        cc->Enable(LEVELEDSHE);
        return cc;
    }

    // all moduli, including the auxiliary ones of HYBRID key switching, must be 1 mod t
    static void CheckModuli(const CryptoContext<DCRTPoly>& cc, uint64_t t) {
        const auto cryptoParams = std::dynamic_pointer_cast<CryptoParametersBGVRNS>(cc->GetCryptoParameters());
        for (const auto& p : cryptoParams->GetParamsQP()->GetParams())
            EXPECT_EQ(p->GetModulus().ConvertToInt<uint64_t>() % t, 1U) << "modulus " << p->GetModulus();
    }
};

TEST_P(UTBGVRNS_LARGE_PTM, EncryptMult) {
    // the first prime above 2^32 that is 1 mod 2^17
    const uint64_t t = 4296540161;
    auto cc = GenContext(t, GetParam());
    CheckModuli(cc, t);

    auto kp = cc->KeyGen();
    cc->EvalMultKeyGen(kp.secretKey);

    const std::vector<int64_t> a{1, 2, 3, 4, 5, 6, 7, 8};
    const std::vector<int64_t> b{8, 7, 6, 5, 4, 3, 2, 1};
    const std::vector<int64_t> ab{8, 14, 18, 20, 20, 18, 14, 8};
    auto ca = cc->Encrypt(kp.publicKey, cc->MakePackedPlaintext(a));
    auto cb = cc->Encrypt(kp.publicKey, cc->MakePackedPlaintext(b));

    Plaintext result;
    cc->Decrypt(kp.secretKey, ca, &result);
    result->SetLength(a.size());
    EXPECT_EQ(result->GetPackedValue(), a);

    cc->Decrypt(kp.secretKey, cc->EvalMult(ca, cb), &result);
    result->SetLength(ab.size());
    EXPECT_EQ(result->GetPackedValue(), ab);
}

// t = 2^33 is 0 modulo 2^32: it must neither be rejected as zero nor make the removal of the factors of 2 loop
// forever. Only the context is generated, as this t does not support packed encoding.
TEST_P(UTBGVRNS_LARGE_PTM, PowerOfTwo) {
    const uint64_t t = uint64_t(1) << 33;
    CryptoContext<DCRTPoly> cc;
    ASSERT_NO_THROW(cc = GenContext(t, GetParam()));
    CheckModuli(cc, t);
}

INSTANTIATE_TEST_SUITE_P(UnitTests, UTBGVRNS_LARGE_PTM, ::testing::Values(FIXEDMANUAL, FIXEDAUTO));

// lcm(2n, t) does not fit in 64 bits for n = 4096 and must not wrap around
TEST_F(UTBGVRNS_LARGE_PTM, LcmOverflow) {
    EXPECT_THROW(GenContext((uint64_t(1) << 52) + 1, FIXEDMANUAL), OpenFHEException);
}
