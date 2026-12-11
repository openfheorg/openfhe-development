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
  BGV with a plaintext modulus t >= 2^32. With FIXEDMANUAL and FIXEDAUTO every ciphertext modulus
  must be 1 mod t (the scaling factor is kept at 1), so parameter generation must not truncate t.
*/

#include <algorithm>
#include <cstdint>
#include <random>
#include <string>
#include <tuple>
#include <vector>

#include "gtest/gtest.h"
#include "openfhe.h"

using namespace lbcrypto;

class UTBGVRNS_LARGE_PTM : public ::testing::TestWithParam<std::tuple<uint64_t, ScalingTechnique>> {
  protected:
    void SetUp() {
        OpenFHEParallelControls.UnitTestStart();
    }

    void TearDown() {
        CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
        OpenFHEParallelControls.UnitTestStop();
    }
};

static int64_t CenteredMod(__int128 x, int64_t t) {
    int64_t r = static_cast<int64_t>(x % t);
    if (r < 0)
        r += t;
    return (r > t / 2) ? r - t : r;
}

static void CheckDecrypt(const CryptoContext<DCRTPoly>& cc, const PrivateKey<DCRTPoly>& sk,
                         const Ciphertext<DCRTPoly>& ct, const std::vector<int64_t>& expected, int64_t t,
                         const std::string& what) {
    Plaintext pt;
    cc->Decrypt(sk, ct, &pt);
    pt->SetLength(expected.size());
    const auto& got = pt->GetPackedValue();
    size_t wrong = 0;
    for (size_t i = 0; i < expected.size(); ++i) {
        if (CenteredMod(got[i], t) != CenteredMod(expected[i], t))
            ++wrong;
    }
    EXPECT_EQ(wrong, 0u) << what << ": " << wrong << " of " << expected.size() << " slots wrong";
}

TEST_P(UTBGVRNS_LARGE_PTM, EncryptMultRotate) {
    const uint64_t t = std::get<0>(GetParam());
    const ScalingTechnique scalTech = std::get<1>(GetParam());

    CCParams<CryptoContextBGVRNS> parameters;
    parameters.SetPlaintextModulus(t);
    parameters.SetMultiplicativeDepth(2);
    parameters.SetScalingTechnique(scalTech);
    parameters.SetRingDim(4096);
    parameters.SetSecurityLevel(HEStd_NotSet);
    auto cc = GenCryptoContext(parameters);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);

    if (scalTech == FIXEDMANUAL || scalTech == FIXEDAUTO) {
        for (const auto& p : cc->GetElementParams()->GetParams())
            EXPECT_EQ(p->GetModulus().Mod(NativeInteger(t)).ConvertToInt<uint64_t>(), 1u)
                    << "modulus " << p->GetModulus();
    }

    auto kp = cc->KeyGen();
    cc->EvalMultKeyGen(kp.secretKey);
    cc->EvalRotateKeyGen(kp.secretKey, {1});

    const size_t n = cc->GetRingDimension();
    const size_t half = n / 2;
    const int64_t ti = static_cast<int64_t>(t);
    std::mt19937_64 rng(1);
    std::vector<int64_t> a(n), b(n), prod(n), rot(n);
    for (size_t i = 0; i < n; ++i) {
        a[i] = static_cast<int64_t>(rng() % t) - ti / 2;
        b[i] = static_cast<int64_t>(rng() % t) - ti / 2;
        prod[i] = CenteredMod(static_cast<__int128>(a[i]) * b[i], ti);
    }
    // EvalRotate by 1 rotates each of the two rows of n/2 slots
    for (size_t i = 0; i < n; ++i)
        rot[i] = a[(i / half) * half + (i % half + 1) % half];

    auto ca = cc->Encrypt(kp.publicKey, cc->MakePackedPlaintext(a));
    auto cb = cc->Encrypt(kp.publicKey, cc->MakePackedPlaintext(b));

    CheckDecrypt(cc, kp.secretKey, ca, a, ti, "Decrypt(Encrypt(a))");
    auto cab = cc->EvalMult(ca, cb);
    if (scalTech == FIXEDMANUAL)
        cc->ModReduceInPlace(cab);
    CheckDecrypt(cc, kp.secretKey, cab, prod, ti, "EvalMult(Enc(a), Enc(b))");
    CheckDecrypt(cc, kp.secretKey, cc->EvalRotate(ca, 1), rot, ti, "EvalRotate(Enc(a), 1)");
}

// primes = 1 mod 2^17: the first below 2^32 (control), the first above 2^32.
// 137439010817 is a 38-bit prime = 1 mod 2^13; FIXEDAUTO and FLEXIBLEAUTO do not reach that size at depth 2.
INSTANTIATE_TEST_SUITE_P(BGVLargePlaintextModulus, UTBGVRNS_LARGE_PTM,
                         ::testing::Values(std::make_tuple(4293918721ULL, FIXEDMANUAL),
                                           std::make_tuple(4296540161ULL, FIXEDMANUAL),
                                           std::make_tuple(4296540161ULL, FIXEDAUTO),
                                           std::make_tuple(4296540161ULL, FLEXIBLEAUTO),
                                           std::make_tuple(4296540161ULL, FLEXIBLEAUTOEXT),
                                           std::make_tuple(137439010817ULL, FLEXIBLEAUTOEXT),
                                           std::make_tuple(137439010817ULL, FIXEDMANUAL)));

// Parameter generation must reject the plaintext modulus with the given error. The text is checked because other
// steps of parameter generation throw for the same parameters when the check is missing.
static void CheckRejected(uint64_t t, uint32_t scalingModSize, const std::string& expected,
                          ScalingTechnique scalTech = FIXEDMANUAL) {
    CCParams<CryptoContextBGVRNS> parameters;
    parameters.SetPlaintextModulus(t);
    parameters.SetMultiplicativeDepth(2);
    parameters.SetScalingTechnique(scalTech);
    if (scalingModSize != 0)
        parameters.SetScalingModSize(scalingModSize);
    parameters.SetRingDim(4096);
    parameters.SetSecurityLevel(HEStd_NotSet);
    std::string msg;
    try {
        GenCryptoContext(parameters);
    } catch (const OpenFHEException& e) {
        msg = e.what();
    }
    EXPECT_NE(msg.find(expected), std::string::npos) << "exception message: \"" << msg << "\"";
}

// With FIXEDMANUAL no modulus of scalingModSize bits is 1 mod t when t has more bits than that. The prime
// search must not be started with such a step: for NATIVE_SIZE = 32 the step does not fit in NativeInteger.
TEST_F(UTBGVRNS_LARGE_PTM, FixedManualModulusSmallerThanStep) {
    CheckRejected(4296540161ULL, 30, "no modulus of 30 bits is 1 modulo lcm(2n, t)");
}

// lcm(2n, t) does not fit in 64 bits for n = 4096 and must not wrap around: the moduli would not be 1 mod t
TEST_F(UTBGVRNS_LARGE_PTM, FixedManualLcmOverflow) {
    CheckRejected((uint64_t(1) << 52) + 1, 0, "is too large: lcm(2n, t) does not fit in 64 bits");
}

// lcm(2n, t) for an odd t, for a t with a smaller and with a larger power of 2 than 2n, and for t = 0, which
// must throw: zero has no odd part, and the search for it would not terminate
TEST_F(UTBGVRNS_LARGE_PTM, LcmCyclOrderPtm) {
    EXPECT_EQ(CryptoParametersBGVRNS::LcmCyclOrderPtm(8192, 65537), uint64_t(8192) * 65537);
    EXPECT_EQ(CryptoParametersBGVRNS::LcmCyclOrderPtm(8192, 12), uint64_t(8192) * 3);
    EXPECT_EQ(CryptoParametersBGVRNS::LcmCyclOrderPtm(8192, uint64_t(3) << 33), uint64_t(3) << 33);
    EXPECT_THROW(CryptoParametersBGVRNS::LcmCyclOrderPtm(8192, 0), OpenFHEException);
}

// A plaintext modulus with more bits than a CRT modulus can have, or with more than 63 bits (encryption scales the
// error by t as an int64_t), must be rejected. The check comes first: without it 2^60 + 1 is reported as an
// overflow of lcm(2n, t) or as a too large first modulus, and 2^63 + 1 passes parameter generation with
// NATIVE_SIZE = 128.
TEST_F(UTBGVRNS_LARGE_PTM, PlaintextModulusAboveMaxBits) {
    const uint32_t maxBits = std::min<uint32_t>(DCRT_MODULUS::MAX_SIZE, 63);
    const std::string expected = "is too large: it has more than " + std::to_string(maxBits) + " bits";
    for (ScalingTechnique scalTech : {FIXEDMANUAL, FIXEDAUTO, FLEXIBLEAUTO, FLEXIBLEAUTOEXT}) {
        CheckRejected((uint64_t(1) << maxBits) + 1, 0, expected, scalTech);
        CheckRejected((uint64_t(1) << 63) + 1, 0, expected, scalTech);
    }
}

// The three tests below depend on the 60-bit limit of the CRT moduli for NATIVE_SIZE = 64
#if NATIVEINT == 64
// For n = 4096 and the default noise parameters the fresh-ciphertext noise bound asks for a modulus above about
// 2^13.3 * t, more than 60 bits for the two moduli below. Both pass the checks of lcm(2n, t): 2^50 has lcm(2n, t) = t, and the
// prime 140737488273409 = 1 mod 2^13 is just below 2^47.
TEST_F(UTBGVRNS_LARGE_PTM, FixedManualFreshNoiseBound) {
    const std::string expected = "exceeds the conservative fresh-ciphertext noise bound for ring dimension 4096";
    CheckRejected(uint64_t(1) << 50, 0, expected);
    CheckRejected(140737488273409ULL, 0, expected);
}

// Too few primes below 2^60 are 1 mod lcm(2n, t) for the 45-bit prime 17592186175489 = 1 mod 2^13. The error
// must name the plaintext modulus as the cause, not the internals of the prime search.
TEST_F(UTBGVRNS_LARGE_PTM, FixedManualNotEnoughPrimes) {
    CheckRejected(17592186175489ULL, 0, "The plaintext modulus is too large: there are not enough primes");
}

// The moduli that the automatic scaling techniques derive from the noise estimates grow with t. The error must
// name the plaintext modulus: for 35 bits the scaling moduli do not fit, for 44 bits the first modulus does not.
// FLEXIBLEAUTOEXT has a smaller first modulus, which does not fit for 47 bits.
TEST_F(UTBGVRNS_LARGE_PTM, AutoModulusAboveMaximum) {
    for (ScalingTechnique scalTech : {FIXEDAUTO, FLEXIBLEAUTO}) {
        CheckRejected(17179926529ULL, 0, "bits for the plaintext modulus 17179926529. Reduce the plaintext modulus",
                      scalTech);
        CheckRejected(17179926529ULL, 0, "The scaling CRT modulus needs more than", scalTech);
    }
    for (ScalingTechnique scalTech : {FIXEDAUTO, FLEXIBLEAUTO})
        CheckRejected(8796093112321ULL, 0, "The first CRT modulus needs more than", scalTech);
    CheckRejected(140737488273409ULL, 0, "The first CRT modulus needs more than", FLEXIBLEAUTOEXT);
}
#endif  // NATIVEINT == 64

// t = 2^33 is 0 modulo 2^32: parameter generation must neither reject it as zero nor loop forever
// while removing factors of 2 (HYBRID key switching also derives the step of the special primes from t)
TEST_F(UTBGVRNS_LARGE_PTM, PowerOfTwoContextGeneration) {
    const uint64_t t = uint64_t(1) << 33;
    for (ScalingTechnique scalTech : {FIXEDMANUAL, FIXEDAUTO}) {
        CCParams<CryptoContextBGVRNS> parameters;
        parameters.SetPlaintextModulus(t);
        parameters.SetMultiplicativeDepth(2);
        parameters.SetScalingTechnique(scalTech);
        parameters.SetKeySwitchTechnique(HYBRID);
        parameters.SetRingDim(4096);
        parameters.SetSecurityLevel(HEStd_NotSet);
        CryptoContext<DCRTPoly> cc;
        ASSERT_NO_THROW(cc = GenCryptoContext(parameters));
        // the moduli of Q and the special primes of P
        const auto cryptoParams = std::dynamic_pointer_cast<CryptoParametersBGVRNS>(cc->GetCryptoParameters());
        for (const auto& p : cryptoParams->GetParamsQP()->GetParams())
            EXPECT_EQ(p->GetModulus().Mod(NativeInteger(t)).ConvertToInt<uint64_t>(), 1u)
                    << "modulus " << p->GetModulus();
    }
}
