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

#ifndef BENCHMARK_INCLUDE_CKKS_FUNCTIONAL_BOOTSTRAPPING_H_
#define BENCHMARK_INCLUDE_CKKS_FUNCTIONAL_BOOTSTRAPPING_H_

#include <algorithm>
#include <complex>
#include <cstdint>
#include <exception>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include "benchmark/benchmark.h"
#include "config_core.h"
#include "cryptocontext.h"
#include "gen-cryptocontext.h"
#include "gtest/gtest.h"
#include "math/hermite.h"
#include "scheme/ckksrns/ckksrns-fhe.h"
#include "scheme/ckksrns/ckksrns-utils.h"
#include "scheme/ckksrns/gen-cryptocontext-ckksrns.h"
#include "schemelet/rlwe-mp.h"

using namespace lbcrypto;

struct fbt_config {
    SecretKeyDist skd;
    ScalingTechnique scalTech;
    BigInteger QBFVInit;
    BigInteger PInput;
    BigInteger POutput;
    BigInteger Q;
    BigInteger Bigq;
    double scaleTHI;
    double scaleStepTHI;
    size_t order;
    uint32_t numSlots;
    uint32_t ringDim;
    uint32_t dnum;
    std::vector<uint32_t> lvlb;
};

using fbt_table = std::map<std::pair<uint32_t, ScalingTechnique>, fbt_config>;

[[maybe_unused]] const BigInteger Q1(BigInteger(1) << 1);
[[maybe_unused]] const BigInteger Q2(BigInteger(1) << 2);
[[maybe_unused]] const BigInteger Q4(BigInteger(1) << 4);
[[maybe_unused]] const BigInteger Q6(BigInteger(1) << 6);
[[maybe_unused]] const BigInteger Q8(BigInteger(1) << 8);
[[maybe_unused]] const BigInteger Q10(BigInteger(1) << 10);
[[maybe_unused]] const BigInteger Q12(BigInteger(1) << 12);
[[maybe_unused]] const BigInteger Q14(BigInteger(1) << 14);
[[maybe_unused]] const BigInteger Q16(BigInteger(1) << 16);
[[maybe_unused]] const BigInteger Q26(BigInteger(1) << 26);
[[maybe_unused]] const BigInteger Q27(BigInteger(1) << 27);
[[maybe_unused]] const BigInteger Q31(BigInteger(1) << 31);
[[maybe_unused]] const BigInteger Q32(BigInteger(1) << 32);
[[maybe_unused]] const BigInteger Q33(BigInteger(1) << 33);
[[maybe_unused]] const BigInteger Q34(BigInteger(1) << 34);
[[maybe_unused]] const BigInteger Q35(BigInteger(1) << 35);
[[maybe_unused]] const BigInteger Q37(BigInteger(1) << 37);
[[maybe_unused]] const BigInteger Q39(BigInteger(1) << 39);
[[maybe_unused]] const BigInteger Q44(BigInteger(1) << 44);
[[maybe_unused]] const BigInteger Q46(BigInteger(1) << 46);
[[maybe_unused]] const BigInteger Q47(BigInteger(1) << 47);
[[maybe_unused]] const BigInteger Q48(BigInteger(1) << 48);
[[maybe_unused]] const BigInteger Q51(BigInteger(1) << 51);
[[maybe_unused]] const BigInteger Q52(BigInteger(1) << 52);
[[maybe_unused]] const BigInteger Q53(BigInteger(1) << 53);
[[maybe_unused]] const BigInteger Q54(BigInteger(1) << 54);
[[maybe_unused]] const BigInteger Q55(BigInteger(1) << 55);
[[maybe_unused]] const BigInteger Q57(BigInteger(1) << 57);
[[maybe_unused]] const BigInteger Q60(BigInteger(1) << 60);
[[maybe_unused]] const BigInteger Q71(BigInteger(1) << 71);
[[maybe_unused]] const BigInteger Q80(BigInteger(1) << 80);

// clang-format off
[[maybe_unused]] constexpr SecretKeyDist    HT = HYBRID_TERNARY;
[[maybe_unused]] constexpr SecretKeyDist    SE = SPARSE_ENCAPSULATED;
[[maybe_unused]] constexpr ScalingTechnique FM = FIXEDMANUAL;
[[maybe_unused]] constexpr ScalingTechnique FA = FLEXIBLEAUTO;

// the security table that matches the secret key distribution (see CKKS_BOOTSTRAPPING.md)
SecurityLevel SecurityLevelFor(SecretKeyDist skd) {
    return (skd == SPARSE_ENCAPSULATED || skd == SPARSE_TERNARY) ? HE_SPARSE_H192_128 : HEORG24_128;
}
// clang-format on

[[maybe_unused]] static void ArbLUTBitsFM(benchmark::internal::Benchmark* b) {
    for (uint32_t bits : {12, 10, 8, 6, 4, 2, 1})
        b->ArgName("bits")->Arg(bits);
}

[[maybe_unused]] static void ArbLUTBitsFA(benchmark::internal::Benchmark* b) {
    for (uint32_t bits : {16, 14, 12, 10, 8, 6, 4, 2, 1})
        b->ArgName("bits")->Arg(bits);
}

// throws when the row does not meet the security bound of its level
static CryptoContext<DCRTPoly> GenFBTContext(const fbt_config& t, uint32_t numSlotsCKKS, uint32_t depth) {
    uint32_t dcrtBits = t.Bigq.GetMSB() - 1;
    CCParams<CryptoContextCKKSRNS> parameters;
    parameters.SetSecretKeyDist(t.skd);
    parameters.SetSecurityLevel(SecurityLevelFor(t.skd));
    parameters.SetScalingModSize(dcrtBits);
    parameters.SetScalingTechnique(t.scalTech);
    parameters.SetFirstModSize(dcrtBits);
    parameters.SetNumLargeDigits(t.dnum);
    parameters.SetBatchSize(numSlotsCKKS);
    parameters.SetRingDim(t.ringDim);
    parameters.SetMultiplicativeDepth(depth);

    auto cc = GenCryptoContext(parameters);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);
    cc->Enable(ADVANCEDSHE);
    cc->Enable(FHE);
    return cc;
}

[[maybe_unused]] static void FBTArbLUT(benchmark::State& state, ScalingTechnique scalTech, const fbt_table* table) {
    auto t = table->at({static_cast<uint32_t>(state.range(0)), scalTech});

    bool flagSP = (t.numSlots <= t.ringDim / 2);  // sparse packing

    auto numSlotsCKKS = flagSP ? t.numSlots : t.numSlots / 2;

    auto a = t.PInput.ConvertToInt<int64_t>();
    auto b = t.POutput.ConvertToInt<int64_t>();
    auto f = [a, b](int64_t x) -> int64_t {
        return (x % a - a / 2) % b;
    };

    std::vector<int64_t> x = {
            (t.PInput.ConvertToInt<int64_t>() / 2), (t.PInput.ConvertToInt<int64_t>() / 2) + 1, 0, 3, 16, 33, 64,
            (t.PInput.ConvertToInt<int64_t>() - 1)};
    if (x.size() < t.numSlots)
        x = Fill<int64_t>(x, t.numSlots);

    std::vector<int64_t> coeffint;
    std::vector<std::complex<double>> coeffcomp;
    bool binaryLUT = (t.PInput.ConvertToInt() == 2) && (t.order == 1);
    if (binaryLUT)  // coeffs for [1, cos^2(pi x)], not [1, cos(2pi x)]
        coeffint = {f(1), f(0) - f(1)};
    else  // divided by 2
        coeffcomp = GetHermiteTrigCoefficients(f, t.PInput.ConvertToInt(), t.order, t.scaleTHI);

    uint32_t depth = 0;
    if (binaryLUT)
        depth += FHECKKSRNS::GetFBTDepth(t.lvlb, coeffint, t.PInput, t.order, t.skd);
    else
        depth += FHECKKSRNS::GetFBTDepth(t.lvlb, coeffcomp, t.PInput, t.order, t.skd);

    CryptoContext<DCRTPoly> cc;
    try {
        cc = GenFBTContext(t, numSlotsCKKS, depth);
    } catch (const std::exception& e) {
        state.SkipWithError(e.what());
        CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
        return;
    }

    auto keyPair = cc->KeyGen();

    if (binaryLUT)
        cc->EvalFBTSetup(coeffint, numSlotsCKKS, t.PInput, t.POutput, t.Bigq, keyPair.publicKey, {0, 0}, t.lvlb, 0, 0,
                         t.order, t.numSlots);
    else
        cc->EvalFBTSetup(coeffcomp, numSlotsCKKS, t.PInput, t.POutput, t.Bigq, keyPair.publicKey, {0, 0}, t.lvlb, 0, 0,
                         t.order, t.numSlots);

    cc->EvalBootstrapKeyGen(keyPair.secretKey, numSlotsCKKS);
    cc->EvalMultKeyGen(keyPair.secretKey);

    auto ep = SchemeletRLWEMP::GetElementParams(keyPair.secretKey, depth);

    auto ctxtBFV = SchemeletRLWEMP::EncryptCoeff(x, t.QBFVInit, t.PInput, keyPair.secretKey, ep);

    SchemeletRLWEMP::ModSwitch(ctxtBFV, t.Q, t.QBFVInit);

    auto ctxt = SchemeletRLWEMP::ConvertRLWEToCKKS(*cc, ctxtBFV, keyPair.publicKey, t.Bigq, numSlotsCKKS, depth);

    while (state.KeepRunning()) {
        Ciphertext<DCRTPoly> ctxtAfterFBT;
        if (binaryLUT)
            ctxtAfterFBT = cc->EvalFBT(ctxt, coeffint, t.PInput.GetMSB() - 1, ep->GetModulus(), t.scaleTHI, 0, t.order);
        else
            ctxtAfterFBT =
                    cc->EvalFBT(ctxt, coeffcomp, t.PInput.GetMSB() - 1, ep->GetModulus(), t.scaleTHI, 0, t.order);
        ctxtAfterFBT.reset();
    }

    CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
}

[[maybe_unused]] static void RegisterArbLUTBenchmarks(const fbt_table& table, const std::string& prefix) {
    benchmark::RegisterBenchmark(prefix + "FM", FBTArbLUT, FM, &table)
            ->Unit(benchmark::kSecond)
            ->Iterations(4)
            ->Apply(ArbLUTBitsFM);
    benchmark::RegisterBenchmark(prefix + "FA", FBTArbLUT, FA, &table)
            ->Unit(benchmark::kSecond)
            ->Iterations(4)
            ->Apply(ArbLUTBitsFA);
}

#endif  // BENCHMARK_INCLUDE_CKKS_FUNCTIONAL_BOOTSTRAPPING_H_
