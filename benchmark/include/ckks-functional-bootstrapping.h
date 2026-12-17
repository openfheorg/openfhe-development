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
#include <cmath>
#include <complex>
#include <cstdint>
#include <exception>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include "benchmark/benchmark.h"
#include "ckks-benchmark-common.h"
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

[[maybe_unused]] static void ArbLUTBitsFM(benchmark::internal::Benchmark* b) {
    for (uint32_t bits : {12, 10, 8, 6, 4, 2, 1})
        b->ArgName("bits")->Arg(bits);
}

[[maybe_unused]] static void ArbLUTBitsFA(benchmark::internal::Benchmark* b) {
    for (uint32_t bits : {16, 14, 12, 10, 8, 6, 4, 2, 1})
        b->ArgName("bits")->Arg(bits);
}

// throws when the row does not meet the security bound of its level
static CryptoContext<DCRTPoly> GenFBTContext(const fbt_config& t, uint32_t numSlotsCKKS, uint32_t depth,
                                             uint32_t firstModBits = 0) {
    uint32_t dcrtBits = t.Bigq.GetMSB() - 1;
    CCParams<CryptoContextCKKSRNS> parameters;
    parameters.SetSecretKeyDist(t.skd);
    parameters.SetSecurityLevel(SecurityLevelFor(t.skd));
    parameters.SetScalingModSize(dcrtBits);
    parameters.SetScalingTechnique(t.scalTech);
    parameters.SetFirstModSize(firstModBits ? firstModBits : dcrtBits);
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

struct sign_config {
    SecretKeyDist skd;
    uint32_t inputBits;
    uint32_t digitBits;
    uint32_t numSlots;
    uint32_t ringDim;
    uint32_t dnum;
    std::vector<uint32_t> lvlb;
    uint32_t logq;
    double scaleTHI;
    double scaleStepTHI;
    uint32_t firstModBits = 0;
    ScalingTechnique scalTech = FA;
};

[[maybe_unused]] static void FBTSign(benchmark::State& state, const sign_config& s) {
    const uint32_t paddedBits = (s.inputBits + s.digitBits - 1) / s.digitBits * s.digitBits;
    const uint32_t logQ = paddedBits - s.digitBits + s.logq;
    const uint32_t firstBits = s.firstModBits ? s.firstModBits : s.logq;
    const uint32_t lvlsAfter = (paddedBits + 15 > firstBits) ? (paddedBits + 15 - firstBits + s.logq - 1) / s.logq : 0;
    const BigInteger pInput(BigInteger(1) << s.inputBits);
    const fbt_config t{s.skd,
                       s.scalTech,
                       BigInteger(1) << (logQ + 10),
                       BigInteger(1) << paddedBits,
                       BigInteger(1) << s.digitBits,
                       BigInteger(1) << logQ,
                       BigInteger(1) << s.logq,
                       s.scaleTHI,
                       s.scaleStepTHI,
                       1,
                       s.numSlots,
                       s.ringDim,
                       s.dnum,
                       s.lvlb};

    bool flagSP = (t.numSlots <= t.ringDim / 2);  // sparse packing

    auto numSlotsCKKS = flagSP ? t.numSlots : t.numSlots / 2;

    auto b = t.POutput.ConvertToInt<int64_t>();

    auto funcMod = [b](int64_t x) -> int64_t {
        return (x % b);
    };
    auto funcStep = [b](int64_t x) -> int64_t {
        return x >= (b / 2);
    };

    // inputs of 64 bits are passed as int64_t values of the same residue modulo 2^64
    const uint32_t signBit = s.inputBits - 1;
    const uint64_t half = uint64_t(1) << signBit;
    const uint64_t maxInput = (s.inputBits == 64) ? static_cast<uint64_t>(-1) : (uint64_t(1) << s.inputBits) - 1;
    const std::vector<int64_t> pattern = {
            static_cast<int64_t>(half),    static_cast<int64_t>(half + 1), static_cast<int64_t>(half - 1), 0, 3, 33, 64,
            static_cast<int64_t>(maxInput)};
    // iteration i starts the pattern at its i-th value, so that the rows with fewer values than the pattern check
    // inputs of both signs over their iterations
    auto inputFor = [&](size_t iteration) {
        std::vector<int64_t> v(pattern);
        std::rotate(v.begin(), v.begin() + iteration % v.size(), v.end());
        if (v.size() < t.numSlots)
            v = Fill<int64_t>(v, t.numSlots);
        v.resize(t.numSlots);
        return v;
    };

    std::vector<int64_t> coeffintMod;
    std::vector<std::complex<double>> coeffcompMod;
    std::vector<std::complex<double>> coeffcompStep;
    bool binaryLUT = (t.POutput.ConvertToInt() == 2) && (t.order == 1);
    if (binaryLUT) {
        coeffintMod = {funcMod(1), funcMod(0) - funcMod(1)};  // coeffs for [1, cos^2(pi x)], not [1, cos(2pi x)]
    } else {
        coeffcompMod =
                GetHermiteTrigCoefficients(funcMod, t.POutput.ConvertToInt(), t.order, t.scaleTHI);  // divided by 2
        coeffcompStep = GetHermiteTrigCoefficients(funcStep, t.POutput.ConvertToInt(), t.order,
                                                   t.scaleStepTHI);  // divided by 2
    }

    uint32_t dcrtBits = t.Bigq.GetMSB() - 1;

    uint32_t depth = lvlsAfter;
    if (binaryLUT)
        depth += FHECKKSRNS::GetFBTDepth(t.lvlb, coeffintMod, t.POutput, t.order, t.skd);
    else
        depth += FHECKKSRNS::GetFBTDepth(t.lvlb, coeffcompMod, t.POutput, t.order, t.skd);

    CryptoContext<DCRTPoly> cc;
    try {
        cc = GenFBTContext(t, numSlotsCKKS, depth, firstBits);
    } catch (const std::exception& e) {
        state.SkipWithError(e.what());
        CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
        return;
    }

    auto keyPair = cc->KeyGen();

    if (binaryLUT)
        cc->EvalFBTSetup(coeffintMod, numSlotsCKKS, t.POutput, t.PInput, t.Bigq, keyPair.publicKey, {0, 0}, t.lvlb,
                         lvlsAfter, 0, t.order, t.numSlots);
    else
        cc->EvalFBTSetup(coeffcompMod, numSlotsCKKS, t.POutput, t.PInput, t.Bigq, keyPair.publicKey, {0, 0}, t.lvlb,
                         lvlsAfter, 0, t.order, t.numSlots);

    cc->EvalBootstrapKeyGen(keyPair.secretKey, numSlotsCKKS);
    cc->EvalMultKeyGen(keyPair.secretKey);

    auto ep = SchemeletRLWEMP::GetElementParams(keyPair.secretKey, depth);

    // an input of B bits encrypted with plaintext modulus 2^B is the input shifted to the padded size
    auto epEnc = SchemeletRLWEMP::GetElementParams(keyPair.secretKey, depth - lvlsAfter);

    const bool checkgt2 = t.POutput.ConvertToInt() > 2;
    const uint32_t pDigitBits = t.POutput.GetMSB() - 1;

    std::vector<Poly> ctxtBFV;
    BigInteger Q;
    BigInteger PInput;
    size_t iteration = 0;
    int64_t wrong = 0;

    for (auto _ : state) {
        state.PauseTiming();
        const auto x = inputFor(iteration++);
        ctxtBFV = SchemeletRLWEMP::EncryptCoeff(x, t.QBFVInit, pInput, keyPair.secretKey, epEnc);
        SchemeletRLWEMP::ModSwitch(ctxtBFV, t.Q, t.QBFVInit);
        state.ResumeTiming();

        Q = t.Q;
        PInput = t.PInput;
        uint32_t QBFVBits = t.Q.GetMSB() - 1;

        std::vector<int64_t> coeffint = coeffintMod;
        std::vector<std::complex<double>> coeffcomp = coeffcompMod;
        uint64_t scaleTHI = t.scaleTHI;
        bool step = false;
        bool go = QBFVBits > dcrtBits;
        size_t levelsToDrop = 0;

        while (go) {
            auto encryptedDigit = ctxtBFV;

            // Apply mod q
            encryptedDigit[0].SwitchModulus(t.Bigq, 1, 0, 0);
            encryptedDigit[1].SwitchModulus(t.Bigq, 1, 0, 0);

            auto ctxt = SchemeletRLWEMP::ConvertRLWEToCKKS(*cc, encryptedDigit, keyPair.publicKey, t.Bigq, numSlotsCKKS,
                                                           depth);

            // Bootstrap the digit.
            Ciphertext<DCRTPoly> ctxtAfterFBT;
            if (binaryLUT)
                ctxtAfterFBT =
                        cc->EvalFBT(ctxt, coeffint, pDigitBits, ep->GetModulus(), scaleTHI, levelsToDrop, t.order);
            else
                ctxtAfterFBT =
                        cc->EvalFBT(ctxt, coeffcomp, pDigitBits, ep->GetModulus(), scaleTHI, levelsToDrop, t.order);

            // converted modulo the initial Q, where every digit has the scale of the input, then reduced to the
            // current modulus
            auto polys = SchemeletRLWEMP::ConvertCKKSToRLWE(ctxtAfterFBT, t.Q);
            polys[0].SwitchModulus(Q, 1, 0, 0);
            polys[1].SwitchModulus(Q, 1, 0, 0);

            if (!step) {
                BigInteger QNew = Q >> pDigitBits;

                // Subtract digit and switch mod from Q to QNew for BFV ciphertext
                ctxtBFV[0] = (ctxtBFV[0] - polys[0]).MultiplyAndRound(QNew, Q);
                ctxtBFV[0].SwitchModulus(QNew, 1, 0, 0);
                ctxtBFV[1] = (ctxtBFV[1] - polys[1]).MultiplyAndRound(QNew, Q);
                ctxtBFV[1].SwitchModulus(QNew, 1, 0, 0);
                Q >>= pDigitBits;
                PInput >>= pDigitBits;
                QBFVBits -= pDigitBits;
            } else {
                ctxtBFV[0] = std::move(polys[0]);
                ctxtBFV[1] = std::move(polys[1]);
            }

            go = QBFVBits > dcrtBits;

            // the top digit goes through the step function instead of the floor
            if (checkgt2 && !go && !step) {
                if (!binaryLUT)
                    coeffcomp = coeffcompStep;
                scaleTHI = t.scaleStepTHI;
                step = true;
                go = true;
                int64_t lvlsToDrop = GetMultiplicativeDepthByCoeffVector(coeffcompMod, true) -
                                     GetMultiplicativeDepthByCoeffVector(coeffcompStep, true);
                if (coeffcompMod.size() > 4 && lvlsToDrop > 0)
                    levelsToDrop = lvlsToDrop;
            }
        }

        state.PauseTiming();
        auto computed =
                SchemeletRLWEMP::DecryptCoeff(ctxtBFV, Q, PInput, keyPair.secretKey, ep, numSlotsCKKS, t.numSlots);
        for (size_t i = 0; i < x.size(); ++i)
            wrong += (computed[i] != static_cast<int64_t>((static_cast<uint64_t>(x[i]) >> signBit) & 1));
        state.ResumeTiming();
    }
    // wrong signs over all iterations
    state.counters["wrong"] = wrong;

    CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
}

[[maybe_unused]] static void RegisterSignBenchmarks(const std::vector<sign_config>& table, const std::string& prefix) {
    for (const auto& s : table) {
        std::string name = prefix + (s.skd == HT ? "HT" : "SE") + (s.scalTech == FM ? "/FM" : "/FA") +
                           "/bits:" + std::to_string(s.inputBits) + "/digit:" + std::to_string(s.digitBits) +
                           "/slots:" + std::to_string(s.numSlots) +
                           "/logN:" + std::to_string(static_cast<uint32_t>(std::log2(s.ringDim))) +
                           "/dnum:" + std::to_string(s.dnum) +
                           (s.firstModBits ? "/first:" + std::to_string(s.firstModBits) : std::string());
        benchmark::RegisterBenchmark(name, FBTSign, s)->Unit(benchmark::kSecond)->Iterations(4);
    }
}

#endif  // BENCHMARK_INCLUDE_CKKS_FUNCTIONAL_BOOTSTRAPPING_H_
