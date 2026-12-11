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

#ifndef BENCHMARK_INCLUDE_CKKS_BOOTSTRAPPING_H_
#define BENCHMARK_INCLUDE_CKKS_BOOTSTRAPPING_H_

#include <cmath>
#include <cstdint>
#include <exception>
#include <limits>
#include <string>
#include <utility>
#include <vector>

#include "benchmark/benchmark.h"
#include "config_core.h"
#include "cryptocontext.h"
#include "gen-cryptocontext.h"
#include "scheme/ckksrns/ckksrns-fhe.h"
#include "scheme/ckksrns/gen-cryptocontext-ckksrns.h"

using namespace lbcrypto;

namespace {

struct boot_config {
    uint32_t ringDim;
    uint32_t slots;
    uint32_t dcrtBits;
    uint32_t firstMod;
    uint32_t numDigits;
    uint32_t levels;  // levels an application can spend between two bootstrappings
    uint32_t iters;
    std::vector<uint32_t> lvlb;
    SecretKeyDist skdst;
    ScalingTechnique stech;
    uint32_t precision;  // single-round precision handed to the second iteration
};

[[maybe_unused]] constexpr ScalingTechnique FA = FLEXIBLEAUTO;
[[maybe_unused]] constexpr ScalingTechnique FM = FIXEDMANUAL;
[[maybe_unused]] constexpr ScalingTechnique CS = COMPOSITESCALINGAUTO;
[[maybe_unused]] constexpr SecretKeyDist HT = HYBRID_TERNARY;
[[maybe_unused]] constexpr SecretKeyDist UT = UNIFORM_TERNARY;
[[maybe_unused]] constexpr SecretKeyDist SE = SPARSE_ENCAPSULATED;

// the security table that matches the secret key distribution (see CKKS_BOOTSTRAPPING.md)
SecurityLevel SecurityLevelFor(SecretKeyDist skd) {
    return (skd == SPARSE_ENCAPSULATED || skd == SPARSE_TERNARY) ? HE_SPARSE_H192_128 : HEORG24_128;
}

uint32_t GetDepth(const boot_config& t, bool stcFirst) {
    uint32_t depth = t.levels + FHECKKSRNS::GetBootstrapDepth(t.lvlb, t.skdst) + (t.iters - 1);
    return (stcFirst || t.iters == 1) ? depth : depth + 1;
}

CryptoContext<DCRTPoly> GenBootContext(const boot_config& t, uint32_t depth) {
    CCParams<CryptoContextCKKSRNS> parameters;
    parameters.SetSecretKeyDist(t.skdst);
    parameters.SetSecurityLevel(SecurityLevelFor(t.skdst));
    parameters.SetRingDim(t.ringDim);
    parameters.SetScalingModSize(t.dcrtBits);
    parameters.SetFirstModSize(t.firstMod);
    parameters.SetNumLargeDigits(t.numDigits);
    parameters.SetScalingTechnique(t.stech);
    parameters.SetKeySwitchTechnique(HYBRID);
    parameters.SetMultiplicativeDepth(depth);

    auto cc = GenCryptoContext(parameters);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);
    cc->Enable(ADVANCEDSHE);
    cc->Enable(FHE);
    return cc;
}

std::vector<double> BuildInput(uint32_t slots) {
    std::vector<double> input(slots);
    for (uint32_t i = 0; i < slots; ++i)
        input[i] = -1.0 + 2.0 * i / slots;
    return input;
}

double MeanPrecisionBits(const std::vector<double>& expected, const std::vector<double>& actual) {
    double sumError = 0.0;
    for (size_t i = 0; i < expected.size(); ++i)
        sumError += std::abs(expected[i] - actual[i]);
    const double meanError = sumError / expected.size();
    return (meanError == 0.0) ? std::numeric_limits<double>::infinity() : -std::log2(meanError);
}

[[maybe_unused]] void CKKSBootstrap(benchmark::State& state, const boot_config& t, bool stcFirst) {
    const uint32_t depth = GetDepth(t, stcFirst);
    CryptoContext<DCRTPoly> cc;
    try {
        cc = GenBootContext(t, depth);  // throws when the row does not meet the security bound of its level
    } catch (const std::exception& e) {
        state.SkipWithError(e.what());
        CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
        return;
    }

    cc->EvalBootstrapSetup(t.lvlb, {0, 0}, t.slots, 0, true, stcFirst);

    auto keyPair = cc->KeyGen();
    cc->EvalMultKeyGen(keyPair.secretKey);
    cc->EvalBootstrapKeyGen(keyPair.secretKey, t.slots);

    // One iteration of ModRaise-first bootstrapping takes its input at the bottom level: the scaling by 2^-c that
    // precedes the modulus raise (c = GetCKKSBootCorrection) is folded into the input, here into the encoding and
    // in an application into its last multiplication, and EvalBootstrap is told so (correctionApplied). Two
    // iterations use the plain flow, with the input one level above the bottom; the StC-first variant takes its
    // input lvlb[1] levels above the bottom, for its SlotsToCoeffs.
    const bool correctionApplied = !stcFirst && t.iters == 1;
    const uint32_t correction = correctionApplied ? cc->GetCKKSBootCorrection() : 0;
    const uint32_t reserve = stcFirst ? t.lvlb[1] : correctionApplied ? 0 : 1;

    auto x = BuildInput(t.slots);
    std::vector<double> input(x);
    for (auto& v : input)
        v = std::ldexp(v, -static_cast<int>(correction));
    auto ptxt = cc->MakeCKKSPackedPlaintext(input, 1, depth - reserve, nullptr, t.slots);
    ptxt->SetLength(t.slots);
    auto ctxt = cc->Encrypt(keyPair.publicKey, ptxt);

    Ciphertext<DCRTPoly> ctxtAfter;
    for (auto _ : state)
        ctxtAfter = cc->EvalBootstrap(ctxt, t.iters, t.precision, correctionApplied);

    Plaintext result;
    cc->Decrypt(keyPair.secretKey, ctxtAfter, &result);
    result->SetLength(t.slots);
    state.counters["precision"] = MeanPrecisionBits(x, result->GetRealPackedValue());
    state.counters["levels"] = depth - ctxtAfter->GetLevel() - (ctxtAfter->GetNoiseScaleDeg() - 1) - reserve;

    CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
}

std::string RowName(const boot_config& t) {
    return std::string(t.stech == FA ? "FA" :
                       t.stech == FM ? "FM" :
                                       "CS") +
           (t.skdst == HT ? "" :
            t.skdst == UT ? "/UT" :
                            "/SE") +
           "/logN:" + std::to_string(static_cast<uint32_t>(std::log2(t.ringDim))) +
           "/logSlots:" + std::to_string(static_cast<uint32_t>(std::log2(t.slots))) +
           "/sf:" + std::to_string(t.dcrtBits) + "/first:" + std::to_string(t.firstMod) +
           "/levels:" + std::to_string(t.levels) + "/iters:" + std::to_string(t.iters) +
           "/dnum:" + std::to_string(t.numDigits);
}

void RegisterBootBenchmarks(const std::vector<boot_config>& table, const std::string& suffix) {
    for (const auto& t : table) {
        benchmark::RegisterBenchmark("CKKSBoot" + suffix + RowName(t), CKKSBootstrap, t, false)
                ->Unit(benchmark::kSecond)
                ->Iterations(4);
        benchmark::RegisterBenchmark("CKKSBootStC" + suffix + RowName(t), CKKSBootstrap, t, true)
                ->Unit(benchmark::kSecond)
                ->Iterations(4);
    }
}

}  // namespace

#endif  // BENCHMARK_INCLUDE_CKKS_BOOTSTRAPPING_H_
