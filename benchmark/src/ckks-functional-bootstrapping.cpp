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

#include "ckks-functional-bootstrapping.h"

#include <algorithm>
#include <complex>
#include <cstdint>
#include <exception>
#include <utility>
#include <vector>

// clang-format off
// Keyed by (log p, scaling technique). All rows use HYBRID_TERNARY secrets under HEORG24_128 (the security table of
// the 2024 guidelines: 868 / 1747 / 3523 bits of log(Q'_L P') at N = 2^15 / 2^16 / 2^17; the library checks the
// bound at context generation and a non-compliant row is skipped). The order-1 rows (1 to 12 bits for both
// techniques, 14 and 16 bits for FLEXIBLEAUTO) use, among the ring dimensions, level budgets and dnum values,
// the configuration with the fastest FBT at 36 threads among those that keep the FBT output error below Q/(2p)
// with probability 2^-40 per ciphertext (measured over all N coefficients on inputs covering every residue of p),
// at the smallest scaling factor (Q) that passes there with at least half a bit of margin. Against the
// SPARSE_ENCAPSULATED rows this benchmark used before, the FLEXIBLEAUTO rows need 3 to 4 more bits of Q for the
// rescaling noise of the dense secret, while the FIXEDMANUAL rows pass at the same Q.
// Six rows sit at the smallest ring dimension that meets the bound: there the digit count is the one that keeps
// every digit within one or two auxiliary primes (two or three towers per digit), since the auxiliary modulus is
// what decides whether log(Q'_L P') fits, and Q is one bit smaller than at the next ring (halving N buys about a
// bit of margin).
// The 14- and 16-bit rows rely on the degree-66 exp approximation that SPARSE_ENCAPSULATED and HYBRID_TERNARY use
// above 12 bits.
// No FIXEDMANUAL configuration meets the criterion at 14 or 16 bits within the 59-bit limit on scaling primes.
// UNIFORM_TERNARY rows are left out until subring secret encapsulation (eprint 2025/1594) is implemented.
[[maybe_unused]] const fbt_table arblut_configs = {
    // {log p, scalTech}, {skd, scalTech, QBFVInit, PInput, POutput, Q, Bigq, scaleTHI, scaleStepTHI, order,
    //                     numSlots, ringDim, dnum, lvlBudget}
    {{1, FM},  {HT, FM, Q60,  Q1,  Q1, Q34, Q34,    1.0,  1.0, 1, 1 << 15, 1 << 15, 4, {5, 3}}},
    {{1, FA},  {HT, FA, Q60,  Q1,  Q1, Q26, Q26,    1.0,  1.0, 1, 1 << 14, 1 << 14, 7, {3, 2}}},
    {{2, FM},  {HT, FM, Q60,  Q2,  Q2, Q33, Q33,   16.0,  1.0, 1, 1 << 15, 1 << 15, 3, {4, 3}}},
    {{2, FA},  {HT, FA, Q60,  Q2,  Q2, Q27, Q27,   16.0,  1.0, 1, 1 << 15, 1 << 15, 2, {4, 3}}},
    {{4, FM},  {HT, FM, Q60,  Q4,  Q4, Q37, Q37,   32.0,  1.0, 1, 1 << 15, 1 << 15, 7, {3, 3}}},
    {{4, FA},  {HT, FA, Q60,  Q4,  Q4, Q31, Q31,   32.0,  1.0, 1, 1 << 15, 1 << 15, 3, {3, 3}}},
    {{6, FM},  {HT, FM, Q60,  Q6,  Q6, Q44, Q44,   32.0,  1.0, 1, 1 << 16, 1 << 16, 2, {5, 3}}},
    {{6, FA},  {HT, FA, Q60,  Q6,  Q6, Q35, Q35,   32.0,  1.0, 1, 1 << 15, 1 << 15, 7, {3, 2}}},
    {{8, FM},  {HT, FM, Q60,  Q8,  Q8, Q46, Q46,   32.0,  1.0, 1, 1 << 16, 1 << 16, 4, {5, 3}}},
    {{8, FA},  {HT, FA, Q60,  Q8,  Q8, Q39, Q39,   32.0,  1.0, 1, 1 << 16, 1 << 16, 2, {4, 3}}},
    {{10, FM}, {HT, FM, Q60, Q10, Q10, Q51, Q51,  256.0,  1.0, 1, 1 << 16, 1 << 16, 5, {4, 3}}},
    {{10, FA}, {HT, FA, Q60, Q10, Q10, Q44, Q44,  256.0,  1.0, 1, 1 << 16, 1 << 16, 3, {5, 3}}},
    {{12, FM}, {HT, FM, Q80, Q12, Q12, Q54, Q54, 2000.0,  1.0, 1, 1 << 16, 1 << 16, 7, {3, 2}}},
    {{12, FA}, {HT, FA, Q60, Q12, Q12, Q48, Q48, 2000.0,  1.0, 1, 1 << 16, 1 << 16, 4, {3, 3}}},
    {{14, FA}, {HT, FA, Q60, Q14, Q14, Q52, Q52, 4096.0,  1.0, 1, 1 << 16, 1 << 16, 10, {3, 2}}},
    {{16, FA}, {HT, FA, Q80, Q16, Q16, Q57, Q57, 16384.0, 1.0, 1, 1 << 17, 1 << 17, 2, {5, 2}}},
    {{32, FM}, {HT, FM, Q80, Q32,  Q4, Q71, Q47,  256.0, 16.0, 1, 1 << 16, 1 << 16, 4, {3, 3}}}
};
// clang-format on

[[maybe_unused]] static void FBTSetup(benchmark::State& state) {
    auto t = arblut_configs.at({12, FM});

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

    while (state.KeepRunning()) {
        if (binaryLUT)
            cc->EvalFBTSetup(coeffint, numSlotsCKKS, t.PInput, t.POutput, t.Bigq, keyPair.publicKey, {0, 0}, t.lvlb, 0,
                             0, t.order, t.numSlots);
        else
            cc->EvalFBTSetup(coeffcomp, numSlotsCKKS, t.PInput, t.POutput, t.Bigq, keyPair.publicKey, {0, 0}, t.lvlb, 0,
                             0, t.order, t.numSlots);
    }

    CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
}

[[maybe_unused]] static void FBTKeyGen(benchmark::State& state) {
    auto t = arblut_configs.at({12, FM});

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

    for (auto _ : state) {
        state.PauseTiming();
        CryptoContextImpl<DCRTPoly>::ClearEvalAutomorphismKeys();
        CryptoContextImpl<DCRTPoly>::ClearEvalMultKeys();
        state.ResumeTiming();
        cc->EvalBootstrapKeyGen(keyPair.secretKey, numSlotsCKKS);
        cc->EvalMultKeyGen(keyPair.secretKey);
    }

    CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
}

[[maybe_unused]] static void FBTSignDigit32(benchmark::State& state) {
    auto t = arblut_configs.at({32, FM});

    bool flagSP = (t.numSlots <= t.ringDim / 2);  // sparse packing

    auto numSlotsCKKS = flagSP ? t.numSlots : t.numSlots / 2;

    auto a = t.PInput.ConvertToInt<int64_t>();
    auto b = t.POutput.ConvertToInt<int64_t>();

    auto funcMod = [b](int64_t x) -> int64_t {
        return (x % b);
    };
    auto funcStep = [a, b](int64_t x) -> int64_t {
        return (x % a) >= (b / 2);
    };

    std::vector<int64_t> x = {
            t.PInput.ConvertToInt<int64_t>() / 2, t.PInput.ConvertToInt<int64_t>() / 2 + 1, 0, 3, 16, 33, 64,
            t.PInput.ConvertToInt<int64_t>() - 1};
    if (x.size() < t.numSlots)
        x = Fill<int64_t>(x, t.numSlots);

    auto exact(x);
    std::transform(x.begin(), x.end(), exact.begin(),
                   [&](int64_t elem) { return (elem >= t.PInput.ConvertToDouble() / 2.); });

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

    uint32_t depth = 0;
    if (binaryLUT)
        depth += FHECKKSRNS::GetFBTDepth(t.lvlb, coeffintMod, t.PInput, t.order, t.skd);
    else
        depth += FHECKKSRNS::GetFBTDepth(t.lvlb, coeffcompMod, t.PInput, t.order, t.skd);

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
        cc->EvalFBTSetup(coeffintMod, numSlotsCKKS, t.POutput, t.PInput, t.Bigq, keyPair.publicKey, {0, 0}, t.lvlb, 0,
                         0, t.order, t.numSlots);
    else
        cc->EvalFBTSetup(coeffcompMod, numSlotsCKKS, t.POutput, t.PInput, t.Bigq, keyPair.publicKey, {0, 0}, t.lvlb, 0,
                         0, t.order, t.numSlots);

    cc->EvalBootstrapKeyGen(keyPair.secretKey, numSlotsCKKS);
    cc->EvalMultKeyGen(keyPair.secretKey);

    auto ep = SchemeletRLWEMP::GetElementParams(keyPair.secretKey, depth);

    std::vector<int64_t> coeffint;
    std::vector<std::complex<double>> coeffcomp;
    if (binaryLUT)
        coeffint = coeffintMod;
    else
        coeffcomp = coeffcompMod;

    while (state.KeepRunning()) {
        auto ctxtBFV = SchemeletRLWEMP::EncryptCoeff(x, t.QBFVInit, t.PInput, keyPair.secretKey, ep);

        SchemeletRLWEMP::ModSwitch(ctxtBFV, t.Q, t.QBFVInit);

        uint32_t QBFVBits = t.Q.GetMSB() - 1;

        auto Q = t.Q;
        auto PInput = t.PInput;

        BigInteger QNew;

        const bool checkgt2 = t.POutput.ConvertToInt() > 2;
        const uint32_t pDigitBits = t.POutput.GetMSB() - 1;

        uint64_t scaleTHI = t.scaleTHI;
        bool step = false;
        bool go = QBFVBits > dcrtBits;
        size_t levelsToDrop = 0;
        uint32_t postScalingBits = 0;

        // For arbitrary digit size, pNew > 2, the last iteration needs to evaluate step pNew not mod pNew.
        // Currently this only works when log(pNew) divides log(p).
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
                ctxtAfterFBT = cc->EvalFBT(ctxt, coeffint, pDigitBits, ep->GetModulus(),
                                           scaleTHI * (1 << postScalingBits), levelsToDrop, t.order);
            else
                ctxtAfterFBT = cc->EvalFBT(ctxt, coeffcomp, pDigitBits, ep->GetModulus(),
                                           scaleTHI * (1 << postScalingBits), levelsToDrop, t.order);

            auto polys = SchemeletRLWEMP::ConvertCKKSToRLWE(ctxtAfterFBT, Q);

            if (!step) {
                QNew = Q >> pDigitBits;

                // Subtract digit and switch mod from Q to QNew for BFV ciphertext
                ctxtBFV[0] = (ctxtBFV[0] - polys[0]).MultiplyAndRound(QNew, Q);
                ctxtBFV[0].SwitchModulus(QNew, 1, 0, 0);
                ctxtBFV[1] = (ctxtBFV[1] - polys[1]).MultiplyAndRound(QNew, Q);
                ctxtBFV[1].SwitchModulus(QNew, 1, 0, 0);
                Q >>= pDigitBits;
                PInput >>= pDigitBits;
                QBFVBits -= pDigitBits;
                postScalingBits += pDigitBits;
            } else {
                ctxtBFV[0] = std::move(polys[0]);
                ctxtBFV[1] = std::move(polys[1]);
            }

            go = QBFVBits > dcrtBits;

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
    }

    CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
}

int main(int argc, char** argv) {
    RegisterArbLUTBenchmarks(arblut_configs, "FBTArbLUT/");
    benchmark::RegisterBenchmark("FBTSignDigit32", FBTSignDigit32)->Unit(benchmark::kSecond)->Iterations(4);
    benchmark::RegisterBenchmark("FBTSetup", FBTSetup)->Unit(benchmark::kSecond)->Iterations(10);
    benchmark::RegisterBenchmark("FBTKeyGen", FBTKeyGen)->Unit(benchmark::kSecond)->Iterations(4);

    benchmark::Initialize(&argc, argv);
    if (benchmark::ReportUnrecognizedArguments(argc, argv))
        return 1;
    benchmark::RunSpecifiedBenchmarks();
    benchmark::Shutdown();
    return 0;
}
