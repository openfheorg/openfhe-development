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
#include <cmath>
#include <complex>
#include <cstdint>
#include <exception>
#include <string>
#include <utility>
#include <vector>

// clang-format off
// Keyed by (log p, scaling technique). All rows use HYBRID_TERNARY secrets under HEORG24_128 (the security table of
// the 2024 guidelines: 430 / 868 / 1747 / 3523 bits of log(Q'_L P') at N = 2^14 / 2^15 / 2^16 / 2^17; the library checks the
// bound at context generation and a non-compliant row is skipped). The order-1 rows (1 to 12 bits for both
// techniques, 14 and 16 bits for FLEXIBLEAUTO) use, among the ring dimensions, level budgets and dnum values,
// the configuration with the fastest FBT at 36 threads among those that keep the FBT output error below Q/(2p)
// with probability 2^-40 per ciphertext (measured over all N coefficients on inputs covering every residue of p),
// at the smallest scaling factor (Q) that passes there with at least half a bit of margin. Against the
// SPARSE_ENCAPSULATED rows this benchmark used before, the FLEXIBLEAUTO rows need 2 to 6 more bits of Q (mostly 4)
// for the rescaling noise of the dense secret, while the FIXEDMANUAL rows stay within two bits.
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
    {{16, FA}, {HT, FA, Q80, Q16, Q16, Q57, Q57, 16384.0, 1.0, 1, 1 << 17, 1 << 17, 2, {5, 2}}}
};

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
};

// Multiprecision sign (AKP25, Algorithms 2 and 3) of 32- and 64-bit inputs with d-bit digits under FLEXIBLEAUTO, for
// 1, 64 and N values. Q follows from log Q - log q = B - d, where B is the input size rounded up to a multiple of d,
// and the sign keeps the fewest levels after each functional bootstrapping for which the output modulus exceeds the
// input space by 15 bits; a row that sets firstModBits uses a first modulus of that size, which lowers the levels kept
// by one. Each row is the fastest configuration found at 36 threads near the d-bit lookup table with the same number
// of slots in Table 7 of arXiv 2611.31335 whose estimated probability of a wrong sign is at most 2^-40 per ciphertext.
const std::vector<sign_config> sign_configs = {
    // skd, inputBits, digitBits, numSlots, ringDim, dnum, lvlb, logq, scaleTHI, scaleStepTHI, firstModBits
    {HT, 32, 1,       1, 1 << 14, 3, {1, 1}, 25,  1.0,  1.0},
    {HT, 32, 1,      64, 1 << 14, 6, {1, 1}, 26,  1.0,  1.0, 47},
    {HT, 32, 1, 1 << 15, 1 << 15, 2, {3, 2}, 30,  1.0,  1.0, 47},
    {HT, 32, 2,       1, 1 << 15, 1, {1, 1}, 26, 16.0,  4.0, 47},
    {HT, 32, 2,      64, 1 << 15, 2, {1, 1}, 26, 16.0,  4.0},
    {HT, 32, 2, 1 << 15, 1 << 15, 5, {5, 3}, 30, 16.0,  4.0},
    {HT, 32, 4,       1, 1 << 15, 2, {1, 1}, 31, 32.0,  8.0},
    {HT, 32, 4,      64, 1 << 15, 2, {1, 1}, 31, 32.0,  8.0},
    {HT, 32, 4, 1 << 15, 1 << 15, 4, {3, 2}, 33, 32.0,  8.0},
    {HT, 32, 6,       1, 1 << 15, 3, {1, 1}, 31, 32.0, 16.0},
    {HT, 32, 6,      64, 1 << 15, 3, {1, 1}, 32, 32.0, 16.0},
    {HT, 32, 6, 1 << 16, 1 << 16, 2, {5, 3}, 37, 32.0, 16.0, 51},
    {HT, 32, 8,       1, 1 << 16, 3, {1, 1}, 36, 32.0, 32.0, 47},
    {HT, 32, 8,      64, 1 << 16, 2, {2, 2}, 37, 32.0, 32.0},
    {HT, 32, 8, 1 << 16, 1 << 16, 3, {5, 3}, 42, 32.0, 32.0, 47},
    {SE, 32, 1,       1, 1 << 15, 1, {1, 1}, 24,  1.0,  1.0, 47},
    {SE, 32, 1,      64, 1 << 15, 1, {1, 1}, 24,  1.0,  1.0, 47},
    {SE, 32, 1, 1 << 15, 1 << 15, 3, {5, 3}, 27,  1.0,  1.0, 47},
    {SE, 32, 2,       1, 1 << 15, 2, {1, 1}, 24, 16.0,  4.0},
    {SE, 32, 2,      64, 1 << 15, 2, {1, 1}, 24, 16.0,  4.0},
    {SE, 32, 2, 1 << 15, 1 << 15, 4, {4, 3}, 28, 16.0,  4.0},
    {SE, 32, 4,       1, 1 << 15, 2, {1, 1}, 25, 32.0,  8.0},
    {SE, 32, 4,      64, 1 << 15, 2, {1, 1}, 26, 32.0,  8.0},
    {SE, 32, 4, 1 << 15, 1 << 15, 4, {3, 2}, 29, 32.0,  8.0},
    {SE, 32, 6,       1, 1 << 15, 4, {1, 1}, 28, 32.0, 16.0},
    {SE, 32, 6,      64, 1 << 15, 4, {1, 1}, 29, 32.0, 16.0},
    {SE, 32, 6, 1 << 16, 1 << 16, 2, {4, 3}, 34, 32.0, 16.0},
    {SE, 32, 8,       1, 1 << 16, 2, {1, 1}, 32, 32.0, 32.0, 47},
    {SE, 32, 8,      64, 1 << 16, 2, {1, 1}, 33, 32.0, 32.0, 47},
    {SE, 32, 8, 1 << 16, 1 << 16, 4, {3, 2}, 47, 32.0, 32.0},
    {HT, 64, 1,       1, 1 << 14, 7, {1, 1}, 27,  1.0,  1.0},
    {HT, 64, 1,      64, 1 << 14, 7, {1, 1}, 27,  1.0,  1.0},
    {HT, 64, 1, 1 << 15, 1 << 15, 3, {5, 3}, 31,  1.0,  1.0, 48},
    {HT, 64, 2,       1, 1 << 15, 2, {1, 1}, 27, 16.0,  4.0},
    {HT, 64, 2,      64, 1 << 15, 2, {1, 1}, 27, 16.0,  4.0},
    {HT, 64, 2, 1 << 15, 1 << 15, 5, {4, 3}, 31, 16.0,  4.0},
    {HT, 64, 4,       1, 1 << 15, 2, {1, 1}, 31, 32.0,  8.0},
    {HT, 64, 4,      64, 1 << 15, 2, {1, 1}, 31, 32.0,  8.0},
    {HT, 64, 4, 1 << 15, 1 << 15, 4, {2, 2}, 33, 32.0,  8.0},
    {HT, 64, 6,       1, 1 << 15, 3, {1, 1}, 31, 32.0, 16.0},
    {HT, 64, 6,      64, 1 << 15, 4, {1, 1}, 32, 32.0, 16.0},
    {HT, 64, 6, 1 << 16, 1 << 16, 2, {5, 3}, 41, 32.0, 16.0},
    {HT, 64, 8,       1, 1 << 16, 2, {1, 1}, 40, 32.0, 32.0},
    {HT, 64, 8,      64, 1 << 16, 2, {1, 1}, 40, 32.0, 32.0},
    {HT, 64, 8, 1 << 16, 1 << 16, 2, {3, 2}, 42, 32.0, 32.0},
    {SE, 64, 1,       1, 1 << 15, 1, {1, 1}, 27,  1.0,  1.0, 52},
    {SE, 64, 1,      64, 1 << 15, 1, {1, 1}, 27,  1.0,  1.0, 52},
    {SE, 64, 1, 1 << 15, 1 << 15, 3, {5, 3}, 27,  1.0,  1.0},
    {SE, 64, 2,       1, 1 << 15, 2, {1, 1}, 27, 16.0,  4.0},
    {SE, 64, 2,      64, 1 << 15, 2, {1, 1}, 27, 16.0,  4.0},
    {SE, 64, 2, 1 << 15, 1 << 15, 6, {4, 3}, 28, 16.0,  4.0},
    {SE, 64, 4,       1, 1 << 15, 3, {1, 1}, 27, 32.0,  8.0},
    {SE, 64, 4,      64, 1 << 15, 3, {1, 1}, 27, 32.0,  8.0},
    {SE, 64, 4, 1 << 15, 1 << 15, 7, {2, 2}, 30, 32.0,  8.0, 49},
    {SE, 64, 6,       1, 1 << 15, 4, {1, 1}, 28, 32.0, 16.0},
    {SE, 64, 6,      64, 1 << 15, 4, {1, 1}, 29, 32.0, 16.0},
    {SE, 64, 6, 1 << 16, 1 << 16, 2, {4, 3}, 41, 32.0, 16.0},
    {SE, 64, 8,       1, 1 << 16, 2, {1, 1}, 40, 32.0, 32.0},
    {SE, 64, 8,      64, 1 << 16, 3, {1, 1}, 40, 32.0, 32.0},
    {SE, 64, 8, 1 << 16, 1 << 16, 5, {3, 2}, 47, 32.0, 32.0},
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

[[maybe_unused]] static void FBTSign(benchmark::State& state, const sign_config& s) {
    const uint32_t paddedBits = (s.inputBits + s.digitBits - 1) / s.digitBits * s.digitBits;
    const uint32_t logQ = paddedBits - s.digitBits + s.logq;
    const uint32_t firstBits = s.firstModBits ? s.firstModBits : s.logq;
    const uint32_t lvlsAfter = (paddedBits + 15 > firstBits) ? (paddedBits + 15 - firstBits + s.logq - 1) / s.logq : 0;
    const BigInteger pInput(BigInteger(1) << s.inputBits);
    const fbt_config t{s.skd,
                       FA,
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

int main(int argc, char** argv) {
    RegisterArbLUTBenchmarks(arblut_configs, "FBTArbLUT/");
    for (const auto& s : sign_configs) {
        std::string name = std::string("FBTSign/") + (s.skd == HT ? "HT" : "SE") +
                           "/bits:" + std::to_string(s.inputBits) + "/digit:" + std::to_string(s.digitBits) +
                           "/slots:" + std::to_string(s.numSlots) +
                           "/logN:" + std::to_string(static_cast<uint32_t>(std::log2(s.ringDim))) +
                           "/dnum:" + std::to_string(s.dnum) +
                           (s.firstModBits ? "/first:" + std::to_string(s.firstModBits) : std::string());
        benchmark::RegisterBenchmark(name, FBTSign, s)->Unit(benchmark::kSecond)->Iterations(4);
    }
    benchmark::RegisterBenchmark("FBTSetup", FBTSetup)->Unit(benchmark::kSecond)->Iterations(10);
    benchmark::RegisterBenchmark("FBTKeyGen", FBTKeyGen)->Unit(benchmark::kSecond)->Iterations(4);

    benchmark::Initialize(&argc, argv);
    if (benchmark::ReportUnrecognizedArguments(argc, argv))
        return 1;
    benchmark::RunSpecifiedBenchmarks();
    benchmark::Shutdown();
    return 0;
}
