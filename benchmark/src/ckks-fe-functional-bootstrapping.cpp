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
  Benchmarks for CKKS FE functional bootstrapping (EvalFEFuncBootstrap), which bootstraps a ciphertext with slot
  values in [-1/2, 1/2) and evaluates a continuous function, given by its Fourier extension, in the same step
 */

#include "ckks-fe-functional-bootstrapping.h"

#include <exception>
#include <vector>

namespace {

// All rows use HYBRID_TERNARY secrets under HEORG24_128 (the security table of the 2024 guidelines; the library checks
// the bound at context generation and a non-compliant row is skipped) and full packing (N/2 slots). The ring
// dimension, dnum and level budget of each group are the fastest combination measured at 36 threads among the
// configurations that keep the group's precision. HYBRID_TERNARY costs up to about one bit at 29- and 31-bit scaling
// against SPARSE_ENCAPSULATED (the rescaling noise of a dense secret) and nothing at 59 bits. levelsAfter is the number
// of levels added on top of GetFEFBTDepth; the output also keeps the lvlb[1] levels that the SlotsToCoeffs of the next
// FE functional bootstrapping consumes.
// clang-format off
const std::vector<fefbt_config> fefbt_configs = {
    // func,  scalTech, skd, scalingModSize, levelsAfter, ringDim, dnum, lvlb, coeffs   log(QP)
    // 29-bit scaling, one level: N = 2^15
    {IDENTITY, FA, HT, 29,  1, 1 << 15,  4, {5, 3}, &coeff_identity_1_double_5},   // 819
    {EXP,      FA, HT, 29,  1, 1 << 15,  4, {5, 3}, &coeff_exp_2_double_5},        // 819
    {TANH,     FA, HT, 29,  1, 1 << 15,  4, {5, 3}, &coeff_tanh_4_double_8},       // 848
    {SIGMOID,  FA, HT, 29,  1, 1 << 15,  4, {5, 3}, &coeff_sigmoid_8_double_8},    // 848
    {GELU,     FA, HT, 29,  1, 1 << 15,  4, {5, 3}, &coeff_gelu_8_double_10},      // 848
    // six levels: 29-bit scaling at N = 2^15 for the degree-5 series, 31-bit scaling at N = 2^16 for the longer ones
    {IDENTITY, FA, HT, 29,  6, 1 << 15,  8, {3, 2}, &coeff_identity_1_double_5},   // 817
    {EXP,      FA, HT, 29,  6, 1 << 15,  8, {3, 2}, &coeff_exp_2_double_5},        // 817
    {TANH,     FA, HT, 31,  6, 1 << 16,  2, {5, 3}, &coeff_tanh_4_double_8},       // 1349
    {SIGMOID,  FA, HT, 31,  6, 1 << 16,  2, {5, 3}, &coeff_sigmoid_8_double_8},    // 1349
    {GELU,     FA, HT, 31,  6, 1 << 16,  2, {5, 3}, &coeff_gelu_8_double_10},      // 1349
    // 59-bit scaling, one level: N = 2^16
    {IDENTITY, FA, HT, 59,  1, 1 << 16,  4, {4, 3}, &coeff_identity_1_double_27},  // 1718
    {EXP,      FA, HT, 59,  1, 1 << 16,  4, {4, 3}, &coeff_exp_2_double_27},       // 1718
    {TANH,     FA, HT, 59,  1, 1 << 16,  6, {4, 3}, &coeff_tanh_4_double_40},      // 1717
    {SIGMOID,  FA, HT, 59,  1, 1 << 16,  6, {4, 3}, &coeff_sigmoid_8_double_40},   // 1717
    {GELU,     FA, HT, 59,  1, 1 << 16,  6, {4, 3}, &coeff_gelu_8_double_45},      // 1717
    // 59-bit scaling, one level: N = 2^16 (FIXEDMANUAL)
    {IDENTITY, FM, HT, 59,  1, 1 << 16,  4, {4, 3}, &coeff_identity_1_double_27},  // 1718
    {EXP,      FM, HT, 59,  1, 1 << 16,  4, {4, 3}, &coeff_exp_2_double_27},       // 1718
    {TANH,     FM, HT, 59,  1, 1 << 16,  6, {4, 3}, &coeff_tanh_4_double_40},      // 1717
    {SIGMOID,  FM, HT, 59,  1, 1 << 16,  6, {4, 3}, &coeff_sigmoid_8_double_40},   // 1717
    {GELU,     FM, HT, 59,  1, 1 << 16,  6, {4, 3}, &coeff_gelu_8_double_45},      // 1717
    // 59-bit scaling, six levels: N = 2^17, 3 digits for the degree-27 series (N = 2^16 fits only with 53-55-bit
    // scaling, at about 4 bits less precision)
    {IDENTITY, FA, HT, 59,  6, 1 << 17,  3, {5, 4}, &coeff_identity_1_double_27},  // 2371
    {EXP,      FA, HT, 59,  6, 1 << 17,  3, {5, 4}, &coeff_exp_2_double_27},       // 2371
    {TANH,     FA, HT, 59,  6, 1 << 17,  4, {5, 4}, &coeff_tanh_4_double_40},      // 2310
    {SIGMOID,  FA, HT, 59,  6, 1 << 17,  4, {5, 4}, &coeff_sigmoid_8_double_40},   // 2310
    {GELU,     FA, HT, 59,  6, 1 << 17,  4, {5, 4}, &coeff_gelu_8_double_45},      // 2310
    // 59-bit scaling, six levels: N = 2^17 (FIXEDMANUAL; 3 digits for the degree-27 series)
    {IDENTITY, FM, HT, 59,  6, 1 << 17,  3, {5, 4}, &coeff_identity_1_double_27},  // 2371
    {EXP,      FM, HT, 59,  6, 1 << 17,  3, {5, 4}, &coeff_exp_2_double_27},       // 2371
    {TANH,     FM, HT, 59,  6, 1 << 17,  4, {5, 4}, &coeff_tanh_4_double_40},      // 2310
    {SIGMOID,  FM, HT, 59,  6, 1 << 17,  4, {5, 4}, &coeff_sigmoid_8_double_40},   // 2310
    {GELU,     FM, HT, 59,  6, 1 << 17,  4, {5, 4}, &coeff_gelu_8_double_45},      // 2310
    // 59-bit scaling, ten levels: N = 2^17
    {IDENTITY, FA, HT, 59, 10, 1 << 17,  3, {5, 4}, &coeff_identity_1_double_27},  // 2727
    {EXP,      FA, HT, 59, 10, 1 << 17,  3, {5, 4}, &coeff_exp_2_double_27},       // 2727
    {TANH,     FA, HT, 59, 10, 1 << 17,  3, {5, 4}, &coeff_tanh_4_double_40},      // 2786
    {SIGMOID,  FA, HT, 59, 10, 1 << 17,  3, {5, 4}, &coeff_sigmoid_8_double_40},   // 2786
    {GELU,     FA, HT, 59, 10, 1 << 17,  3, {5, 4}, &coeff_gelu_8_double_45},      // 2786
    // 59-bit scaling, ten levels: N = 2^17 (FIXEDMANUAL)
    {IDENTITY, FM, HT, 59, 10, 1 << 17,  3, {5, 4}, &coeff_identity_1_double_27},  // 2727
    {EXP,      FM, HT, 59, 10, 1 << 17,  3, {5, 4}, &coeff_exp_2_double_27},       // 2727
    {TANH,     FM, HT, 59, 10, 1 << 17,  3, {5, 4}, &coeff_tanh_4_double_40},      // 2786
    {SIGMOID,  FM, HT, 59, 10, 1 << 17,  3, {5, 4}, &coeff_sigmoid_8_double_40},   // 2786
    {GELU,     FM, HT, 59, 10, 1 << 17,  3, {5, 4}, &coeff_gelu_8_double_45},      // 2786
};
// clang-format on

// setup and key generation for the sigmoid with 59-bit scaling and one level after bootstrapping (FLEXIBLEAUTO)
const fefbt_config& SetupConfig() {
    for (const auto& t : fefbt_configs)
        if (t.func == SIGMOID && t.scalTech == FA && t.scalingModSize == 59 && t.levelsAfter == 1)
            return t;
    return fefbt_configs.front();
}
const fefbt_config& setup_config = SetupConfig();

[[maybe_unused]] void FEFBTSetup(benchmark::State& state) {
    CryptoContext<DCRTPoly> cc;
    try {
        cc = GenFEFBTContext(setup_config);  // throws when the row does not meet the security bound of its level
    } catch (const std::exception& e) {
        state.SkipWithError(e.what());
        CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
        return;
    }
    for (auto _ : state)
        cc->EvalFEFuncBootstrapSetup(setup_config.lvlb, {0, 0}, setup_config.ringDim / 2);
    CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
}

[[maybe_unused]] void FEFBTKeyGen(benchmark::State& state) {
    CryptoContext<DCRTPoly> cc;
    try {
        cc = GenFEFBTContext(setup_config);  // throws when the row does not meet the security bound of its level
    } catch (const std::exception& e) {
        state.SkipWithError(e.what());
        CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
        return;
    }
    auto slots = setup_config.ringDim / 2;
    cc->EvalFEFuncBootstrapSetup(setup_config.lvlb, {0, 0}, slots);
    auto keyPair = cc->KeyGen();
    for (auto _ : state) {
        state.PauseTiming();
        CryptoContextImpl<DCRTPoly>::ClearEvalAutomorphismKeys();
        CryptoContextImpl<DCRTPoly>::ClearEvalMultKeys();
        state.ResumeTiming();
        cc->EvalBootstrapKeyGen(keyPair.secretKey, slots);
        cc->EvalMultKeyGen(keyPair.secretKey);
    }
    CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
}

}  // namespace

int main(int argc, char** argv) {
    RegisterFEFBTBenchmarks(fefbt_configs, "FEFBT/");
    benchmark::RegisterBenchmark("FEFBTSetup", FEFBTSetup)->Unit(benchmark::kSecond)->Iterations(10);
    benchmark::RegisterBenchmark("FEFBTKeyGen", FEFBTKeyGen)->Unit(benchmark::kSecond)->Iterations(4);

    benchmark::Initialize(&argc, argv);
    if (benchmark::ReportUnrecognizedArguments(argc, argv))
        return 1;
    benchmark::RunSpecifiedBenchmarks();
    benchmark::Shutdown();
    return 0;
}
