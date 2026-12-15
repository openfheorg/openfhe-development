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
  Benchmarks for CKKS bootstrapping (EvalBootstrap) in its ModRaise-first (CKKSBoot) and SlotsToCoeffs-first
  (CKKSBootStC) variants, see CKKS_BOOTSTRAPPING.md
 */

#include "ckks-bootstrapping.h"

#include <vector>

namespace {

// All rows use HYBRID_TERNARY secrets under HEORG24_128 (the security table of the 2024 guidelines; the library
// checks the bound at context generation and a non-compliant row is skipped), except the uniform-ternary reference
// row. `levels` counts the levels an application can spend between two bootstrappings: the chain has
// levels + GetBootstrapDepth (+ 1 per further iteration) levels, and the output keeps, on top of `levels`, what
// the next bootstrapping needs at the bottom (lvlb[1] levels for the SlotsToCoeffs of the StC-first variant, one
// level for the correction of the plain ModRaise-first flow of two iterations, none when the correction is applied
// by the caller as CKKSBoot does for one iteration). Both variants run every row. The scaling modulus, level
// budget and digits of each row are the fastest combination measured at 36 threads (StC-first time, which is the
// faster variant on every row) among the configurations that keep the row's precision.
// clang-format off
const std::vector<boot_config> boot_configs = {
    // ringDim,  slots, dcrtBits, firstMod, numDigits, levels, iters,   lvlb, skdst, stech, precision
    // 2^16, full packing, one iteration: four levels, then the most levels that fit the bound (ten)
    { 1 << 16, 1 << 15,       59,       60,         4,      4,     1, {5, 3},    HT,    FA,  0},
    { 1 << 16, 1 << 15,       54,       60,         7,     10,     1, {4, 3},    HT,    FA,  0},
    // two iterations (the second refines the first round's precision, given in the last column): 8 and 9 levels
    { 1 << 16, 1 << 15,       50,       56,         6,      8,     2, {4, 3},    HT,    FA,  7},
    { 1 << 16, 1 << 15,       50,       56,         6,      9,     2, {4, 3},    HT,    FA,  7},
    // two iterations with FIXEDMANUAL scaling: 7 and 8 levels
    { 1 << 16, 1 << 15,       52,       58,         5,      7,     2, {4, 3},    HT,    FM, 10},
    { 1 << 16, 1 << 15,       52,       58,         6,      8,     2, {4, 3},    HT,    FM, 10},
    // sparse packing: 2^12 and 2^5 slots, four levels and the most levels that fit
    { 1 << 16, 1 << 12,       59,       60,         3,      4,     1, {3, 3},    HT,    FA,  0},
    { 1 << 16, 1 << 12,       59,       60,         6,      8,     1, {3, 3},    HT,    FA,  0},
    { 1 << 16,  1 << 5,       59,       60,         3,      4,     1, {1, 1},    HT,    FA,  0},
    { 1 << 16,  1 << 5,       59,       60,         6,     12,     1, {1, 1},    HT,    FA,  0},
    // uniform ternary secrets: Set II of the homomorphic encryption security guidelines (cic.iacr.org/p/1/4/26,
    // Table 5.8) with four levels, which is what fits the library's bound
    { 1 << 16, 1 << 15,       58,       60,         8,      4,     1, {3, 3},    UT,    FA,  0},
    // 2^17, full packing, one iteration: four levels, then fourteen
    { 1 << 17, 1 << 16,       59,       60,         4,      4,     1, {5, 4},    HT,    FA,  0},
    { 1 << 17, 1 << 16,       59,       60,         4,     14,     1, {5, 4},    HT,    FA,  0},
    // two iterations, 9 levels
    { 1 << 17, 1 << 16,       59,       60,         3,      9,     2, {5, 4},    HT,    FA, 13},
    // sparse packing: 2^5 slots
    { 1 << 17,  1 << 5,       59,       60,         3,      4,     1, {1, 1},    HT,    FA,  0},
    // composite scaling, two iterations, 9 levels
    { 1 << 17, 1 << 16,       78,       96,         3,      9,     2, {5, 4},    HT,    CS, 16},
};
// clang-format on

}  // namespace

int main(int argc, char** argv) {
    RegisterBootBenchmarks(boot_configs, "/");

    benchmark::Initialize(&argc, argv);
    if (benchmark::ReportUnrecognizedArguments(argc, argv))
        return 1;
    benchmark::RunSpecifiedBenchmarks();
    benchmark::Shutdown();
    return 0;
}
