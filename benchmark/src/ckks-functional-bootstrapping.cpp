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

// Multiprecision sign (AKP25, Algorithms 2 and 3) of 32- and 64-bit inputs with d-bit digits, for 1, 64 and N values.
// Q follows from log Q - log q = B - d, where B is the input size rounded up to a multiple of d, and the sign keeps
// the fewest levels after each functional bootstrapping for which the output modulus exceeds the input space by 15
// bits; a row that sets firstModBits uses a first modulus of that size, which lowers the levels kept by one. Each
// FLEXIBLEAUTO row is the fastest configuration found at 36 threads near the d-bit lookup table with the same number
// of slots in Table 7 of arXiv 2611.31335 whose estimated probability of a wrong sign is at most 2^-40 per ciphertext.
// The FIXEDMANUAL row after it is the fastest FIXEDMANUAL configuration found under the same criterion; it needs 5 to
// 23 more bits of q and keeps the first modulus at q, since any other first modulus costs it a level. For N values, a
// FIXEDMANUAL row at the next ring dimension computes twice as many signs as its FLEXIBLEAUTO row.
const std::vector<sign_config> sign_configs = {
    // skd, inputBits, digitBits, numSlots, ringDim, dnum, lvlb, logq, scaleTHI, scaleStepTHI, firstModBits, scalTech
    {HT, 32, 1,       1, 1 << 14,  3, {1, 1}, 25,  1.0,  1.0,  0, FA},
    {HT, 32, 1,       1, 1 << 15,  2, {1, 1}, 48,  1.0,  1.0,  0, FM},
    {HT, 32, 1,      64, 1 << 14,  6, {1, 1}, 26,  1.0,  1.0, 47, FA},
    {HT, 32, 1,      64, 1 << 15,  2, {1, 1}, 47,  1.0,  1.0,  0, FM},
    {HT, 32, 1, 1 << 15, 1 << 15,  2, {3, 2}, 30,  1.0,  1.0, 47, FA},
    {HT, 32, 1, 1 << 15, 1 << 15,  5, {3, 2}, 47,  1.0,  1.0,  0, FM},
    {HT, 32, 2,       1, 1 << 15,  1, {1, 1}, 26, 16.0,  4.0, 47, FA},
    {HT, 32, 2,       1, 1 << 15,  2, {1, 1}, 36, 16.0,  4.0,  0, FM},
    {HT, 32, 2,      64, 1 << 15,  2, {1, 1}, 26, 16.0,  4.0,  0, FA},
    {HT, 32, 2,      64, 1 << 15,  2, {1, 1}, 34, 16.0,  4.0,  0, FM},
    {HT, 32, 2, 1 << 15, 1 << 15,  5, {5, 3}, 30, 16.0,  4.0,  0, FA},
    {HT, 32, 2, 1 << 16, 1 << 16,  2, {5, 3}, 48, 16.0,  4.0,  0, FM},
    {HT, 32, 4,       1, 1 << 15,  2, {1, 1}, 31, 32.0,  8.0,  0, FA},
    {HT, 32, 4,       1, 1 << 15,  3, {1, 1}, 36, 32.0,  8.0,  0, FM},
    {HT, 32, 4,      64, 1 << 15,  2, {1, 1}, 31, 32.0,  8.0,  0, FA},
    {HT, 32, 4,      64, 1 << 15,  3, {1, 1}, 36, 32.0,  8.0,  0, FM},
    {HT, 32, 4, 1 << 15, 1 << 15,  4, {3, 2}, 33, 32.0,  8.0,  0, FA},
    {HT, 32, 4, 1 << 16, 1 << 16,  4, {3, 2}, 40, 32.0,  8.0,  0, FM},
    {HT, 32, 6,       1, 1 << 15,  3, {1, 1}, 31, 32.0, 16.0,  0, FA},
    {HT, 32, 6,       1, 1 << 15, 10, {1, 1}, 39, 32.0, 16.0,  0, FM},
    {HT, 32, 6,      64, 1 << 15,  3, {1, 1}, 32, 32.0, 16.0,  0, FA},
    {HT, 32, 6,      64, 1 << 16,  3, {1, 1}, 42, 32.0, 16.0,  0, FM},
    {HT, 32, 6, 1 << 16, 1 << 16,  2, {5, 3}, 37, 32.0, 16.0, 51, FA},
    {HT, 32, 6, 1 << 16, 1 << 16,  2, {5, 3}, 45, 32.0, 16.0,  0, FM},
    {HT, 32, 8,       1, 1 << 16,  3, {1, 1}, 36, 32.0, 32.0, 47, FA},
    {HT, 32, 8,       1, 1 << 16,  3, {1, 1}, 48, 32.0, 32.0,  0, FM},
    {HT, 32, 8,      64, 1 << 16,  2, {2, 2}, 37, 32.0, 32.0,  0, FA},
    {HT, 32, 8,      64, 1 << 16,  4, {2, 2}, 48, 32.0, 32.0,  0, FM},
    {HT, 32, 8, 1 << 16, 1 << 16,  3, {5, 3}, 42, 32.0, 32.0, 47, FA},
    {HT, 32, 8, 1 << 16, 1 << 16,  4, {5, 3}, 48, 32.0, 32.0,  0, FM},
    {SE, 32, 1,       1, 1 << 15,  1, {1, 1}, 24,  1.0,  1.0, 47, FA},
    {SE, 32, 1,       1, 1 << 15,  2, {1, 1}, 37,  1.0,  1.0,  0, FM},
    {SE, 32, 1,      64, 1 << 15,  1, {1, 1}, 24,  1.0,  1.0, 47, FA},
    {SE, 32, 1,      64, 1 << 15,  2, {1, 1}, 36,  1.0,  1.0,  0, FM},
    {SE, 32, 1, 1 << 15, 1 << 15,  3, {5, 3}, 27,  1.0,  1.0, 47, FA},
    {SE, 32, 1, 1 << 16, 1 << 16,  2, {5, 3}, 48,  1.0,  1.0,  0, FM},
    {SE, 32, 2,       1, 1 << 15,  2, {1, 1}, 24, 16.0,  4.0,  0, FA},
    {SE, 32, 2,       1, 1 << 15,  3, {1, 1}, 35, 16.0,  4.0,  0, FM},
    {SE, 32, 2,      64, 1 << 15,  2, {1, 1}, 24, 16.0,  4.0,  0, FA},
    {SE, 32, 2,      64, 1 << 15,  3, {1, 1}, 34, 16.0,  4.0,  0, FM},
    {SE, 32, 2, 1 << 15, 1 << 15,  4, {4, 3}, 28, 16.0,  4.0,  0, FA},
    {SE, 32, 2, 1 << 16, 1 << 16,  1, {4, 3}, 38, 16.0,  4.0,  0, FM},
    {SE, 32, 4,       1, 1 << 15,  2, {1, 1}, 25, 32.0,  8.0,  0, FA},
    {SE, 32, 4,       1, 1 << 15,  6, {1, 1}, 38, 32.0,  8.0,  0, FM},
    {SE, 32, 4,      64, 1 << 15,  2, {1, 1}, 26, 32.0,  8.0,  0, FA},
    {SE, 32, 4,      64, 1 << 15,  6, {1, 1}, 38, 32.0,  8.0,  0, FM},
    {SE, 32, 4, 1 << 15, 1 << 15,  4, {3, 2}, 29, 32.0,  8.0,  0, FA},
    {SE, 32, 4, 1 << 16, 1 << 16,  3, {3, 2}, 48, 32.0,  8.0,  0, FM},
    {SE, 32, 6,       1, 1 << 15,  4, {1, 1}, 28, 32.0, 16.0,  0, FA},
    {SE, 32, 6,       1, 1 << 16,  1, {1, 1}, 40, 32.0, 16.0,  0, FM},
    {SE, 32, 6,      64, 1 << 15,  4, {1, 1}, 29, 32.0, 16.0,  0, FA},
    {SE, 32, 6,      64, 1 << 16,  2, {1, 1}, 48, 32.0, 16.0,  0, FM},
    {SE, 32, 6, 1 << 16, 1 << 16,  2, {4, 3}, 34, 32.0, 16.0,  0, FA},
    {SE, 32, 6, 1 << 16, 1 << 16,  2, {4, 3}, 42, 32.0, 16.0,  0, FM},
    {SE, 32, 8,       1, 1 << 16,  2, {1, 1}, 32, 32.0, 32.0, 47, FA},
    {SE, 32, 8,       1, 1 << 16,  2, {1, 1}, 42, 32.0, 32.0,  0, FM},
    {SE, 32, 8,      64, 1 << 16,  2, {1, 1}, 33, 32.0, 32.0, 47, FA},
    {SE, 32, 8,      64, 1 << 16,  2, {1, 1}, 41, 32.0, 32.0,  0, FM},
    {SE, 32, 8, 1 << 16, 1 << 16,  4, {3, 2}, 47, 32.0, 32.0,  0, FA},
    {SE, 32, 8, 1 << 16, 1 << 16,  5, {3, 2}, 53, 32.0, 32.0,  0, FM},
    {HT, 64, 1,       1, 1 << 14,  7, {1, 1}, 27,  1.0,  1.0,  0, FA},
    {HT, 64, 1,       1, 1 << 15,  2, {1, 1}, 46,  1.0,  1.0,  0, FM},
    {HT, 64, 1,      64, 1 << 14,  7, {1, 1}, 27,  1.0,  1.0,  0, FA},
    {HT, 64, 1,      64, 1 << 15,  2, {1, 1}, 46,  1.0,  1.0,  0, FM},
    {HT, 64, 1, 1 << 15, 1 << 15,  3, {5, 3}, 31,  1.0,  1.0, 48, FA},
    {HT, 64, 1, 1 << 15, 1 << 15,  9, {5, 3}, 40,  1.0,  1.0,  0, FM},
    {HT, 64, 2,       1, 1 << 15,  2, {1, 1}, 27, 16.0,  4.0,  0, FA},
    {HT, 64, 2,       1, 1 << 15,  2, {1, 1}, 34, 16.0,  4.0,  0, FM},
    {HT, 64, 2,      64, 1 << 15,  2, {1, 1}, 27, 16.0,  4.0,  0, FA},
    {HT, 64, 2,      64, 1 << 15,  2, {1, 1}, 35, 16.0,  4.0,  0, FM},
    {HT, 64, 2, 1 << 15, 1 << 15,  5, {4, 3}, 31, 16.0,  4.0,  0, FA},
    {HT, 64, 2, 1 << 16, 1 << 16,  2, {4, 3}, 48, 16.0,  4.0,  0, FM},
    {HT, 64, 4,       1, 1 << 15,  2, {1, 1}, 31, 32.0,  8.0,  0, FA},
    {HT, 64, 4,       1, 1 << 15,  5, {1, 1}, 40, 32.0,  8.0,  0, FM},
    {HT, 64, 4,      64, 1 << 15,  2, {1, 1}, 31, 32.0,  8.0,  0, FA},
    {HT, 64, 4,      64, 1 << 15,  5, {1, 1}, 37, 32.0,  8.0,  0, FM},
    {HT, 64, 4, 1 << 15, 1 << 15,  4, {2, 2}, 33, 32.0,  8.0,  0, FA},
    {HT, 64, 4, 1 << 16, 1 << 16,  2, {2, 2}, 48, 32.0,  8.0,  0, FM},
    {HT, 64, 6,       1, 1 << 15,  3, {1, 1}, 31, 32.0, 16.0,  0, FA},
    {HT, 64, 6,       1, 1 << 16,  3, {1, 1}, 41, 32.0, 16.0,  0, FM},
    {HT, 64, 6,      64, 1 << 15,  4, {1, 1}, 32, 32.0, 16.0,  0, FA},
    {HT, 64, 6,      64, 1 << 16,  1, {1, 1}, 44, 32.0, 16.0,  0, FM},
    {HT, 64, 6, 1 << 16, 1 << 16,  2, {5, 3}, 41, 32.0, 16.0,  0, FA},
    {HT, 64, 6, 1 << 16, 1 << 16,  3, {5, 3}, 48, 32.0, 16.0,  0, FM},
    {HT, 64, 8,       1, 1 << 16,  2, {1, 1}, 40, 32.0, 32.0,  0, FA},
    {HT, 64, 8,       1, 1 << 16,  2, {1, 1}, 45, 32.0, 32.0,  0, FM},
    {HT, 64, 8,      64, 1 << 16,  2, {1, 1}, 40, 32.0, 32.0,  0, FA},
    {HT, 64, 8,      64, 1 << 16,  2, {1, 1}, 46, 32.0, 32.0,  0, FM},
    {HT, 64, 8, 1 << 16, 1 << 16,  2, {3, 2}, 42, 32.0, 32.0,  0, FA},
    {HT, 64, 8, 1 << 16, 1 << 16,  4, {3, 2}, 47, 32.0, 32.0,  0, FM},
    {SE, 64, 1,       1, 1 << 15,  1, {1, 1}, 27,  1.0,  1.0, 52, FA},
    {SE, 64, 1,       1, 1 << 15,  3, {1, 1}, 37,  1.0,  1.0,  0, FM},
    {SE, 64, 1,      64, 1 << 15,  1, {1, 1}, 27,  1.0,  1.0, 52, FA},
    {SE, 64, 1,      64, 1 << 15,  3, {1, 1}, 38,  1.0,  1.0,  0, FM},
    {SE, 64, 1, 1 << 15, 1 << 15,  3, {5, 3}, 27,  1.0,  1.0,  0, FA},
    {SE, 64, 1, 1 << 16, 1 << 16,  3, {5, 3}, 34,  1.0,  1.0,  0, FM},
    {SE, 64, 2,       1, 1 << 15,  2, {1, 1}, 27, 16.0,  4.0,  0, FA},
    {SE, 64, 2,       1, 1 << 15,  4, {1, 1}, 34, 16.0,  4.0,  0, FM},
    {SE, 64, 2,      64, 1 << 15,  2, {1, 1}, 27, 16.0,  4.0,  0, FA},
    {SE, 64, 2,      64, 1 << 15,  4, {1, 1}, 36, 16.0,  4.0,  0, FM},
    {SE, 64, 2, 1 << 15, 1 << 15,  6, {4, 3}, 28, 16.0,  4.0,  0, FA},
    {SE, 64, 2, 1 << 16, 1 << 16,  2, {4, 3}, 48, 16.0,  4.0,  0, FM},
    {SE, 64, 4,       1, 1 << 15,  3, {1, 1}, 27, 32.0,  8.0,  0, FA},
    {SE, 64, 4,       1, 1 << 16,  1, {1, 1}, 45, 32.0,  8.0,  0, FM},
    {SE, 64, 4,      64, 1 << 15,  3, {1, 1}, 27, 32.0,  8.0,  0, FA},
    {SE, 64, 4,      64, 1 << 16,  1, {1, 1}, 45, 32.0,  8.0,  0, FM},
    {SE, 64, 4, 1 << 15, 1 << 15,  7, {2, 2}, 30, 32.0,  8.0, 49, FA},
    {SE, 64, 4, 1 << 16, 1 << 16,  1, {2, 2}, 40, 32.0,  8.0,  0, FM},
    {SE, 64, 6,       1, 1 << 15,  4, {1, 1}, 28, 32.0, 16.0,  0, FA},
    {SE, 64, 6,       1, 1 << 16,  2, {1, 1}, 48, 32.0, 16.0,  0, FM},
    {SE, 64, 6,      64, 1 << 15,  4, {1, 1}, 29, 32.0, 16.0,  0, FA},
    {SE, 64, 6,      64, 1 << 16,  3, {1, 1}, 48, 32.0, 16.0,  0, FM},
    {SE, 64, 6, 1 << 16, 1 << 16,  2, {4, 3}, 41, 32.0, 16.0,  0, FA},
    {SE, 64, 6, 1 << 16, 1 << 16,  4, {4, 3}, 49, 32.0, 16.0,  0, FM},
    {SE, 64, 8,       1, 1 << 16,  2, {1, 1}, 40, 32.0, 32.0,  0, FA},
    {SE, 64, 8,       1, 1 << 16,  4, {1, 1}, 48, 32.0, 32.0,  0, FM},
    {SE, 64, 8,      64, 1 << 16,  3, {1, 1}, 40, 32.0, 32.0,  0, FA},
    {SE, 64, 8,      64, 1 << 16,  3, {1, 1}, 47, 32.0, 32.0,  0, FM},
    {SE, 64, 8, 1 << 16, 1 << 16,  5, {3, 2}, 47, 32.0, 32.0,  0, FA},
    {SE, 64, 8, 1 << 16, 1 << 16,  5, {3, 2}, 52, 32.0, 32.0,  0, FM},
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

int main(int argc, char** argv) {
    RegisterArbLUTBenchmarks(arblut_configs, "FBTArbLUT/");
    RegisterSignBenchmarks(sign_configs, "FBTSign/");
    benchmark::RegisterBenchmark("FBTSetup", FBTSetup)->Unit(benchmark::kSecond)->Iterations(10);
    benchmark::RegisterBenchmark("FBTKeyGen", FBTKeyGen)->Unit(benchmark::kSecond)->Iterations(4);

    benchmark::Initialize(&argc, argv);
    if (benchmark::ReportUnrecognizedArguments(argc, argv))
        return 1;
    benchmark::RunSpecifiedBenchmarks();
    benchmark::Shutdown();
    return 0;
}
