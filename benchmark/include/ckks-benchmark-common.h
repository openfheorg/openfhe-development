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

#ifndef BENCHMARK_INCLUDE_CKKS_BENCHMARK_COMMON_H_
#define BENCHMARK_INCLUDE_CKKS_BENCHMARK_COMMON_H_

#include "constants-defs.h"
#include "lattice/stdlatticeparms.h"

// Shorthands and helpers shared by the CKKS bootstrapping benchmark headers; inline, so that any number of those
// headers can be included in one translation unit and in several translation units of one binary.
inline constexpr lbcrypto::ScalingTechnique FA = lbcrypto::FLEXIBLEAUTO;
inline constexpr lbcrypto::ScalingTechnique FM = lbcrypto::FIXEDMANUAL;
inline constexpr lbcrypto::ScalingTechnique CS = lbcrypto::COMPOSITESCALINGAUTO;
inline constexpr lbcrypto::SecretKeyDist HT = lbcrypto::HYBRID_TERNARY;
inline constexpr lbcrypto::SecretKeyDist UT = lbcrypto::UNIFORM_TERNARY;
inline constexpr lbcrypto::SecretKeyDist SE = lbcrypto::SPARSE_ENCAPSULATED;

// the security table that matches the secret key distribution (see CKKS_BOOTSTRAPPING.md)
inline lbcrypto::SecurityLevel SecurityLevelFor(lbcrypto::SecretKeyDist skd) {
    return (skd == lbcrypto::SPARSE_ENCAPSULATED || skd == lbcrypto::SPARSE_TERNARY) ? lbcrypto::HE_SPARSE_H192_128 :
                                                                                       lbcrypto::HEORG24_128;
}

#endif  // BENCHMARK_INCLUDE_CKKS_BENCHMARK_COMMON_H_
