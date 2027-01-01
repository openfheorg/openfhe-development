//==================================================================================
// BSD 2-Clause License
//
// Copyright (c) 2014-2022, NJIT, Duality Technologies Inc. and other contributors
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

#include <algorithm>
#include <cmath>
#include <complex>
#include <cstdint>
#include <functional>
#include <iostream>
#include <iterator>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include "UnitTestCCParams.h"
#include "UnitTestCryptoContext.h"
#include "UnitTestUtils.h"
#include "gen-cryptocontext.h"
#include "gtest/gtest.h"
#include "scheme/ckksrns/gen-cryptocontext-ckksrns.h"

using namespace lbcrypto;

//===========================================================================================================
enum TEST_CASE_TYPE : int {
    NOISE_ESTIMATION,
    FULL_NOISE_FLOODING,
    MULTIPARTY_NOISE_FLOODING,
    FLOODING_VARIANCE,
    MULTIPARTY_FLOODING_VARIANCE,
    ESTIMATION_WITH_RESCALE,
    PKE_ONLY_DECRYPT,
    MULTIPARTY_ONLY_DECRYPT,
    TOO_FEW_LIMBS,
    SCHEME_DECRYPT_RESCALE
};

static std::ostream& operator<<(std::ostream& os, const TEST_CASE_TYPE& type) {
    std::string typeName;
    switch (type) {
        case NOISE_ESTIMATION:
            typeName = "NOISE_ESTIMATION";
            break;
        case FULL_NOISE_FLOODING:
            typeName = "FULL_NOISE_FLOODING";
            break;
        case MULTIPARTY_NOISE_FLOODING:
            typeName = "MULTIPARTY_NOISE_FLOODING";
            break;
        case FLOODING_VARIANCE:
            typeName = "FLOODING_VARIANCE";
            break;
        case MULTIPARTY_FLOODING_VARIANCE:
            typeName = "MULTIPARTY_FLOODING_VARIANCE";
            break;
        case ESTIMATION_WITH_RESCALE:
            typeName = "ESTIMATION_WITH_RESCALE";
            break;
        case PKE_ONLY_DECRYPT:
            typeName = "PKE_ONLY_DECRYPT";
            break;
        case MULTIPARTY_ONLY_DECRYPT:
            typeName = "MULTIPARTY_ONLY_DECRYPT";
            break;
        case TOO_FEW_LIMBS:
            typeName = "TOO_FEW_LIMBS";
            break;
        case SCHEME_DECRYPT_RESCALE:
            typeName = "SCHEME_DECRYPT_RESCALE";
            break;
        default:
            typeName = "UNKNOWN";
            break;
    }
    return os << typeName;
}
//===========================================================================================================
struct TEST_CASE_UTCKKSRNS_NOISE_FLOODING {
    TEST_CASE_TYPE testCaseType;
    // test case description - MUST BE UNIQUE
    std::string description;

    UnitTestCCParams params;

    std::string buildTestName() const {
        std::stringstream ss;
        ss << testCaseType << "_" << description;
        return ss.str();
    }
    std::string toString() const {
        std::stringstream ss;
        ss << "testCaseType [" << testCaseType << "], " << params.toString();
        return ss.str();
    }
};

// this lambda provides a name to be printed for every test run by INSTANTIATE_TEST_SUITE_P.
// the name MUST be constructed from digits, letters and '_' only
static auto testName = [](const testing::TestParamInfo<TEST_CASE_UTCKKSRNS_NOISE_FLOODING>& test) {
    return test.param.buildTestName();
};

static std::ostream& operator<<(std::ostream& os, const TEST_CASE_UTCKKSRNS_NOISE_FLOODING& test) {
    return os << test.toString();
}
//===========================================================================================================
constexpr uint32_t MULT_DEPTH = 25;
constexpr uint32_t RDIM = 512;
constexpr uint32_t NUM_LRG_DIGS = 3;
constexpr uint32_t SMODSIZE = 59;
constexpr uint32_t FMODSIZE = 60;
#if NATIVEINT == 64
// composite scaling with compositeDegree = 2: each scaling factor is a product of two primes
constexpr uint32_t COMPOSITE_SMODSIZE = 59;
constexpr uint32_t COMPOSITE_FMODSIZE = 60;
constexpr uint32_t COMPOSITE_REGWORDSIZE = 32;
// flooding noise of standard deviation 2^28.8, just below the limbs of 29 and 30 bits
constexpr double NOISE_ESTIMATE_NEAR_LIMB = 12;
#endif
// noise estimates (log2) of the test circuits, measured in EXEC_NOISE_ESTIMATION mode with the parameters above
constexpr double NOISE_ESTIMATE_FLEX_AUTO_EXT = 2;
constexpr double NOISE_ESTIMATE = 5.8;
#if NATIVEINT != 128
constexpr double MP_NOISE_ESTIMATE_FLEX_AUTO_EXT = 1.5;
#endif
constexpr double MP_NOISE_ESTIMATE = 3.5;

// clang-format off
static std::vector<TEST_CASE_UTCKKSRNS_NOISE_FLOODING> testCases = {
    // TestType,       Descr, Scheme,          RDim, MultDepth,  SModSize,     DSize, BatchSz, SecKeyDist,      MaxRelinSkDeg, FModSize,  SecLvl,       KSTech, ScalTech,        LDigits,      PtMod, StdDev, EvalAddCt, KSCt, MultTech, EncTech, PREMode, MultipartyMode, DecryptionNoiseMode,    ExecutionMode,         NoiseEstimate
    { NOISE_ESTIMATION, "01", {CKKSRNS_SCHEME, RDIM, MULT_DEPTH, SMODSIZE,     DFLT,  DFLT,    UNIFORM_TERNARY, DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FIXEDAUTO,       NUM_LRG_DIGS, DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_NOISE_ESTIMATION, DFLT}},
    { NOISE_ESTIMATION, "02", {CKKSRNS_SCHEME, RDIM, MULT_DEPTH, SMODSIZE,     DFLT,  DFLT,    SPARSE_TERNARY,  DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FIXEDAUTO,       NUM_LRG_DIGS, DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_NOISE_ESTIMATION, DFLT}},
    { NOISE_ESTIMATION, "03", {CKKSRNS_SCHEME, RDIM, MULT_DEPTH, SMODSIZE,     DFLT,  DFLT,    UNIFORM_TERNARY, DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FIXEDMANUAL,     NUM_LRG_DIGS, DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_NOISE_ESTIMATION, DFLT}},
    { NOISE_ESTIMATION, "04", {CKKSRNS_SCHEME, RDIM, MULT_DEPTH, SMODSIZE,     DFLT,  DFLT,    SPARSE_TERNARY,  DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FIXEDMANUAL,     NUM_LRG_DIGS, DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_NOISE_ESTIMATION, DFLT}},
#if NATIVEINT != 128
    { NOISE_ESTIMATION, "05", {CKKSRNS_SCHEME, RDIM, MULT_DEPTH, SMODSIZE,     DFLT,  DFLT,    SPARSE_TERNARY,  DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FLEXIBLEAUTO,    NUM_LRG_DIGS, DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_NOISE_ESTIMATION, DFLT}},
    { NOISE_ESTIMATION, "06", {CKKSRNS_SCHEME, RDIM, MULT_DEPTH, SMODSIZE,     DFLT,  DFLT,    UNIFORM_TERNARY, DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FLEXIBLEAUTO,    NUM_LRG_DIGS, DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_NOISE_ESTIMATION, DFLT}},
    { NOISE_ESTIMATION, "07", {CKKSRNS_SCHEME, RDIM, MULT_DEPTH, SMODSIZE,     DFLT,  DFLT,    SPARSE_TERNARY,  DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FLEXIBLEAUTOEXT, NUM_LRG_DIGS, DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_NOISE_ESTIMATION, DFLT}},
    { NOISE_ESTIMATION, "08", {CKKSRNS_SCHEME, RDIM, MULT_DEPTH, SMODSIZE,     DFLT,  DFLT,    UNIFORM_TERNARY, DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FLEXIBLEAUTOEXT, NUM_LRG_DIGS, DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_NOISE_ESTIMATION, DFLT}},
#endif
    // TestType,          Descr, Scheme,          RDim, MultDepth,  SModSize,     DSize, BatchSz, SecKeyDist,      MaxRelinSkDeg, FModSize,  SecLvl,       KSTech, ScalTech,        LDigits,      PtMod, StdDev, EvalAddCt, KSCt, MultTech, EncTech, PREMode, MultipartyMode, DecryptionNoiseMode,    ExecutionMode,   NoiseEstimate
    { FULL_NOISE_FLOODING, "01", {CKKSRNS_SCHEME, RDIM, MULT_DEPTH, SMODSIZE,     DFLT,  DFLT,    UNIFORM_TERNARY, DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FIXEDAUTO,       NUM_LRG_DIGS, DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_EVALUATION, NOISE_ESTIMATE}},
    { FULL_NOISE_FLOODING, "02", {CKKSRNS_SCHEME, RDIM, MULT_DEPTH, SMODSIZE,     DFLT,  DFLT,    SPARSE_TERNARY,  DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FIXEDAUTO,       NUM_LRG_DIGS, DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_EVALUATION, NOISE_ESTIMATE}},
    { FULL_NOISE_FLOODING, "03", {CKKSRNS_SCHEME, RDIM, MULT_DEPTH, SMODSIZE,     DFLT,  DFLT,    UNIFORM_TERNARY, DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FIXEDMANUAL,     NUM_LRG_DIGS, DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_EVALUATION, NOISE_ESTIMATE}},
    { FULL_NOISE_FLOODING, "04", {CKKSRNS_SCHEME, RDIM, MULT_DEPTH, SMODSIZE,     DFLT,  DFLT,    SPARSE_TERNARY,  DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FIXEDMANUAL,     NUM_LRG_DIGS, DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_EVALUATION, NOISE_ESTIMATE}},
#if NATIVEINT != 128
    { FULL_NOISE_FLOODING, "05", {CKKSRNS_SCHEME, RDIM, MULT_DEPTH, SMODSIZE,     DFLT,  DFLT,    SPARSE_TERNARY,  DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FLEXIBLEAUTO,    NUM_LRG_DIGS, DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_EVALUATION, NOISE_ESTIMATE}},
    { FULL_NOISE_FLOODING, "06", {CKKSRNS_SCHEME, RDIM, MULT_DEPTH, SMODSIZE,     DFLT,  DFLT,    UNIFORM_TERNARY, DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FLEXIBLEAUTO,    NUM_LRG_DIGS, DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_EVALUATION, NOISE_ESTIMATE}},
    { FULL_NOISE_FLOODING, "07", {CKKSRNS_SCHEME, RDIM, MULT_DEPTH, SMODSIZE,     DFLT,  DFLT,    SPARSE_TERNARY,  DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FLEXIBLEAUTOEXT, NUM_LRG_DIGS, DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_EVALUATION, NOISE_ESTIMATE_FLEX_AUTO_EXT}},
    { FULL_NOISE_FLOODING, "08", {CKKSRNS_SCHEME, RDIM, MULT_DEPTH, SMODSIZE,     DFLT,  DFLT,    UNIFORM_TERNARY, DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FLEXIBLEAUTOEXT, NUM_LRG_DIGS, DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_EVALUATION, NOISE_ESTIMATE_FLEX_AUTO_EXT}},
#endif
    // TestType,                Descr, Scheme,          RDim, MultDepth,  SModSize,     DSize, BatchSz, SecKeyDist,      MaxRelinSkDeg, FModSize,  SecLvl,       KSTech, ScalTech,        LDigits,      PtMod, StdDev, EvalAddCt, KSCt, MultTech, EncTech, PREMode, MultipartyMode, DecryptionNoiseMode,    ExecutionMode,
    { MULTIPARTY_NOISE_FLOODING, "01", {CKKSRNS_SCHEME, RDIM, MULT_DEPTH, SMODSIZE,     DFLT,  DFLT,    UNIFORM_TERNARY, DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FIXEDAUTO,       NUM_LRG_DIGS, DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_EVALUATION, MP_NOISE_ESTIMATE}},
    { MULTIPARTY_NOISE_FLOODING, "02", {CKKSRNS_SCHEME, RDIM, MULT_DEPTH, SMODSIZE,     DFLT,  DFLT,    SPARSE_TERNARY,  DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FIXEDAUTO,       NUM_LRG_DIGS, DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_EVALUATION, MP_NOISE_ESTIMATE}},
    { MULTIPARTY_NOISE_FLOODING, "03", {CKKSRNS_SCHEME, RDIM, MULT_DEPTH, SMODSIZE,     DFLT,  DFLT,    UNIFORM_TERNARY, DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FIXEDMANUAL,     NUM_LRG_DIGS, DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_EVALUATION, MP_NOISE_ESTIMATE}},
    { MULTIPARTY_NOISE_FLOODING, "04", {CKKSRNS_SCHEME, RDIM, MULT_DEPTH, SMODSIZE,     DFLT,  DFLT,    SPARSE_TERNARY,  DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FIXEDMANUAL,     NUM_LRG_DIGS, DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_EVALUATION, MP_NOISE_ESTIMATE}},
#if NATIVEINT != 128
    { MULTIPARTY_NOISE_FLOODING, "05", {CKKSRNS_SCHEME, RDIM, MULT_DEPTH, SMODSIZE,     DFLT,  DFLT,    SPARSE_TERNARY,  DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FLEXIBLEAUTO,    NUM_LRG_DIGS, DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_EVALUATION, MP_NOISE_ESTIMATE}},
    { MULTIPARTY_NOISE_FLOODING, "06", {CKKSRNS_SCHEME, RDIM, MULT_DEPTH, SMODSIZE,     DFLT,  DFLT,    UNIFORM_TERNARY, DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FLEXIBLEAUTO,    NUM_LRG_DIGS, DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_EVALUATION, MP_NOISE_ESTIMATE}},
    { MULTIPARTY_NOISE_FLOODING, "07", {CKKSRNS_SCHEME, RDIM, MULT_DEPTH, SMODSIZE,     DFLT,  DFLT,    SPARSE_TERNARY,  DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FLEXIBLEAUTOEXT, NUM_LRG_DIGS, DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_EVALUATION, MP_NOISE_ESTIMATE_FLEX_AUTO_EXT}},
    { MULTIPARTY_NOISE_FLOODING, "08", {CKKSRNS_SCHEME, RDIM, MULT_DEPTH, SMODSIZE,     DFLT,  DFLT,    UNIFORM_TERNARY, DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FLEXIBLEAUTOEXT, NUM_LRG_DIGS, DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_EVALUATION, MP_NOISE_ESTIMATE_FLEX_AUTO_EXT}},

#endif
    // TestType,           Descr, Scheme,          RDim, MultDepth,  SModSize,     DSize, BatchSz, SecKeyDist,      MaxRelinSkDeg, FModSize,  SecLvl,       KSTech, ScalTech,        LDigits,      PtMod, StdDev, EvalAddCt, KSCt, MultTech, EncTech, PREMode, MultipartyMode, DecryptionNoiseMode,    ExecutionMode,
    { FLOODING_VARIANCE,    "01", {CKKSRNS_SCHEME, RDIM, MULT_DEPTH, SMODSIZE,     DFLT,  DFLT,    UNIFORM_TERNARY, DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FIXEDAUTO,       NUM_LRG_DIGS, DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_EVALUATION, NOISE_ESTIMATE}},
    { FLOODING_VARIANCE,    "02", {CKKSRNS_SCHEME, RDIM, MULT_DEPTH, SMODSIZE,     DFLT,  DFLT,    UNIFORM_TERNARY, DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FIXEDMANUAL,     NUM_LRG_DIGS, DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_EVALUATION, NOISE_ESTIMATE}},
#if NATIVEINT != 128
    { FLOODING_VARIANCE,    "03", {CKKSRNS_SCHEME, RDIM, MULT_DEPTH, SMODSIZE,     DFLT,  DFLT,    UNIFORM_TERNARY, DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FLEXIBLEAUTO,    NUM_LRG_DIGS, DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_EVALUATION, NOISE_ESTIMATE}},
    { FLOODING_VARIANCE,    "04", {CKKSRNS_SCHEME, RDIM, MULT_DEPTH, SMODSIZE,     DFLT,  DFLT,    UNIFORM_TERNARY, DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FLEXIBLEAUTOEXT, NUM_LRG_DIGS, DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_EVALUATION, NOISE_ESTIMATE_FLEX_AUTO_EXT}},
#endif
#if NATIVEINT == 64
    // composite scaling: every rescale drops compositeDegree = 2 towers
    { FLOODING_VARIANCE, "05", {CKKSRNS_SCHEME, RDIM, MULT_DEPTH, COMPOSITE_SMODSIZE, DFLT,  DFLT,    UNIFORM_TERNARY, DFLT,          COMPOSITE_FMODSIZE, HEStd_NotSet, HYBRID, COMPOSITESCALINGMANUAL, NUM_LRG_DIGS, DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_EVALUATION, NOISE_ESTIMATE, COMPOSITE_REGWORDSIZE, 2}},
    { FLOODING_VARIANCE, "06", {CKKSRNS_SCHEME, RDIM, MULT_DEPTH, COMPOSITE_SMODSIZE, DFLT,  DFLT,    UNIFORM_TERNARY, DFLT,          COMPOSITE_FMODSIZE, HEStd_NotSet, HYBRID, COMPOSITESCALINGMANUAL, NUM_LRG_DIGS, DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_EVALUATION, NOISE_ESTIMATE_NEAR_LIMB, COMPOSITE_REGWORDSIZE, 2}},
#endif
    // threshold decryption of a ciphertext with a pending rescale, repeated to measure the flooding noise
    { MULTIPARTY_FLOODING_VARIANCE, "01", {CKKSRNS_SCHEME, RDIM, 1,          SMODSIZE,     DFLT,  DFLT,    UNIFORM_TERNARY, DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FIXEDAUTO,       DFLT,         DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_EVALUATION, MP_NOISE_ESTIMATE}},
#if NATIVEINT != 128
    { MULTIPARTY_FLOODING_VARIANCE, "02", {CKKSRNS_SCHEME, RDIM, 1,          SMODSIZE,     DFLT,  DFLT,    UNIFORM_TERNARY, DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FLEXIBLEAUTOEXT, DFLT,         DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_EVALUATION, MP_NOISE_ESTIMATE_FLEX_AUTO_EXT}},
#endif
    // the fixed smudging noise of threshold decryption in FIXED_NOISE_DECRYPT mode is calibrated for noise scaling degree 1 as well
    { MULTIPARTY_FLOODING_VARIANCE, "03", {CKKSRNS_SCHEME, RDIM, 1,          SMODSIZE,     DFLT,  DFLT,    UNIFORM_TERNARY, DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FIXEDAUTO,       DFLT,         DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           FIXED_NOISE_DECRYPT,    EXEC_EVALUATION, DFLT}},
    { MULTIPARTY_FLOODING_VARIANCE, "04", {CKKSRNS_SCHEME, RDIM, 1,          SMODSIZE,     DFLT,  DFLT,    UNIFORM_TERNARY, DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FIXEDMANUAL,     DFLT,         DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           FIXED_NOISE_DECRYPT,    EXEC_EVALUATION, DFLT}},
#if NATIVEINT != 128
    { MULTIPARTY_FLOODING_VARIANCE, "05", {CKKSRNS_SCHEME, RDIM, 1,          SMODSIZE,     DFLT,  DFLT,    UNIFORM_TERNARY, DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FLEXIBLEAUTOEXT, DFLT,         DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           FIXED_NOISE_DECRYPT,    EXEC_EVALUATION, DFLT}},
#endif
    // the noise estimate of a ciphertext with a pending rescale has to include the rescale done by decryption
    { ESTIMATION_WITH_RESCALE, "01", {CKKSRNS_SCHEME, RDIM, 1,          SMODSIZE,     DFLT,  DFLT,    UNIFORM_TERNARY, DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FIXEDAUTO,       DFLT,         DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_NOISE_ESTIMATION, DFLT}},
#if NATIVEINT != 128
    { ESTIMATION_WITH_RESCALE, "02", {CKKSRNS_SCHEME, RDIM, 1,          SMODSIZE,     DFLT,  DFLT,    UNIFORM_TERNARY, DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FLEXIBLEAUTOEXT, DFLT,         DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_NOISE_ESTIMATION, DFLT}},
#endif
    // decryption of a ciphertext with a pending rescale in a context that does not enable LEVELEDSHE
    { PKE_ONLY_DECRYPT, "01", {CKKSRNS_SCHEME, RDIM, 1,          SMODSIZE,     DFLT,  DFLT,    UNIFORM_TERNARY, DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FIXEDAUTO,       DFLT,         DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_EVALUATION, NOISE_ESTIMATE}},
    { MULTIPARTY_ONLY_DECRYPT, "01", {CKKSRNS_SCHEME, RDIM, 1,          SMODSIZE,     DFLT,  DFLT,    UNIFORM_TERNARY, DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FIXEDAUTO,       DFLT,         DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_EVALUATION, MP_NOISE_ESTIMATE}},
#if NATIVEINT != 128
    // a fresh FLEXIBLEAUTOEXT ciphertext has noise scaling degree 2
    { PKE_ONLY_DECRYPT, "02", {CKKSRNS_SCHEME, RDIM, 1,          SMODSIZE,     DFLT,  DFLT,    UNIFORM_TERNARY, DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FLEXIBLEAUTOEXT, DFLT,         DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_EVALUATION, NOISE_ESTIMATE_FLEX_AUTO_EXT}},
    { MULTIPARTY_ONLY_DECRYPT, "02", {CKKSRNS_SCHEME, RDIM, 1,          SMODSIZE,     DFLT,  DFLT,    UNIFORM_TERNARY, DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FLEXIBLEAUTOEXT, DFLT,         DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_EVALUATION, MP_NOISE_ESTIMATE_FLEX_AUTO_EXT}},
#endif
    // failure path: no tower left for the rescale (multiplicative depth 0)
    { TOO_FEW_LIMBS, "01", {CKKSRNS_SCHEME, RDIM, 0,          SMODSIZE,     DFLT,  DFLT,    UNIFORM_TERNARY, DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FIXEDMANUAL,     DFLT,         DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_EVALUATION, NOISE_ESTIMATE}},
    // a direct scheme-level Decrypt rescales a pending rescale itself, in both execution modes
    { SCHEME_DECRYPT_RESCALE, "01", {CKKSRNS_SCHEME, RDIM, 1,          SMODSIZE,     DFLT,  DFLT,    UNIFORM_TERNARY, DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FIXEDMANUAL,     DFLT,         DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_EVALUATION, NOISE_ESTIMATE}},
    { SCHEME_DECRYPT_RESCALE, "02", {CKKSRNS_SCHEME, RDIM, 1,          SMODSIZE,     DFLT,  DFLT,    UNIFORM_TERNARY, DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FIXEDMANUAL,     DFLT,         DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           NOISE_FLOODING_DECRYPT, EXEC_NOISE_ESTIMATION, NOISE_ESTIMATE}},
    // threshold decryption in FIXED_NOISE_DECRYPT mode also needs a tower for the rescale
    { TOO_FEW_LIMBS, "02", {CKKSRNS_SCHEME, RDIM, 0,          SMODSIZE,     DFLT,  DFLT,    UNIFORM_TERNARY, DFLT,          FMODSIZE,  HEStd_NotSet, HYBRID, FIXEDMANUAL,     DFLT,         DFLT,  DFLT,   DFLT,      DFLT, DFLT,     DFLT,    DFLT,    DFLT,           FIXED_NOISE_DECRYPT,    EXEC_EVALUATION, DFLT}},
};
// clang-format on
//===========================================================================================================
class UTCKKSRNS_NOISE_FLOODING : public ::testing::TestWithParam<TEST_CASE_UTCKKSRNS_NOISE_FLOODING> {
    using Element = DCRTPoly;

    // The precision after which we consider two values equal.
    // This is necessary because CKKS works for approximate numbers.
    const double eps = 0.0001;
    const double buffer = 1;

    Ciphertext<DCRTPoly> EncryptedComputation(CryptoContext<DCRTPoly>& cryptoContext, PublicKey<DCRTPoly> publicKey) {
        // Encoding and encryption of inputs
        // Generate random input
        std::vector<double> vec1 = {0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8};
        std::vector<double> vec2 = {1, 1, 0, 0, 1, 0, 0, 1};

        // Encoding as plaintexts and encrypt
        Plaintext ptxt1 = cryptoContext->MakeCKKSPackedPlaintext(vec1);
        Plaintext ptxt2 = cryptoContext->MakeCKKSPackedPlaintext(vec2);
        Ciphertext<DCRTPoly> ciph1 = cryptoContext->Encrypt(publicKey, ptxt1);
        Ciphertext<DCRTPoly> ciph2 = cryptoContext->Encrypt(publicKey, ptxt2);

        Ciphertext<DCRTPoly> ciphMult = cryptoContext->EvalMult(ciph1, ciph2);
        cryptoContext->ModReduceInPlace(ciphMult);
        Ciphertext<DCRTPoly> ciphMult2 = cryptoContext->EvalMult(ciphMult, ciph1);
        cryptoContext->ModReduceInPlace(ciphMult2);
        Ciphertext<DCRTPoly> ciphResult = cryptoContext->EvalAdd(ciphMult2, ciph2);

        return ciphResult;
    }

    Ciphertext<DCRTPoly> EncryptedMultipartyComputation(CryptoContext<DCRTPoly>& cryptoContext,
                                                        PublicKey<DCRTPoly> publicKey) {
        // Encoding and encryption of inputs
        // Generate random input
        std::vector<double> vec1 = {0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8};
        std::vector<double> vec2 = {1, 1, 0, 0, 1, 0, 0, 1};

        // Encoding as plaintexts and encrypt
        Plaintext ptxt1 = cryptoContext->MakeCKKSPackedPlaintext(vec1);
        Plaintext ptxt2 = cryptoContext->MakeCKKSPackedPlaintext(vec2);
        Ciphertext<DCRTPoly> ciph1 = cryptoContext->Encrypt(publicKey, ptxt1);
        Ciphertext<DCRTPoly> ciph2 = cryptoContext->Encrypt(publicKey, ptxt2);

        Ciphertext<DCRTPoly> ciphMult = cryptoContext->EvalMult(ciph1, ciph2);
        return ciphMult;
    }

    void GenerateMultipartyKeys(CryptoContext<DCRTPoly>& cryptoContext, KeyPair<DCRTPoly> kp1, KeyPair<DCRTPoly> kp2) {
        auto evalMultKey = cryptoContext->KeySwitchGen(kp1.secretKey, kp1.secretKey);
        auto evalMultKey2 = cryptoContext->MultiKeySwitchGen(kp2.secretKey, kp2.secretKey, evalMultKey);
        auto evalMultAB = cryptoContext->MultiAddEvalKeys(evalMultKey, evalMultKey2, kp2.publicKey->GetKeyTag());
        auto evalMultBAB = cryptoContext->MultiMultEvalKey(kp2.secretKey, evalMultAB, kp2.publicKey->GetKeyTag());
        auto evalMultAAB = cryptoContext->MultiMultEvalKey(kp1.secretKey, evalMultAB, kp2.publicKey->GetKeyTag());
        auto evalMultFinal = cryptoContext->MultiAddEvalMultKeys(evalMultAAB, evalMultBAB, evalMultAB->GetKeyTag());
        cryptoContext->InsertEvalMultKey({evalMultFinal});
    }

    // mean and standard deviation of slot 0 over repeated calls of decrypt()
    template <typename DecryptFn>
    static void SlotZeroStats(DecryptFn&& decrypt, double& mean, double& stddev) {
        const size_t reps = 100;
        std::vector<double> samples;
        samples.reserve(reps);
        for (size_t i = 0; i < reps; ++i) {
            Plaintext result = decrypt();
            result->SetLength(8);
            samples.push_back(result->GetCKKSPackedValue()[0].real());
        }
        mean = 0;
        for (double s : samples)
            mean += s;
        mean /= reps;
        double var = 0;
        for (double s : samples)
            var += (s - mean) * (s - mean);
        stddev = std::sqrt(var / (reps - 1));
    }

    // predicted standard deviation of a decrypted slot: sqrt(numParties * N) * floodingStd / scaling factor
    static double ExpectedFloodingStd(const CryptoContext<DCRTPoly>& cc, uint32_t numParties = 1) {
        const auto cryptoParams = std::dynamic_pointer_cast<CryptoParametersRNS>(cc->GetCryptoParameters());
        double floodingStd = (cryptoParams->GetDecryptionNoiseMode() == NOISE_FLOODING_DECRYPT) ?
                                     cryptoParams->GetFloodingDistributionParameter() :
                                     static_cast<double>(NoiseFlooding::MP_SD);
        double scalingFactor = std::pow(2.0, static_cast<double>(cc->GetEncodingParams()->GetPlaintextModulus()));
        return std::sqrt(static_cast<double>(numParties)) * floodingStd *
               std::sqrt(static_cast<double>(cc->GetRingDimension())) / scalingFactor;
    }

    // log2 of the error estimate of c0 + c1 * s decoded at the noise scaling degree of the ciphertext
    static double UnrescaledLogError(const CryptoContext<DCRTPoly>& cc, ConstCiphertext<DCRTPoly> ciphertext,
                                     const PrivateKey<DCRTPoly>& secretKey) {
        DCRTPoly b = cc->GetScheme()->DecryptCore(ciphertext, secretKey);
        b.SetFormat(Format::COEFFICIENT);
        Plaintext pt = CryptoContextImpl<DCRTPoly>::GetPlaintextForDecrypt(
                CKKS_PACKED_ENCODING, b.GetParams(), cc->GetEncodingParams(), cc->GetCKKSDataType());
        pt->GetElement<Poly>() = b.CRTInterpolate();
        const auto cryptoParams = std::dynamic_pointer_cast<CryptoParametersCKKSRNS>(cc->GetCryptoParameters());
        std::dynamic_pointer_cast<CKKSPackedEncoding>(pt)->Decode(
                ciphertext->GetNoiseScaleDeg(), ciphertext->GetScalingFactor(), cryptoParams->GetScalingTechnique(),
                EXEC_NOISE_ESTIMATION);
        return pt->GetLogError();
    }

    // a plaintext that encrypts to a ciphertext with noise scaling degree 2
    static Plaintext MakeDegree2Plaintext(const CryptoContext<DCRTPoly>& cc, const std::vector<double>& vec,
                                          ScalingTechnique scalTech) {
        return (scalTech == FLEXIBLEAUTOEXT) ? cc->MakeCKKSPackedPlaintext(vec) : cc->MakeCKKSPackedPlaintext(vec, 2);
    }

    // the context of a test case without any enabled feature
    static CryptoContext<DCRTPoly> GenerateContextWithoutFeatures(const UnitTestCCParams& params) {
        CCParams<CryptoContextCKKSRNS> parameters;
        parameters.SetRingDim(static_cast<uint32_t>(params.ringDimension));
        parameters.SetMultiplicativeDepth(static_cast<uint32_t>(params.multiplicativeDepth));
        parameters.SetScalingModSize(static_cast<uint32_t>(params.scalingModSize));
        parameters.SetFirstModSize(static_cast<uint32_t>(params.firstModSize));
        parameters.SetSecurityLevel(static_cast<SecurityLevel>(static_cast<int>(params.securityLevel)));
        parameters.SetSecretKeyDist(static_cast<SecretKeyDist>(static_cast<int>(params.secretKeyDist)));
        parameters.SetKeySwitchTechnique(static_cast<KeySwitchTechnique>(static_cast<int>(params.ksTech)));
        parameters.SetScalingTechnique(static_cast<ScalingTechnique>(static_cast<int>(params.scalTech)));
        if (!isDefaultValue(params.numLargeDigits))
            parameters.SetNumLargeDigits(static_cast<uint32_t>(params.numLargeDigits));
        parameters.SetDecryptionNoiseMode(
                static_cast<DecryptionNoiseMode>(static_cast<int>(params.decryptionNoiseMode)));
        parameters.SetExecutionMode(static_cast<ExecutionMode>(static_cast<int>(params.executionMode)));
        parameters.SetNoiseEstimate(params.noiseEstimate);
        return GenCryptoContext(parameters);
    }

  protected:
    void SetUp() {
        OpenFHEParallelControls.UnitTestStart();
    }

    void TearDown() {
        CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
        OpenFHEParallelControls.UnitTestStop();
    }

    void UnitTest_NoiseEstimation(const TEST_CASE_UTCKKSRNS_NOISE_FLOODING& testData,
                                  const std::string& failmsg = std::string()) {
        try {
            CryptoContext<DCRTPoly> cc(UnitTestGenerateContext(testData.params));
            cc->Enable(PKE);
            cc->Enable(LEVELEDSHE);

            auto keyPair = cc->KeyGen();
            cc->EvalMultKeyGen(keyPair.secretKey);

            auto noiseCiphertext = EncryptedComputation(cc, keyPair.publicKey);

            Plaintext noisePlaintext;
            cc->Decrypt(keyPair.secretKey, noiseCiphertext, &noisePlaintext);
            double noise = noisePlaintext->GetLogError();
            double expectedNoise =
                    testData.params.scalTech == FLEXIBLEAUTOEXT ? NOISE_ESTIMATE_FLEX_AUTO_EXT : NOISE_ESTIMATE;
            EXPECT_TRUE(checkEquality(noise, expectedNoise, buffer)) << failmsg + " CKKS Noise estimation fails";
        } catch (std::exception& e) {
            std::cerr << "Exception thrown from " << __func__ << "(): " << e.what() << std::endl;
            // make it fail
            EXPECT_TRUE(0 == 1) << failmsg;
        } catch (...) {
            UNIT_TEST_HANDLE_ALL_EXCEPTIONS;
        }
    }
    void UnitTest_FullNoiseFlooding(const TEST_CASE_UTCKKSRNS_NOISE_FLOODING& testData,
                                    const std::string& failmsg = std::string()) {
        CryptoContext<DCRTPoly> cc(UnitTestGenerateContext(testData.params));
        cc->Enable(PKE);
        cc->Enable(LEVELEDSHE);

        auto keyPair = cc->KeyGen();
        cc->EvalMultKeyGen(keyPair.secretKey);

        auto ciphertextResult = EncryptedComputation(cc, keyPair.publicKey);

        Plaintext result;
        cc->Decrypt(keyPair.secretKey, ciphertextResult, &result);
        size_t vecSize = 8;
        result->SetLength(vecSize);

        std::vector<std::complex<double>> expectedResult = {1.01, 1.04, 0, 0, 1.25, 0, 0, 1.64};

        checkEquality(result->GetCKKSPackedValue(), expectedResult, eps, failmsg + " Noise flooding computation fails");
    }

    void UnitTest_FloodingVariance(const TEST_CASE_UTCKKSRNS_NOISE_FLOODING& testData,
                                   const std::string& failmsg = std::string()) {
        try {
            CryptoContext<DCRTPoly> cc(UnitTestGenerateContext(testData.params));
            cc->Enable(PKE);
            cc->Enable(LEVELEDSHE);

            auto keyPair = cc->KeyGen();
            cc->EvalMultKeyGen(keyPair.secretKey);

            // a circuit whose output has noise scaling degree 2 under every scaling technique
            std::vector<double> vec1 = {0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8};
            std::vector<double> vec2 = {1, 1, 0, 0, 1, 0, 0, 1};
            Ciphertext<DCRTPoly> ciph1 = cc->Encrypt(keyPair.publicKey, cc->MakeCKKSPackedPlaintext(vec1));
            Ciphertext<DCRTPoly> ciph2 = cc->Encrypt(keyPair.publicKey, cc->MakeCKKSPackedPlaintext(vec2));
            Ciphertext<DCRTPoly> ciphMult = cc->EvalMult(ciph1, ciph2);
            cc->ModReduceInPlace(ciphMult);  // rescales under FIXEDMANUAL only
            Ciphertext<DCRTPoly> ciphertext = cc->EvalMult(ciphMult, ciph1);
            EXPECT_EQ(ciphertext->GetNoiseScaleDeg(), 2u) << failmsg + " ciphertext does not carry a pending rescale";

            double mean = 0, stddev = 0;
            SlotZeroStats(
                    [&]() {
                        Plaintext result;
                        cc->Decrypt(keyPair.secretKey, ciphertext, &result);
                        return result;
                    },
                    mean, stddev);

            // the flooding-off deviation is several orders of magnitude below the predicted one
            double expectedStd = ExpectedFloodingStd(cc);

            EXPECT_GT(stddev, expectedStd / 8) << failmsg + " flooding noise is missing from repeated decryptions";
            EXPECT_LT(stddev, expectedStd * 8) << failmsg + " flooding noise is much larger than calibrated";
            // slot 0 of the computation is 0.1 * 1 * 0.1; the flooding noise must not destroy accuracy
            EXPECT_NEAR(mean, 0.01, 0.0001) << failmsg + " decrypted value is inaccurate";
        } catch (std::exception& e) {
            std::cerr << "Exception thrown from " << __func__ << "(): " << e.what() << std::endl;
            // make it fail
            EXPECT_TRUE(0 == 1) << failmsg;
        } catch (...) {
            UNIT_TEST_HANDLE_ALL_EXCEPTIONS;
        }
    }

    void UnitTest_MultipartyFloodingVariance(const TEST_CASE_UTCKKSRNS_NOISE_FLOODING& testData,
                                             const std::string& failmsg = std::string()) {
        try {
            CryptoContext<DCRTPoly> cc(UnitTestGenerateContext(testData.params));
            cc->Enable(PKE);
            cc->Enable(LEVELEDSHE);
            cc->Enable(MULTIPARTY);

            auto kp1 = cc->KeyGen();
            KeyPair<Element> kp2 = cc->MultipartyKeyGen(kp1.publicKey, false, true);
            GenerateMultipartyKeys(cc, kp1, kp2);
            auto pubKeyForEncryption = cc->MultiAddPubKeys(kp1.publicKey, kp2.publicKey, kp2.publicKey->GetKeyTag());

            // the output of EvalMult carries a pending rescale under every scaling technique
            auto ciphertext = EncryptedMultipartyComputation(cc, pubKeyForEncryption);
            EXPECT_EQ(ciphertext->GetNoiseScaleDeg(), 2u) << failmsg + " ciphertext does not carry a pending rescale";

            double mean = 0, stddev = 0;
            SlotZeroStats(
                    [&]() {
                        Plaintext result;
                        auto partial1 = cc->MultipartyDecryptLead({ciphertext}, kp1.secretKey);
                        auto partial2 = cc->MultipartyDecryptMain({ciphertext}, kp2.secretKey);
                        cc->MultipartyDecryptFusion({partial1[0], partial2[0]}, &result);
                        return result;
                    },
                    mean, stddev);

            // both parties add flooding noise to their decryption shares
            double expectedStd = ExpectedFloodingStd(cc, 2);

            EXPECT_GT(stddev, expectedStd / 8) << failmsg + " flooding noise is missing from repeated decryptions";
            EXPECT_LT(stddev, expectedStd * 8) << failmsg + " flooding noise is much larger than calibrated";
            // slot 0 of the computation is 0.1 * 1; the flooding noise must not destroy accuracy
            EXPECT_NEAR(mean, 0.1, 0.0001) << failmsg + " decrypted value is inaccurate";
        } catch (std::exception& e) {
            std::cerr << "Exception thrown from " << __func__ << "(): " << e.what() << std::endl;
            // make it fail
            EXPECT_TRUE(0 == 1) << failmsg;
        } catch (...) {
            UNIT_TEST_HANDLE_ALL_EXCEPTIONS;
        }
    }

    void UnitTest_EstimationWithRescale(const TEST_CASE_UTCKKSRNS_NOISE_FLOODING& testData,
                                        const std::string& failmsg = std::string()) {
        try {
            CryptoContext<DCRTPoly> cc(UnitTestGenerateContext(testData.params));
            cc->Enable(PKE);
            cc->Enable(LEVELEDSHE);

            auto keyPair = cc->KeyGen();
            cc->EvalMultKeyGen(keyPair.secretKey);

            // the estimate matches the error of the unrescaled ciphertext (or the rounding floor), and for inputs
            // near 0.01 it is below the estimate of the rescaled ciphertext
            for (double magnitude : {1.0, 0.01}) {
                std::vector<double> vec1 = {0.5, 0.6, 0.7, 0.8, 0.9, 1.0, 0.7, 0.8};
                std::vector<double> vec2 = {0.9, 0.8, 0.7, 0.6, 0.5, 0.6, 0.7, 1.0};
                for (size_t i = 0; i < vec1.size(); ++i) {
                    vec1[i] *= magnitude;
                    vec2[i] *= magnitude;
                }
                Ciphertext<DCRTPoly> ciph1 = cc->Encrypt(keyPair.publicKey, cc->MakeCKKSPackedPlaintext(vec1));
                Ciphertext<DCRTPoly> ciph2 = cc->Encrypt(keyPair.publicKey, cc->MakeCKKSPackedPlaintext(vec2));
                // the output of EvalMult carries a pending rescale under every scaling technique
                Ciphertext<DCRTPoly> pending = cc->EvalMult(ciph1, ciph2);
                EXPECT_EQ(pending->GetNoiseScaleDeg(), 2u) << failmsg + " ciphertext does not carry a pending rescale";

                // the public ModReduceInPlace does nothing under the automatic scaling techniques
                Ciphertext<DCRTPoly> rescaled = pending->Clone();
                cc->GetScheme()->ModReduceInternalInPlace(rescaled, 1);
                EXPECT_EQ(rescaled->GetNoiseScaleDeg(), 1u) << failmsg + " reference ciphertext was not rescaled";

                Plaintext ptPending, ptRescaled;
                cc->Decrypt(keyPair.secretKey, pending, &ptPending);
                cc->Decrypt(keyPair.secretKey, rescaled, &ptRescaled);
                // rounding floor, in units of 2^p / scaling factor for the FLEXIBLE* techniques
                const auto scalTech = static_cast<ScalingTechnique>(testData.params.scalTech);
                const double p = cc->GetEncodingParams()->GetPlaintextModulus();
                const double unitLog = (scalTech == FIXEDAUTO || scalTech == FIXEDMANUAL) ?
                                               0 :
                                               p - std::log2(ptPending->GetScalingFactor());
                const double roundingLog = unitLog - 0.5 * std::log2(12.0);
                const double unrescaled = UnrescaledLogError(cc, pending, keyPair.secretKey);

                EXPECT_GE(ptPending->GetLogError(), roundingLog - 1e-9)
                        << failmsg + " noise estimate is below the rounding of the decrypted coefficients";
                EXPECT_NEAR(ptPending->GetLogError(), std::max(unrescaled, roundingLog), 1.0)
                        << failmsg +
                                   " noise estimate differs from the error of the unrescaled ciphertext for inputs near " +
                                   std::to_string(magnitude);
                if (magnitude < 1.0) {
                    EXPECT_GT(ptRescaled->GetLogError(), ptPending->GetLogError() + 1.0)
                            << failmsg +
                                       " rescaling the decryption result is not more precise than rescaling the "
                                       "ciphertext";
                }
                // the estimate is reported for the rescaled result
                EXPECT_EQ(ptPending->GetLevel(), ptRescaled->GetLevel()) << failmsg + " unexpected plaintext level";
                EXPECT_EQ(ptPending->GetNoiseScaleDeg(), 1u) << failmsg + " unexpected plaintext degree";
            }
        } catch (std::exception& e) {
            std::cerr << "Exception thrown from " << __func__ << "(): " << e.what() << std::endl;
            // make it fail
            EXPECT_TRUE(0 == 1) << failmsg;
        } catch (...) {
            UNIT_TEST_HANDLE_ALL_EXCEPTIONS;
        }
    }

    void UnitTest_PKEOnlyDecrypt(const TEST_CASE_UTCKKSRNS_NOISE_FLOODING& testData,
                                 const std::string& failmsg = std::string()) {
        try {
            CryptoContext<DCRTPoly> cc(GenerateContextWithoutFeatures(testData.params));
            // LEVELEDSHE is not enabled: decryption must not depend on it for its internal rescale
            cc->Enable(PKE);
            EXPECT_FALSE(cc->GetScheme()->IsFeatureEnabled(LEVELEDSHE)) << failmsg + " LEVELEDSHE is enabled";

            auto keyPair = cc->KeyGen();

            std::vector<double> vec = {0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8};
            Plaintext ptxt = MakeDegree2Plaintext(cc, vec, static_cast<ScalingTechnique>(testData.params.scalTech));
            Ciphertext<DCRTPoly> ciphertext = cc->Encrypt(keyPair.publicKey, ptxt);
            EXPECT_EQ(ciphertext->GetNoiseScaleDeg(), 2u) << failmsg + " ciphertext does not carry a pending rescale";

            Plaintext result;
            cc->Decrypt(keyPair.secretKey, ciphertext, &result);
            result->SetLength(vec.size());
            EXPECT_EQ(result->GetNoiseScaleDeg(), 1u) << failmsg + " ciphertext was not rescaled by decryption";

            std::vector<std::complex<double>> expectedResult(vec.begin(), vec.end());
            checkEquality(result->GetCKKSPackedValue(), expectedResult, eps, failmsg + " PKE-only decryption fails");
        } catch (std::exception& e) {
            std::cerr << "Exception thrown from " << __func__ << "(): " << e.what() << std::endl;
            // make it fail
            EXPECT_TRUE(0 == 1) << failmsg;
        } catch (...) {
            UNIT_TEST_HANDLE_ALL_EXCEPTIONS;
        }
    }

    void UnitTest_MultipartyOnlyDecrypt(const TEST_CASE_UTCKKSRNS_NOISE_FLOODING& testData,
                                        const std::string& failmsg = std::string()) {
        try {
            CryptoContext<DCRTPoly> cc(GenerateContextWithoutFeatures(testData.params));
            // LEVELEDSHE is not enabled: threshold decryption must not depend on it for its internal rescale
            cc->Enable(PKE);
            cc->Enable(MULTIPARTY);
            EXPECT_FALSE(cc->GetScheme()->IsFeatureEnabled(LEVELEDSHE)) << failmsg + " LEVELEDSHE is enabled";

            auto kp1 = cc->KeyGen();
            KeyPair<Element> kp2 = cc->MultipartyKeyGen(kp1.publicKey);

            std::vector<double> vec = {0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8};
            Plaintext ptxt = MakeDegree2Plaintext(cc, vec, static_cast<ScalingTechnique>(testData.params.scalTech));
            // the public key of the last party is the joint public key
            Ciphertext<DCRTPoly> ciphertext = cc->Encrypt(kp2.publicKey, ptxt);
            EXPECT_EQ(ciphertext->GetNoiseScaleDeg(), 2u) << failmsg + " ciphertext does not carry a pending rescale";

            Plaintext result;
            auto partial1 = cc->MultipartyDecryptLead({ciphertext}, kp1.secretKey);
            auto partial2 = cc->MultipartyDecryptMain({ciphertext}, kp2.secretKey);
            EXPECT_EQ(partial1[0]->GetNoiseScaleDeg(), 1u) << failmsg + " lead share was not rescaled";
            EXPECT_EQ(partial2[0]->GetNoiseScaleDeg(), 1u) << failmsg + " main share was not rescaled";
            cc->MultipartyDecryptFusion({partial1[0], partial2[0]}, &result);
            result->SetLength(vec.size());

            std::vector<std::complex<double>> expectedResult(vec.begin(), vec.end());
            checkEquality(result->GetCKKSPackedValue(), expectedResult, eps,
                          failmsg + " threshold decryption without LEVELEDSHE fails");
        } catch (std::exception& e) {
            std::cerr << "Exception thrown from " << __func__ << "(): " << e.what() << std::endl;
            // make it fail
            EXPECT_TRUE(0 == 1) << failmsg;
        } catch (...) {
            UNIT_TEST_HANDLE_ALL_EXCEPTIONS;
        }
    }

    void UnitTest_TooFewLimbs(const TEST_CASE_UTCKKSRNS_NOISE_FLOODING& testData,
                              const std::string& failmsg = std::string()) {
        try {
            // multiplicative depth 0: a single tower, so nothing can be dropped by the rescale
            CryptoContext<DCRTPoly> cc(GenerateContextWithoutFeatures(testData.params));
            cc->Enable(PKE);
            cc->Enable(MULTIPARTY);

            auto kp1 = cc->KeyGen();
            KeyPair<Element> kp2 = cc->MultipartyKeyGen(kp1.publicKey);

            std::vector<double> vec = {0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8};
            Plaintext ptxt = cc->MakeCKKSPackedPlaintext(vec, 2);

            Ciphertext<DCRTPoly> ciphertext = cc->Encrypt(kp1.publicKey, ptxt);
            EXPECT_EQ(ciphertext->GetNoiseScaleDeg(), 2u) << failmsg + " ciphertext does not carry a pending rescale";
            EXPECT_EQ(ciphertext->GetElements()[0].GetNumOfElements(), 1u) << failmsg + " expected a single tower";
            auto expectTooFewLimbs = [&](const std::function<void()>& decrypt, const std::string& name) {
                try {
                    decrypt();
                    ADD_FAILURE() << failmsg + " " + name + " did not throw";
                } catch (const OpenFHEException& e) {
                    EXPECT_NE(std::string(e.what()).find("not enough RNS limbs remain"), std::string::npos)
                            << failmsg + " " + name + " threw an unexpected exception: " + e.what();
                }
            };

            // single-party decryption adds no noise in FIXED_NOISE_DECRYPT mode, so it does not rescale
            if (testData.params.decryptionNoiseMode == NOISE_FLOODING_DECRYPT) {
                Plaintext result;
                expectTooFewLimbs([&]() { cc->Decrypt(kp1.secretKey, ciphertext, &result); }, "Decrypt");
            }

            Ciphertext<DCRTPoly> ciphertextJoint = cc->Encrypt(kp2.publicKey, ptxt);
            expectTooFewLimbs([&]() { cc->MultipartyDecryptLead({ciphertextJoint}, kp1.secretKey); },
                              "MultipartyDecryptLead");
            expectTooFewLimbs([&]() { cc->MultipartyDecryptMain({ciphertextJoint}, kp2.secretKey); },
                              "MultipartyDecryptMain");
        } catch (std::exception& e) {
            std::cerr << "Exception thrown from " << __func__ << "(): " << e.what() << std::endl;
            // make it fail
            EXPECT_TRUE(0 == 1) << failmsg;
        } catch (...) {
            UNIT_TEST_HANDLE_ALL_EXCEPTIONS;
        }
    }

    void UnitTest_SchemeDecryptRescale(const TEST_CASE_UTCKKSRNS_NOISE_FLOODING& testData,
                                       const std::string& failmsg = std::string()) {
        try {
            CryptoContext<DCRTPoly> cc(GenerateContextWithoutFeatures(testData.params));
            cc->Enable(PKE);

            auto keyPair = cc->KeyGen();

            std::vector<double> vec = {0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8};
            ConstCiphertext<DCRTPoly> pending = cc->Encrypt(keyPair.publicKey, cc->MakeCKKSPackedPlaintext(vec, 2));
            ConstCiphertext<DCRTPoly> fresh = cc->Encrypt(keyPair.publicKey, cc->MakeCKKSPackedPlaintext(vec));
            EXPECT_EQ(pending->GetNoiseScaleDeg(), 2u) << failmsg + " ciphertext does not carry a pending rescale";

            // the scheme-level Decrypt rescales a pending rescale itself, so its result has one tower less
            const auto params = pending->GetElements()[0].GetParams();
            const uint32_t sizeQl = params->GetParams().size();
            Poly poly;
            cc->GetScheme()->Decrypt(pending, keyPair.secretKey, &poly);
            EXPECT_EQ(poly.GetModulus(), DCRTPoly::Params(*params, sizeQl - 1).GetModulus())
                    << failmsg +
                               " scheme-level Decrypt did not rescale the decryption of a ciphertext with a pending rescale";
            cc->GetScheme()->Decrypt(fresh, keyPair.secretKey, &poly);
            EXPECT_EQ(poly.GetModulus(), fresh->GetElements()[0].GetParams()->GetModulus())
                    << failmsg +
                               " scheme-level Decrypt rescaled the decryption of a ciphertext without a pending rescale";
        } catch (std::exception& e) {
            std::cerr << "Exception thrown from " << __func__ << "(): " << e.what() << std::endl;
            // make it fail
            EXPECT_TRUE(0 == 1) << failmsg;
        } catch (...) {
            UNIT_TEST_HANDLE_ALL_EXCEPTIONS;
        }
    }

    void UnitTest_MultipartyNoiseFlooding(const TEST_CASE_UTCKKSRNS_NOISE_FLOODING& testData,
                                          const std::string& failmsg = std::string()) {
        CryptoContext<DCRTPoly> cc(UnitTestGenerateContext(testData.params));
        cc->Enable(PKE);
        cc->Enable(LEVELEDSHE);
        cc->Enable(MULTIPARTY);

        auto kp1 = cc->KeyGen();
        KeyPair<Element> kp2 = cc->MultipartyKeyGen(kp1.publicKey, false, true);
        GenerateMultipartyKeys(cc, kp1, kp2);
        auto pubKeyForEncryption = cc->MultiAddPubKeys(kp1.publicKey, kp2.publicKey, kp2.publicKey->GetKeyTag());

        auto ciphertextResult = EncryptedMultipartyComputation(cc, pubKeyForEncryption);

        Plaintext result;
        auto ciphertextPartial1 = cc->MultipartyDecryptLead({ciphertextResult}, kp1.secretKey);
        auto ciphertextPartial2 = cc->MultipartyDecryptMain({ciphertextResult}, kp2.secretKey);
        std::vector<Ciphertext<Element>> partialCiphertextVecMult{ciphertextPartial1[0], ciphertextPartial2[0]};
        cc->MultipartyDecryptFusion(partialCiphertextVecMult, &result);
        size_t vecSize = 8;
        result->SetLength(vecSize);

        std::vector<std::complex<double>> expectedResult = {0.1, 0.2, 0, 0, 0.5, 0, 0, 0.8};

        checkEquality(result->GetCKKSPackedValue(), expectedResult, eps, failmsg + " Noise flooding computation fails");
    }
};

//===========================================================================================================
TEST_P(UTCKKSRNS_NOISE_FLOODING, CKKSRNS) {
    setupSignals();
    auto test = GetParam();

    switch (test.testCaseType) {
        case NOISE_ESTIMATION:
            UnitTest_NoiseEstimation(test, test.buildTestName());
            break;
        case FULL_NOISE_FLOODING:
            UnitTest_FullNoiseFlooding(test, test.buildTestName());
            break;
        case MULTIPARTY_NOISE_FLOODING:
            UnitTest_MultipartyNoiseFlooding(test, test.buildTestName());
            break;
        case FLOODING_VARIANCE:
            UnitTest_FloodingVariance(test, test.buildTestName());
            break;
        case MULTIPARTY_FLOODING_VARIANCE:
            UnitTest_MultipartyFloodingVariance(test, test.buildTestName());
            break;
        case ESTIMATION_WITH_RESCALE:
            UnitTest_EstimationWithRescale(test, test.buildTestName());
            break;
        case PKE_ONLY_DECRYPT:
            UnitTest_PKEOnlyDecrypt(test, test.buildTestName());
            break;
        case MULTIPARTY_ONLY_DECRYPT:
            UnitTest_MultipartyOnlyDecrypt(test, test.buildTestName());
            break;
        case TOO_FEW_LIMBS:
            UnitTest_TooFewLimbs(test, test.buildTestName());
            break;
        case SCHEME_DECRYPT_RESCALE:
            UnitTest_SchemeDecryptRescale(test, test.buildTestName());
            break;
        default:
            break;
    }
}

INSTANTIATE_TEST_SUITE_P(UnitTests, UTCKKSRNS_NOISE_FLOODING, ::testing::ValuesIn(testCases), testName);

//===========================================================================================================
static CCParams<CryptoContextCKKSRNS> FloodingParameters(ExecutionMode executionMode, double noiseEstimate) {
    CCParams<CryptoContextCKKSRNS> parameters;
    parameters.SetSecurityLevel(HEStd_NotSet);
    parameters.SetRingDim(RDIM);
    parameters.SetMultiplicativeDepth(1);
    parameters.SetScalingTechnique(FIXEDAUTO);
    parameters.SetDecryptionNoiseMode(NOISE_FLOODING_DECRYPT);
    parameters.SetExecutionMode(executionMode);
    parameters.SetNoiseEstimate(noiseEstimate);
    return parameters;
}

template <typename Action>
static void ExpectError(const Action& action, const std::string& text) {
    try {
        action();
        ADD_FAILURE() << "no exception; expected: " << text;
    } catch (const OpenFHEException& e) {
        EXPECT_NE(std::string(e.what()).find(text), std::string::npos) << "unexpected exception: " << e.what();
    }
}

static void ExpectGenerationError(const CCParams<CryptoContextCKKSRNS>& parameters, const std::string& text) {
    const auto generate = [&]() {
        GenCryptoContext(parameters);
    };
    ExpectError(generate, text);
}

// decryption shares of numParties key holders for a ciphertext whose slots all hold 0.25
static std::vector<Ciphertext<DCRTPoly>> DecryptionShares(const CryptoContext<DCRTPoly>& cc, uint32_t numParties,
                                                          size_t slots) {
    std::vector<KeyPair<DCRTPoly>> keyPairs{cc->KeyGen()};
    for (uint32_t i = 1; i < numParties; ++i)
        keyPairs.push_back(cc->MultipartyKeyGen(keyPairs.back().publicKey));
    auto ciphertext =
            cc->Encrypt(keyPairs.back().publicKey, cc->MakeCKKSPackedPlaintext(std::vector<double>(slots, 0.25)));
    std::vector<Ciphertext<DCRTPoly>> shares{cc->MultipartyDecryptLead({ciphertext}, keyPairs[0].secretKey)[0]};
    for (uint32_t i = 1; i < numParties; ++i)
        shares.push_back(cc->MultipartyDecryptMain({ciphertext}, keyPairs[i].secretKey)[0]);
    return shares;
}

// standard deviation of the error of the slots, all of which hold 0.25
static double SlotError(const Plaintext& result, size_t slots) {
    result->SetLength(slots);
    double sumSq = 0;
    for (double value : result->GetRealPackedValue())
        sumSq += (value - 0.25) * (value - 0.25);
    return std::sqrt(sumSq / slots);
}

// statisticalSecurity and numAdversarialQueries size the flooding noise of NOISE_FLOODING_DECRYPT
TEST(UTCKKSRNS_NOISE_FLOODING_PARAMS, StatisticalSecurityAndQueries) {
    const double noiseEstimate = 10;
    for (uint32_t statisticalSecurity : {30, 40}) {
        for (uint32_t numAdversarialQueries : {1, 1000}) {
            SCOPED_TRACE(::testing::Message() << "statisticalSecurity " << statisticalSecurity
                                              << ", numAdversarialQueries " << numAdversarialQueries);
            auto parameters = FloodingParameters(EXEC_EVALUATION, noiseEstimate);
            parameters.SetStatisticalSecurity(statisticalSecurity);
            parameters.SetNumAdversarialQueries(numAdversarialQueries);
            auto cc = GenCryptoContext(parameters);
            const auto cryptoParams = std::dynamic_pointer_cast<CryptoParametersRNS>(cc->GetCryptoParameters());
            EXPECT_NEAR(std::log2(cryptoParams->GetFloodingDistributionParameter()),
                        statisticalSecurity / 2.0 + 0.5 * std::log2(12.0 * numAdversarialQueries) + noiseEstimate,
                        1e-9);

            parameters.SetExecutionMode(EXEC_NOISE_ESTIMATION);
            EXPECT_NO_THROW(GenCryptoContext(parameters));
        }
    }

    auto parameters = FloodingParameters(EXEC_EVALUATION, noiseEstimate);
    parameters.SetNumAdversarialQueries(0);
    ExpectGenerationError(parameters, "numAdversarialQueries should be > 0");

    // both parameters are unused outside the NOISE_FLOODING_DECRYPT mode
    for (bool setStatisticalSecurity : {true, false}) {
        CCParams<CryptoContextCKKSRNS> fixedNoise;
        fixedNoise.SetSecurityLevel(HEStd_NotSet);
        fixedNoise.SetRingDim(RDIM);
        if (setStatisticalSecurity)
            fixedNoise.SetStatisticalSecurity(40);
        else
            fixedNoise.SetNumAdversarialQueries(1000);
        ExpectGenerationError(fixedNoise, "is allowed for decryptionNoiseMode == NOISE_FLOODING_DECRYPT only");
    }
    CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
}

// decoding rejects a result whose estimated precision is below 3 bits, in every decryption noise mode
TEST(UTCKKSRNS_NOISE_FLOODING_PARAMS, DecodePrecisionCheck) {
    const uint32_t ringDim = 1 << 14;
    const uint32_t slots = ringDim / 2;
    // outside of NOISE_FLOODING_DECRYPT every decryption share carries noise of standard deviation 2^20, which
    // leaves scalingModSize - 27.5 bits for 2 shares and 8192 slots
    for (uint32_t scalingModSize : {30, 35}) {
        SCOPED_TRACE(::testing::Message() << "scalingModSize " << scalingModSize);
        CCParams<CryptoContextCKKSRNS> parameters;
        parameters.SetSecurityLevel(HEStd_NotSet);
        parameters.SetRingDim(ringDim);
        parameters.SetMultiplicativeDepth(1);
        parameters.SetScalingTechnique(FIXEDAUTO);
        parameters.SetScalingModSize(scalingModSize);
        auto cc = GenCryptoContext(parameters);
        cc->Enable(PKE);
        cc->Enable(KEYSWITCH);
        cc->Enable(LEVELEDSHE);
        cc->Enable(MULTIPARTY);
        const auto shares = DecryptionShares(cc, 2, slots);
        Plaintext result;
        if (scalingModSize == 35) {
            cc->MultipartyDecryptFusion(shares, &result);
            const double error = SlotError(result, slots);
            EXPECT_LT(error, std::pow(2.0, -7.0));
            EXPECT_GT(error, std::pow(2.0, -8.0));
        } else {
            const auto fuse = [&]() {
                cc->MultipartyDecryptFusion(shares, &result);
            };
            ExpectError(fuse, "the approximation error is too high");
        }
        CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
    }
}

#if NATIVEINT == 64
static std::vector<NativeInteger> Moduli(const CryptoContext<DCRTPoly>& cc) {
    std::vector<NativeInteger> moduli;
    for (const auto& params : cc->GetCryptoParameters()->GetElementParams()->GetParams())
        moduli.push_back(params->GetModulus());
    return moduli;
}

// the EXEC_EVALUATION context keeps the requested modulus sizes, as the EXEC_NOISE_ESTIMATION context does
TEST(UTCKKSRNS_NOISE_FLOODING_PARAMS, RequestedModulusSizes) {
    struct Sizes {
        ScalingTechnique scalTech;
        uint32_t scalingModSize;
        uint32_t firstModSize;
    };
    for (const auto& sizes : std::vector<Sizes>{{FIXEDAUTO, 45, 50}, {COMPOSITESCALINGAUTO, 90, 96}}) {
        SCOPED_TRACE(::testing::Message() << sizes.scalTech);
        CCParams<CryptoContextCKKSRNS> parameters;
        parameters.SetMultiplicativeDepth(1);
        parameters.SetScalingTechnique(sizes.scalTech);
        parameters.SetScalingModSize(sizes.scalingModSize);
        parameters.SetFirstModSize(sizes.firstModSize);
        parameters.SetDecryptionNoiseMode(NOISE_FLOODING_DECRYPT);
        parameters.SetExecutionMode(EXEC_NOISE_ESTIMATION);
        auto cc = GenCryptoContext(parameters);
        const uint32_t ringDim = cc->GetRingDimension();
        const std::vector<NativeInteger> moduli = Moduli(cc);
        CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();

        parameters.SetExecutionMode(EXEC_EVALUATION);
        parameters.SetNoiseEstimate(10);
        cc = GenCryptoContext(parameters);
        EXPECT_EQ(cc->GetRingDimension(), ringDim);
        EXPECT_EQ(Moduli(cc), moduli);
        if (sizes.scalTech == FIXEDAUTO) {
            ASSERT_EQ(moduli.size(), 2u);
            EXPECT_EQ(std::round(std::log2(moduli[0].ConvertToDouble())), sizes.firstModSize);
            EXPECT_EQ(std::round(std::log2(moduli[1].ConvertToDouble())), sizes.scalingModSize);
        }
        CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
    }

    // a 50-bit scaling factor under a 60-bit first modulus leaves room for values above 1
    auto parameters = FloodingParameters(EXEC_EVALUATION, 10);
    parameters.SetScalingModSize(50);
    parameters.SetFirstModSize(60);
    auto cc = GenCryptoContext(parameters);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);
    auto keyPair = cc->KeyGen();
    cc->EvalMultKeyGen(keyPair.secretKey);
    auto ciphertext = cc->Encrypt(keyPair.publicKey,
                                  cc->MakeCKKSPackedPlaintext(std::vector<double>(cc->GetRingDimension() / 2, 1.5)));
    Plaintext result;
    cc->Decrypt(keyPair.secretKey, cc->EvalMult(ciphertext, ciphertext), &result);
    result->SetLength(1);
    EXPECT_NEAR(result->GetRealPackedValue()[0], 2.25, 0.0001);
    CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
}

// composite scaling provides a scaling modulus above 60 bits
TEST(UTCKKSRNS_NOISE_FLOODING_PARAMS, CompositeScalingModulus) {
    auto parameters = FloodingParameters(EXEC_EVALUATION, 10);
    parameters.SetScalingTechnique(COMPOSITESCALINGAUTO);
    parameters.SetScalingModSize(90);
    parameters.SetFirstModSize(96);
    auto cc = GenCryptoContext(parameters);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);
    auto keyPair = cc->KeyGen();
    cc->EvalMultKeyGen(keyPair.secretKey);
    auto ciphertext = cc->Encrypt(keyPair.publicKey,
                                  cc->MakeCKKSPackedPlaintext(std::vector<double>(cc->GetRingDimension() / 2, 3.0)));
    Plaintext result;
    cc->Decrypt(keyPair.secretKey, cc->EvalMult(ciphertext, ciphertext), &result);
    result->SetLength(1);
    EXPECT_NEAR(result->GetRealPackedValue()[0], 9, 1e-8);

    // the largest standard deviation of the flooding noise is 2^59
    parameters.SetNoiseEstimate(45);
    ExpectGenerationError(parameters, "exceeds 2^59");
    CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
}

constexpr char PRECISION_ERROR[] = "Precision of less than 3 bits is not supported";

// noise estimate that leaves 3 bits of precision with the flooding noise of the default statistical security
static double PrecisionLimit(uint32_t slots, uint32_t numShares = 1) {
    const double logstd = 15 + 0.5 * std::log2(12.0);
    return SMODSIZE - logstd - 0.5 * std::log2(2.0 * slots * numShares) - 3;
}

static CCParams<CryptoContextCKKSRNS> PrecisionParameters(uint32_t ringDim, double noiseEstimate) {
    auto parameters = FloodingParameters(EXEC_EVALUATION, noiseEstimate);
    parameters.SetRingDim(ringDim);
    parameters.SetScalingModSize(SMODSIZE);
    parameters.SetFirstModSize(FMODSIZE);
    return parameters;
}

// the precision check includes the factor sqrt(2 * slots) by which decoding scales the flooding noise
TEST(UTCKKSRNS_NOISE_FLOODING_PARAMS, PrecisionCheck) {
    const uint32_t ringDim = 1 << 14;
    const uint32_t slots = ringDim / 2;
    const double limit = PrecisionLimit(slots);

    auto parameters = PrecisionParameters(ringDim, limit + 0.5);
    ExpectGenerationError(parameters, PRECISION_ERROR);

    parameters.SetNoiseEstimate(limit - 0.5);
    parameters.SetRingDim(4 * ringDim);
    ExpectGenerationError(parameters, PRECISION_ERROR);

    parameters.SetRingDim(ringDim);
    auto cc = GenCryptoContext(parameters);
    cc->Enable(PKE);
    auto keyPair = cc->KeyGen();
    auto ciphertext = cc->Encrypt(keyPair.publicKey, cc->MakeCKKSPackedPlaintext(std::vector<double>(slots, 0.25)));
    Plaintext result;
    cc->Decrypt(keyPair.secretKey, ciphertext, &result);
    // 3.5 bits of precision
    const double error = SlotError(result, slots);
    EXPECT_LT(error, std::pow(2.0, -3.0));
    EXPECT_GT(error, std::pow(2.0, -4.0));
    CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
}

// context generation checks the precision for the batch size, and decryption for the slots of the ciphertext
TEST(UTCKKSRNS_NOISE_FLOODING_PARAMS, PrecisionCheckSlots) {
    const uint32_t ringDim = 1 << 14;
    const uint32_t slots = ringDim / 2;
    const uint32_t batchSize = 1 << 10;

    auto parameters = PrecisionParameters(ringDim, PrecisionLimit(batchSize) + 0.5);
    parameters.SetBatchSize(batchSize);
    ExpectGenerationError(parameters, PRECISION_ERROR);

    parameters.SetNoiseEstimate(PrecisionLimit(slots) + 0.5);
    auto cc = GenCryptoContext(parameters);
    cc->Enable(PKE);
    auto keyPair = cc->KeyGen();
    auto ciphertext = cc->Encrypt(keyPair.publicKey, cc->MakeCKKSPackedPlaintext(std::vector<double>(batchSize, 0.25)));
    Plaintext result;
    cc->Decrypt(keyPair.secretKey, ciphertext, &result);
    // 4 bits of precision
    const double error = SlotError(result, batchSize);
    EXPECT_LT(error, std::pow(2.0, -3.5));
    EXPECT_GT(error, std::pow(2.0, -4.5));

    // a plaintext with more slots than the batch size
    ciphertext = cc->Encrypt(keyPair.publicKey,
                             cc->MakeCKKSPackedPlaintext(std::vector<double>(slots, 0.25), 1, 0, nullptr, slots));
    const auto decrypt = [&]() {
        cc->Decrypt(keyPair.secretKey, ciphertext, &result);
    };
    ExpectError(decrypt, PRECISION_ERROR);
    CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
}

// threshold decryption adds the flooding noise to every decryption share
TEST(UTCKKSRNS_NOISE_FLOODING_PARAMS, PrecisionCheckShares) {
    const uint32_t ringDim = 1 << 14;
    const uint32_t slots = ringDim / 2;

    auto cc = GenCryptoContext(PrecisionParameters(ringDim, PrecisionLimit(slots) - 0.75));
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);
    cc->Enable(MULTIPARTY);
    for (uint32_t numParties : {2, 4}) {
        SCOPED_TRACE(::testing::Message() << numParties << " parties");
        const auto shares = DecryptionShares(cc, numParties, slots);
        Plaintext result;
        if (numParties == 2) {
            cc->MultipartyDecryptFusion(shares, &result);
            // 3.25 bits of precision
            const double error = SlotError(result, slots);
            EXPECT_LT(error, std::pow(2.0, -3.0));
            EXPECT_GT(error, std::pow(2.0, -3.5));
        } else {
            const auto fuse = [&]() {
                cc->MultipartyDecryptFusion(shares, &result);
            };
            ExpectError(fuse, PRECISION_ERROR);
        }
    }
    CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
}
#endif

#if NATIVEINT == 128
// the EXEC_EVALUATION context derives its scaling modulus size from the ring dimension
TEST(UTCKKSRNS_NOISE_FLOODING_PARAMS, RingDimensionRequired) {
    auto parameters = FloodingParameters(EXEC_NOISE_ESTIMATION, 10);
    parameters.SetSecurityLevel(HEStd_128_classic);
    parameters.SetRingDim(0);
    EXPECT_NO_THROW(GenCryptoContext(parameters));

    parameters.SetExecutionMode(EXEC_EVALUATION);
    ExpectGenerationError(parameters, "ringDim must be set");

    parameters.SetRingDim(1 << 14);
    EXPECT_NO_THROW(GenCryptoContext(parameters));

    parameters.SetDesiredPrecision(80);
    ExpectGenerationError(parameters, "The scalingModSize derived for NOISE_FLOODING_DECRYPT");

    parameters.SetDesiredPrecision(25);
    parameters.SetNoiseEstimate(45);
    ExpectGenerationError(parameters, "exceeds 2^59");
    CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
}
#endif
