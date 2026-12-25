//==================================================================================
// BSD 2-Clause License
//
// Copyright (c) 2014-2023, NJIT, Duality Technologies Inc. and other contributors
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
  This code provides basic structure for distribution generators. This should be inherited by
  all other distribution generators
 */

#ifndef SRC_CORE_INCLUDE_MATH_DISTRIBUTIONGENERATOR_H_
#define SRC_CORE_INCLUDE_MATH_DISTRIBUTIONGENERATOR_H_

#include <algorithm>
#include <cstdint>
#include <limits>
#include <memory>
#include <string>

#include "config_core.h"
#include "utils/prng/prng.h"

namespace lbcrypto {

/**
 * @brief PseudoRandomNumberGenerator provides the PRNG capability to all random distribution generators in OpenFHE.
 * The security of Ring Learning With Errors (used for all crypto capabilities in OpenFHE) depends on
 * the randomness of uniform, ternary, and Gaussian distributions, which derive their randomness from the PRNG.
 */

class PseudoRandomNumberGenerator {
  public:
    /**
     * @brief InitPRNGEngine() initializes the PRNG generator
     * @param libPath a string with the absolute path to an external PRNG library ("/path/to/libprng.so").
     *        If the string is empty, then the default (OpenFHE's built-in PRNG) library will be used.
     * @note this function should be called at the beginning of main() if an external library to be used and
     *       prints a trace in this case. There is no trace for the built-in PRNG
     */
    static void InitPRNGEngine(const std::string& libPath = std::string());

    /**
     * @brief Returns a reference to the PRNG engine
     *
     * @return the PRNG engine used by the distribution generators (created on first use)
     */
    static PRNG& GetPRNG();

    /**
     * @brief Draws one PRNG word and builds a single-precision uniform value in [0, 1) from it, as
     * std::uniform_real_distribution<float> builds it in libstdc++.
     *
     * @param g the pseudorandom generator to draw from.
     * @return the uniform value.
     */
    static float UniformFloat(PRNG& g) {
        return std::min(static_cast<float>(g()) * 0x1p-32f, LARGEST_FLOAT_BELOW_ONE);
    }

    /**
     * @brief Builds a double-precision uniform value in [0, 1) from two PRNG words, as
     * std::uniform_real_distribution<double> builds it in libstdc++.
     *
     * @param w0 the first PRNG word (the low 32 bits).
     * @param w1 the second PRNG word (the high 32 bits).
     * @return the uniform value.
     */
    static double UniformDouble(uint32_t w0, uint32_t w1) {
        return std::min((static_cast<double>(w1) * 0x1p32 + static_cast<double>(w0)) * 0x1p-64,
                        LARGEST_DOUBLE_BELOW_ONE);
    }

    /**
     * @brief Draws two PRNG words and builds a double-precision uniform value in [0, 1) from them; the first word
     * drawn supplies the low 32 bits.
     *
     * @param g the pseudorandom generator to draw from.
     * @return the uniform value.
     */
    static double UniformDouble(PRNG& g) {
        const uint32_t w0{g()};
        const uint32_t w1{g()};
        return UniformDouble(w0, w1);
    }

  private:
    static_assert(PRNG::min() == 0 && PRNG::max() == std::numeric_limits<uint32_t>::max(),
                  "PRNG words must be uniform over all 32-bit values");

    static constexpr float LARGEST_FLOAT_BELOW_ONE{1.0f - std::numeric_limits<float>::epsilon() / 2};
    static constexpr double LARGEST_DOUBLE_BELOW_ONE{1.0 - std::numeric_limits<double>::epsilon() / 2};

    using GenPRNGEngineFuncPtr = PRNG* (*)();

#if defined(WITH_OPENMP)
    // shared pointer to a thread-specific PRNG engine
    static std::shared_ptr<PRNG> m_prng;
    #if !defined(FIXED_SEED)
        // avoid contention on m_prng: local copies of m_prng are created for each thread
        #pragma omp threadprivate(m_prng)
    #endif
#endif
    // pointer to the function generating PRNG
    static inline GenPRNGEngineFuncPtr m_genPRNGEngine{nullptr};
};

}  // namespace lbcrypto

#endif  // SRC_CORE_INCLUDE_MATH_DISTRIBUTIONGENERATOR_H_
