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
  BLAKE2Xb with the output blocks computed in parallel. This header is internal to the library and is not installed.
 */

#ifndef SRC_CORE_LIB_UTILS_PRNG_BLAKE2XB_SIMD_H_
#define SRC_CORE_LIB_UTILS_PRNG_BLAKE2XB_SIMD_H_

#include <array>
#include <cstddef>
#include <cstdint>

namespace default_prng {

/**
 * @brief Implementations of keyed blake2xb(). All of them compute the same output for the same arguments.
 */
enum class Blake2xbImpl {
    REFERENCE,  ///< the BLAKE2 reference package, one output block at a time
    AVX2,       ///< four output blocks at a time
    AVX512,     ///< eight output blocks at a time
};

/**
 * @brief Tells whether an implementation can be used
 * @param impl the implementation
 * @return true if the implementation was compiled in and the processor supports its instructions
 */
bool Blake2xbSupported(Blake2xbImpl impl);

/**
 * @brief The implementation Blake2xbSimd() uses when none is given: the supported one with the most output blocks
 *        at a time. AVX512 is only chosen on processors that also have AVX-512 VBMI2, because on earlier ones
 *        512-bit instructions lower the clock frequency of the core.
 * @return the implementation
 */
Blake2xbImpl Blake2xbPreferred();

/**
 * @brief A blake2xb() key prepared for hashes of one output length: the chaining value of the hash after its key
 *        block. It gives the same access to these hashes as the key.
 */
using Blake2xbKey = std::array<uint64_t, 8>;

/**
 * @brief Prepares a key
 * @param prepared receives the prepared key
 * @param outlen number of output bytes of the hashes computed with it, from 1 to 2^32 - 1
 * @param key the key
 * @param keylen length of the key in bytes, from 1 to BLAKE2B_KEYBYTES
 * @return 0 on success and -1 if the arguments are not valid
 */
int Blake2xbKeySetup(Blake2xbKey& prepared, size_t outlen, const void* key, size_t keylen);

/**
 * @brief blake2xb() with a prepared key, computed by the given implementation
 * @param impl the implementation
 * @param out buffer receiving the output
 * @param outlen number of output bytes
 * @param in input message
 * @param inlen length of the input message in bytes, at least 1
 * @param key the key, prepared by Blake2xbKeySetup() for outlen
 * @return 0 on success and -1 if the arguments are not valid or the implementation is not supported
 */
int Blake2xbSimd(Blake2xbImpl impl, void* out, size_t outlen, const void* in, size_t inlen, const Blake2xbKey& key);

/**
 * @brief blake2xb() with a prepared key, computed by the implementation Blake2xbPreferred() returns
 */
int Blake2xbSimd(void* out, size_t outlen, const void* in, size_t inlen, const Blake2xbKey& key);

}  // namespace default_prng

#endif  // SRC_CORE_LIB_UTILS_PRNG_BLAKE2XB_SIMD_H_
