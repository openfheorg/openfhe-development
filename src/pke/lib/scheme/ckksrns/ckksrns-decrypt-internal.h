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

/*
 * Helpers shared by the CKKS decryption code paths. This header is internal to the library and is not installed.
 */

#ifndef SRC_PKE_LIB_SCHEME_CKKSRNS_CKKSRNS_DECRYPT_INTERNAL_H_
#define SRC_PKE_LIB_SCHEME_CKKSRNS_CKKSRNS_DECRYPT_INTERNAL_H_

#include <cstdint>

#include "ciphertext.h"
#include "lattice/lat-hal.h"

namespace lbcrypto {

class CryptoParametersCKKSRNS;

namespace detail {

/*
 * Decryption noise (the flooding noise of NOISE_FLOODING_DECRYPT and the smudging noise of threshold decryption)
 * is calibrated for a result decoded by dividing by a single scaling factor. A CKKS ciphertext with pending
 * rescales (noise scaling degree > 1) is decoded by dividing by a power of the scaling factor, which would suppress
 * that noise. Decryption therefore computes c0 + c1 * s at the towers of the ciphertext, rescales this one
 * polynomial to noise scaling degree 1 and only then adds the noise. Rescaling the decryption result rounds each
 * coefficient once, so unlike rescaling the ciphertext first it adds no rounding error multiplied by the secret key.
 */

/**
 * Number of towers a decryption result has to drop to reach noise scaling degree 1: (degree - 1) *
 * compositeDegree for a CKKS ciphertext with noise scaling degree > 1, and 0 for any other ciphertext.
 *
 * @param ciphertext the ciphertext to be decrypted.
 * @return the number of towers to drop.
 * @throws OpenFHEException if the ciphertext does not have more towers than it has to drop.
 */
uint32_t PendingRescaleTowersCKKSRNS(ConstCiphertext<DCRTPoly>& ciphertext);

/**
 * PendingRescaleTowersCKKSRNS when the context of the ciphertext uses NOISE_FLOODING_DECRYPT, and 0 otherwise.
 * Single-party decryption adds noise only in that mode, so it rescales only then, in both EXEC_NOISE_ESTIMATION and
 * EXEC_EVALUATION; the estimate is thus taken for the same rescaled result that is flooded.
 *
 * @param ciphertext the ciphertext to be decrypted.
 * @return the number of towers to drop.
 * @throws OpenFHEException if the ciphertext does not have more towers than it has to drop.
 */
uint32_t FloodingRescaleTowersCKKSRNS(ConstCiphertext<DCRTPoly>& ciphertext);

/**
 * Rescales a decryption result (or a decryption share) in place by dropping its last towers one at a time, each
 * step computing round(b / q_l). A result in COEFFICIENT format is rescaled without any NTT and stays in that
 * format; a result in EVALUATION format stays in EVALUATION format.
 *
 * @param b the decryption result, with the towers of the decrypted ciphertext.
 * @param cryptoParams the CKKS crypto parameters.
 * @param levels the number of towers to drop.
 */
void RescaleDecryptionInPlaceCKKSRNS(DCRTPoly& b, const CryptoParametersCKKSRNS& cryptoParams, uint32_t levels);

/**
 * A ciphertext with the metadata (level, scaling factor, noise scaling degree, slots) of the decrypted ciphertext
 * after levels towers are dropped and with the given element, which must have the towers left after the rescale.
 * A threshold decryption share passes the rescaled share; single-party decryption, which only needs the metadata to
 * decode, passes a placeholder without coefficients.
 *
 * @param ciphertext the decrypted ciphertext.
 * @param levels the number of towers dropped.
 * @param element the element of the result, with the towers left after the rescale.
 * @return the ciphertext with the updated metadata.
 */
Ciphertext<DCRTPoly> RescaledDecryptionCKKSRNS(ConstCiphertext<DCRTPoly>& ciphertext, uint32_t levels,
                                               DCRTPoly element);

}  // namespace detail
}  // namespace lbcrypto

#endif  // SRC_PKE_LIB_SCHEME_CKKSRNS_CKKSRNS_DECRYPT_INTERNAL_H_
