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

#ifndef SRC_PKE_INCLUDE_SCHEME_CKKSRNS_CKKSRNS_PKE_H_
#define SRC_PKE_INCLUDE_SCHEME_CKKSRNS_CKKSRNS_PKE_H_

#include <cstdint>
#include <memory>
#include <string>

#include "schemerns/rns-pke.h"

/**
 * @namespace lbcrypto
 * The namespace of lbcrypto
 */
namespace lbcrypto {

class CryptoParametersCKKSRNS;

/**
 * @brief CKKS implementation of the public key encryption capability; adds the noise flooding used by the
 * NOISE_FLOODING_DECRYPT mode to the RNS decryption.
 */
class PKECKKSRNS : public PKERNS {
    using ParmType = typename DCRTPoly::Params;
    using IntType = typename DCRTPoly::Integer;
    using DugType = typename DCRTPoly::DugType;
    using DggType = typename DCRTPoly::DggType;
    using TugType = typename DCRTPoly::TugType;

  public:
    virtual ~PKECKKSRNS() = default;

    /**
     * Method for decrypting plaintext with noise flooding. In NOISE_FLOODING_DECRYPT mode, the decryption of a
     * ciphertext with pending rescales is rescaled by PendingRescaleTowers() towers before the noise is added.
     *
     * @param ciphertext ciphertext to be decrypted.
     * @param privateKey private key used for decryption.
     * @param plaintext the plaintext output.
     * @return the decoding result.
     */
    DecryptResult Decrypt(ConstCiphertext<DCRTPoly> ciphertext, const PrivateKey<DCRTPoly> privateKey,
                          NativePoly* plaintext) const override;

    /**
     * Method for decrypting plaintext with noise flooding. In NOISE_FLOODING_DECRYPT mode, the decryption of a
     * ciphertext with pending rescales is rescaled by PendingRescaleTowers() towers before the noise is added.
     *
     * @param ciphertext ciphertext to be decrypted.
     * @param privateKey private key used for decryption.
     * @param plaintext the plaintext output.
     * @return the decoding result.
     */
    DecryptResult Decrypt(ConstCiphertext<DCRTPoly> ciphertext, const PrivateKey<DCRTPoly> privateKey,
                          Poly* plaintext) const override;

    /**
     * Number of towers that decryption drops to bring a ciphertext to noise scaling degree 1 before adding its
     * noise: (degree - 1) * compositeDegree for a CKKS ciphertext with noise scaling degree > 1, and 0 otherwise.
     *
     * @param ciphertext the ciphertext to be decrypted.
     * @return the number of towers to drop.
     * @throws OpenFHEException if the ciphertext does not have more towers than it has to drop.
     */
    static uint32_t PendingRescaleTowers(ConstCiphertext<DCRTPoly>& ciphertext);

    /**
     * Rescales a decryption result or a decryption share in place by dropping its last towers one at a time, each
     * step computing round(b / q_l). The format of b is kept.
     *
     * @param b the decryption result, with the towers of the decrypted ciphertext.
     * @param cryptoParams the CKKS crypto parameters.
     * @param levels the number of towers to drop.
     */
    static void RescaleDecryptionInPlace(DCRTPoly& b, const CryptoParametersCKKSRNS& cryptoParams, uint32_t levels);

    /**
     * A ciphertext with the towers and the decoding metadata (level, scaling factor, noise scaling degree) of the
     * result of Decrypt(). In NOISE_FLOODING_DECRYPT mode, a ciphertext with pending rescales gives a ciphertext
     * with the rescaled metadata whose element has no coefficients; any other ciphertext gives itself.
     *
     * @param ciphertext the ciphertext to be decrypted.
     * @return the ciphertext describing the decryption result.
     * @throws OpenFHEException if the ciphertext does not have more towers than it has to drop.
     */
    static std::shared_ptr<const CiphertextImpl<DCRTPoly>> DecryptionResultMetadata(
            ConstCiphertext<DCRTPoly>& ciphertext);

    /////////////////////////////////////
    // SERIALIZATION
    /////////////////////////////////////

    template <class Archive>
    void save(Archive& ar) const {
        ar(cereal::base_class<PKERNS>(this));
    }

    template <class Archive>
    void load(Archive& ar) {
        ar(cereal::base_class<PKERNS>(this));
    }

    std::string SerializedObjectName() const {
        return "PKECKKSRNS";
    }
};

}  // namespace lbcrypto

#endif  // SRC_PKE_INCLUDE_SCHEME_CKKSRNS_CKKSRNS_PKE_H_
