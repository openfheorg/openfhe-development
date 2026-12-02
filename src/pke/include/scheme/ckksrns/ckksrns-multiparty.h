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

#ifndef SRC_PKE_INCLUDE_SCHEME_CKKSRNS_CKKSRNS_MULTIPARTY_H_
#define SRC_PKE_INCLUDE_SCHEME_CKKSRNS_CKKSRNS_MULTIPARTY_H_

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "ckksrns-cryptoparameters.h"
#include "schemerns/rns-multiparty.h"

/**
 * @namespace lbcrypto
 * The namespace of lbcrypto
 */
namespace lbcrypto {
/**
 * @brief CKKS implementation of the multiparty (threshold FHE) capability: fusion of the partial decryptions and
 * the interactive multi-party bootstrapping protocol (common random element, masked decryption shares and their
 * re-encryption, with the scale adjustments CKKS needs).
 */
class MultipartyCKKSRNS : public MultipartyRNS {
  public:
    virtual ~MultipartyCKKSRNS() = default;

    /**
     * Threshold FHE: "Partial" decryption computed by all parties except for the lead one, as in
     * MultipartyRNS::MultipartyDecryptMain(). For a ciphertext with pending rescales (noise scaling degree > 1),
     * the share is computed at the towers of the ciphertext and rescaled to noise scaling degree 1 before its
     * noise is added, in every decryption noise mode, because that noise (the flooding noise of
     * NOISE_FLOODING_DECRYPT or the fixed smudging noise otherwise) is calibrated for degree 1. This needs one more
     * tower than the rescale drops (compositeDegree towers per pending rescale for composite scaling); the partial
     * decryption then has the level, scaling factor and noise scaling degree of the rescaled share.
     *
     * @param ciphertext ciphertext that is being decrypted.
     * @param privateKey secret key share used for decryption.
     * @return the partial decryption.
     * @throws OpenFHEException if too few towers are left for the pending rescales.
     */
    Ciphertext<DCRTPoly> MultipartyDecryptMain(ConstCiphertext<DCRTPoly> ciphertext,
                                               const PrivateKey<DCRTPoly> privateKey) const override;

    /**
     * Threshold FHE: Method for decryption operation run by the lead decryption client, as in
     * MultipartyRNS::MultipartyDecryptLead(). A ciphertext with pending rescales is handled as in
     * MultipartyDecryptMain(); every party rounds its own share, which changes the sum of the shares by at most
     * half the number of parties per coefficient.
     *
     * @param ciphertext ciphertext that is being decrypted.
     * @param privateKey secret key share used for decryption.
     * @return the partial decryption.
     * @throws OpenFHEException if too few towers are left for the pending rescales.
     */
    Ciphertext<DCRTPoly> MultipartyDecryptLead(ConstCiphertext<DCRTPoly> ciphertext,
                                               const PrivateKey<DCRTPoly> privateKey) const override;

    DecryptResult MultipartyDecryptFusion(const std::vector<Ciphertext<DCRTPoly>>& ciphertextVec,
                                          Poly* plaintext) const override;

    DecryptResult MultipartyDecryptFusion(const std::vector<Ciphertext<DCRTPoly>>& ciphertextVec,
                                          NativePoly* plaintext) const override;

    Ciphertext<DCRTPoly> IntBootAdjustScale(ConstCiphertext<DCRTPoly> ciphertext) const override;

    Ciphertext<DCRTPoly> IntMPBootAdjustScale(ConstCiphertext<DCRTPoly> ciphertext) const override;

    Ciphertext<DCRTPoly> IntMPBootRandomElementGen(std::shared_ptr<CryptoParametersCKKSRNS> params,
                                                   const PublicKey<DCRTPoly> publicKey) const override;

    /**
     * Threshold FHE: generates a common random polynomial for multi-party interactive bootstrapping with the element
     * parameters (modulus chain) of the given ciphertext, and wraps it in a ciphertext with the same metadata.
     *
     * @param params CKKS crypto parameters (unused; the parameters of the ciphertext are used instead)
     * @param ciphertext the ciphertext to be bootstrapped, which sets the modulus chain of the random element
     * @return a ciphertext holding the common random polynomial as its single element
     */
    Ciphertext<DCRTPoly> IntMPBootRandomElementGen(std::shared_ptr<CryptoParametersCKKSRNS> params,
                                                   ConstCiphertext<DCRTPoly>& ciphertext) const override;

    std::vector<Ciphertext<DCRTPoly>> IntMPBootDecrypt(const PrivateKey<DCRTPoly> privateKey,
                                                       ConstCiphertext<DCRTPoly> ciphertext,
                                                       ConstCiphertext<DCRTPoly> a) const override;

    std::vector<Ciphertext<DCRTPoly>> IntMPBootAdd(
            std::vector<std::vector<Ciphertext<DCRTPoly>>>& sharesPairVec) const override;

    Ciphertext<DCRTPoly> IntMPBootEncrypt(const PublicKey<DCRTPoly> publicKey,
                                          const std::vector<Ciphertext<DCRTPoly>>& sharesPair,
                                          ConstCiphertext<DCRTPoly> a,
                                          ConstCiphertext<DCRTPoly> ciphertext) const override;

    /////////////////////////////////////
    // SERIALIZATION
    /////////////////////////////////////

    template <class Archive>
    void save(Archive& ar, std::uint32_t const version) const {}

    template <class Archive>
    void load(Archive& ar, std::uint32_t const version) {}

    std::string SerializedObjectName() const {
        return "MultipartyCKKSRNS";
    }
};

}  // namespace lbcrypto

#endif  // SRC_PKE_INCLUDE_SCHEME_CKKSRNS_CKKSRNS_MULTIPARTY_H_
