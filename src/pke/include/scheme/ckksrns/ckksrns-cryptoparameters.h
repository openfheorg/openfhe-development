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

#ifndef SRC_PKE_INCLUDE_SCHEME_CKKSRNS_CKKSRNS_CRYPTOPARAMETERS_H_
#define SRC_PKE_INCLUDE_SCHEME_CKKSRNS_CKKSRNS_CRYPTOPARAMETERS_H_

#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "globals.h"
#include "schemerns/rns-cryptoparameters.h"

/**
 * @namespace lbcrypto
 * The namespace of lbcrypto
 */
namespace lbcrypto {

/**
 * @brief Crypto parameters of the CKKS scheme in RNS form.
 *
 * Extends CryptoParametersRNS with the CKKS-specific parts of the CRT table precomputation: the composite degree
 * of the COMPOSITESCALING* techniques, the tables of the exact CRT basis extension used by the bootstrapping
 * modulus raise with composite scaling, and the auxiliary modulus and tables of sparse secret encapsulation
 * (SPARSE_ENCAPSULATED). The BGV/BFV-only parameters (plaintext modulus counts, PRE hops) are disabled.
 */
class CryptoParametersCKKSRNS : public CryptoParametersRNS {
    using ParmType = typename DCRTPoly::Params;
#define DISABLED_FOR_CKKSRNS_PARAMS OPENFHE_THROW("This parameter is not available for CKKSRNS.");

  public:
    CryptoParametersCKKSRNS() = default;
    CryptoParametersCKKSRNS(const CryptoParametersCKKSRNS& rhs) = default;
    CryptoParametersCKKSRNS(CryptoParametersCKKSRNS&& rhs) noexcept = default;

    /**
     * Constructor that initializes the CKKS parameters from a plaintext modulus (the scaling modulus size in bits);
     * forwards all arguments to CryptoParametersRNS.
     *
     * @param params element parameters (the DCRT modulus chain).
     * @param plaintextModulus plaintext modulus (for CKKS, the scaling modulus size in bits).
     * @param distributionParameter standard deviation of the error distribution.
     * @param assuranceMeasure assurance measure (the number of standard deviations used for noise bounds).
     * @param securityLevel security level from the homomorphic encryption standard.
     * @param digitSize the size of the digit (relinearization window) for BV key switching.
     * @param secretKeyDist secret key distribution.
     * @param maxRelinSkDeg the maximum power of the secret key for which a relinearization key is generated.
     * @param ksTech key switching technique (BV or HYBRID).
     * @param scalTech scaling (rescaling) technique.
     * @param encTech encryption technique (STANDARD; EXTENDED is BFV-specific).
     * @param multTech multiplication technique (BFV-specific; unused by CKKS).
     * @param multipartyMode security mode for multiparty (threshold) decryption.
     * @param executionMode execution mode for CKKS noise flooding (EXEC_EVALUATION or EXEC_NOISE_ESTIMATION).
     * @param decryptionNoiseMode decryption noise mode for CKKS noise flooding.
     * @param mPIntBootCiphertextCompressionLevel compression level of the ciphertexts used in multi-party
     * interactive bootstrapping (SLACK or COMPACT).
     */
    CryptoParametersCKKSRNS(std::shared_ptr<ParmType> params, const PlaintextModulus& plaintextModulus,
                            float distributionParameter, float assuranceMeasure, SecurityLevel securityLevel,
                            uint32_t digitSize, SecretKeyDist secretKeyDist, int maxRelinSkDeg = 2,
                            KeySwitchTechnique ksTech = BV, ScalingTechnique scalTech = FIXEDMANUAL,
                            EncryptionTechnique encTech = STANDARD, MultiplicationTechnique multTech = HPS,
                            MultipartyMode multipartyMode = FIXED_NOISE_MULTIPARTY,
                            ExecutionMode executionMode = EXEC_EVALUATION,
                            DecryptionNoiseMode decryptionNoiseMode = FIXED_NOISE_DECRYPT,
                            CompressionLevel mPIntBootCiphertextCompressionLevel = CompressionLevel::SLACK)
        : CryptoParametersRNS(params, plaintextModulus, distributionParameter, assuranceMeasure, securityLevel,
                              digitSize, secretKeyDist, maxRelinSkDeg, ksTech, scalTech, encTech, multTech,
                              multipartyMode, executionMode, decryptionNoiseMode, mPIntBootCiphertextCompressionLevel) {
    }

    /**
     * Constructor that initializes the CKKS parameters from explicit encoding parameters, including the
     * threshold-FHE, noise-flooding and composite scaling settings; forwards all arguments to CryptoParametersRNS.
     *
     * @param params element parameters (the DCRT modulus chain).
     * @param encodingParams encoding parameters (scaling modulus size as the plaintext modulus, batch size).
     * @param distributionParameter standard deviation of the error distribution.
     * @param assuranceMeasure assurance measure (the number of standard deviations used for noise bounds).
     * @param securityLevel security level from the homomorphic encryption standard.
     * @param digitSize the size of the digit (relinearization window) for BV key switching.
     * @param secretKeyDist secret key distribution.
     * @param maxRelinSkDeg the maximum power of the secret key for which a relinearization key is generated.
     * @param ksTech key switching technique (BV or HYBRID).
     * @param scalTech scaling (rescaling) technique.
     * @param encTech encryption technique (STANDARD; EXTENDED is BFV-specific).
     * @param multTech multiplication technique (BFV-specific; unused by CKKS).
     * @param PREMode security mode for proxy re-encryption.
     * @param multipartyMode security mode for multiparty (threshold) decryption.
     * @param executionMode execution mode for CKKS noise flooding (EXEC_EVALUATION or EXEC_NOISE_ESTIMATION).
     * @param decryptionNoiseMode decryption noise mode for CKKS noise flooding.
     * @param noiseScale multiplier applied to the fresh encryption noise (always 1 for CKKS).
     * @param statisticalSecurity statistical security parameter (in bits) for CKKS noise flooding.
     * @param numAdversarialQueries number of adversarial decryption queries assumed for CKKS noise flooding.
     * @param thresholdNumOfParties number of parties in a threshold-FHE application (bounds the joint secret key).
     * @param mPIntBootCiphertextCompressionLevel compression level of the ciphertexts used in multi-party
     * interactive bootstrapping (SLACK or COMPACT).
     * @param compositeDegree composite scaling degree d for the COMPOSITESCALING techniques (1 otherwise).
     * @param registerWordSize register word size in bits (32, 48 or 64) used to size the primes in composite
     * scaling mode.
     * @param ckksDataType CKKS data type (REAL or COMPLEX).
     */
    CryptoParametersCKKSRNS(std::shared_ptr<ParmType> params, EncodingParams encodingParams,
                            float distributionParameter, float assuranceMeasure, SecurityLevel securityLevel,
                            uint32_t digitSize, SecretKeyDist secretKeyDist, int maxRelinSkDeg = 2,
                            KeySwitchTechnique ksTech = BV, ScalingTechnique scalTech = FIXEDMANUAL,
                            EncryptionTechnique encTech = STANDARD, MultiplicationTechnique multTech = HPS,
                            ProxyReEncryptionMode PREMode = NOT_SET,
                            MultipartyMode multipartyMode = FIXED_NOISE_MULTIPARTY,
                            ExecutionMode executionMode = EXEC_EVALUATION,
                            DecryptionNoiseMode decryptionNoiseMode = FIXED_NOISE_DECRYPT,
                            PlaintextModulus noiseScale = 1, uint32_t statisticalSecurity = 30,
                            uint32_t numAdversarialQueries = 1, uint32_t thresholdNumOfParties = 1,
                            CompressionLevel mPIntBootCiphertextCompressionLevel = CompressionLevel::SLACK,
                            uint32_t compositeDegree = BASE_NUM_LEVELS_TO_DROP, uint32_t registerWordSize = NATIVEINT,
                            CKKSDataType ckksDataType = REAL)
        : CryptoParametersRNS(params, encodingParams, distributionParameter, assuranceMeasure, securityLevel, digitSize,
                              secretKeyDist, maxRelinSkDeg, ksTech, scalTech, encTech, multTech, PREMode,
                              multipartyMode, executionMode, decryptionNoiseMode, noiseScale, statisticalSecurity,
                              numAdversarialQueries, thresholdNumOfParties, mPIntBootCiphertextCompressionLevel,
                              compositeDegree, registerWordSize, ckksDataType) {}

    virtual ~CryptoParametersCKKSRNS() = default;

    /**
     * Precomputes the CRT tables of the RNS operations for the given techniques (key switching, scaling,
     * encryption and multiplication), and additionally the CKKS-specific tables of the bootstrapping modulus
     * raise with composite scaling and of sparse secret encapsulation.
     *
     * @param ksTech key switching technique
     * @param scalTech scaling (rescaling) technique
     * @param encTech encryption technique
     * @param multTech multiplication technique
     * @param numPartQ number of digits (partitions of Q) for HYBRID key switching
     * @param auxBits size in bits of the auxiliary moduli of HYBRID key switching
     * @param extraBits size in bits of the extra modulus of FLEXIBLEAUTOEXT
     */
    void PrecomputeCRTTables(KeySwitchTechnique ksTech, ScalingTechnique scalTech, EncryptionTechnique encTech,
                             MultiplicationTechnique multTech, uint32_t numPartQ, uint32_t auxBits,
                             uint32_t extraBits) override;

    /**
     * Gets the step between candidate auxiliary primes of HYBRID key switching: 2n for CKKS, so that the primes
     * are congruent to 1 modulo the cyclotomic order.
     *
     * @return the step
     */
    uint64_t FindAuxPrimeStep() const override;

    /**
     * Sets the composite degree for COMPOSITESCALINGAUTO: the smallest number of primes of at most the register
     * word size, and at most MAX_MODULUS_SIZE bits, whose product reaches the scaling modulus size (1 if the scaling
     * modulus fits in the register word). Each prime must have at least 19 bits; register word sizes above 64 bits
     * are not supported. Has no effect for the other scaling techniques.
     *
     * @param scalingModSize size of the scaling modulus in bits
     */
    void ConfigureCompositeDegree(uint32_t scalingModSize);

    /**
     * Checks the precision that the flooding noise of the NOISE_FLOODING_DECRYPT mode leaves in the decoded slots,
     * scalingModSize - log2(flooding noise) - log2(2 * slots * numShares)/2 bits. Has no effect outside of the
     * EXEC_EVALUATION mode, and in 128-bit builds, where the scaling modulus is sized from the desired precision.
     *
     * @param slots number of slots of the plaintext
     * @param numShares number of decryption shares, each of which carries the flooding noise
     * @throws OpenFHEException if less than 3 bits of precision remain
     */
    void CheckFloodingPrecision(uint32_t slots, uint32_t numShares = 1) const;

    // PlaintextModulus GetPlaintextModulus() const override {
    //     DISABLED_FOR_CKKSRNS_PARAMS;
    // }

    /**
     * Not available for CKKS (the number of additions is not tracked); always throws.
     *
     * @return never returns
     */
    uint32_t GetEvalAddCount() const override {
        DISABLED_FOR_CKKSRNS_PARAMS;
    }

    /**
     * Not available for CKKS (the number of key switchings is not tracked); always throws.
     *
     * @return never returns
     */
    uint32_t GetKeySwitchCount() const override {
        DISABLED_FOR_CKKSRNS_PARAMS;
    }

    /**
     * Not available for CKKS (the number of PRE hops is not tracked); always throws.
     *
     * @return never returns
     */
    uint32_t GetPRENumHops() const override {
        DISABLED_FOR_CKKSRNS_PARAMS;
    }

    /////////////////////////////////////
    // CKKS bootstrapping modulus raise (FHECKKSRNS::ModRaiseInPlace)
    // The depleted ciphertext (bottom basis Ql = {q_0, ..., q_{d-1}}, d = compositeDegree) is raised to the
    // raised basis Q' * R, where Q' = {q_0, ..., q_{L-1}} is the modulus chain without the extra modulus of
    // FLEXIBLEAUTOEXT and R = p_0 ... p_{m-1} is the product of the first auxiliary primes of the hybrid key
    // switching basis P, as many as needed for R to reach about 2^58 (one prime of 60 bits, two of 30 bits), so
    // that the integer normalization constant round(normalization * R) is precise enough. The normalization
    // multiplication that follows the modulus raise is rescaled by R instead of by a level of the chain, so the
    // bootstrapping consumes one level less (OverModRaise, https://cic.iacr.org/p/2/3/32); the ciphertext never
    // exceeds the modulus Q * P the keys are generated for, so the security of the keys is unaffected. For
    // SPARSE_ENCAPSULATED/HYBRID_TERNARY the switch back from the sparse secret runs over Q' * R before the
    // rescale, with a key whose constant is P' = P / R and a division by P' (see FHECKKSRNS::KeySwitchGenRaise),
    // so that its noise is attenuated by the rescale.
    // Not serialized; regenerated by PrecomputeCRTTables (including after deserialization).
    /////////////////////////////////////

    /**
     * Gets the element parameters of the raised basis Q' * R of the bootstrapping modulus raise (the limbs of
     * Q' first, then the primes of R)
     *
     * @return the precomputed parameters
     */
    const std::shared_ptr<ParmType>& GetParamsModRaise() const {
        return m_paramsModRaise;
    }

    /**
     * Gets the number m of auxiliary primes of R
     */
    uint32_t GetModRaiseNumAux() const {
        return m_modRaiseNumAux;
    }

    /**
     * Gets the tables of the rescales that drop the primes of R from the raised basis, tower by tower from the
     * last one: table k holds [p_{m-1-k}^{-1}]_q for every modulus q of Q' * p_0 ... p_{m-2-k}, as
     * DCRTPoly::DropLastElementAndScale expects it
     *
     * @return the precomputed tables
     */
    const std::vector<std::vector<NativeInteger>>& GetModRaiseAuxInvModq() const {
        return m_modRaiseAuxInvModq;
    }

    /**
     * Gets [P']_q for every modulus q of Q * P (Q first), P' = P / R being the constant of the switching key of
     * the modulus raise (see FHECKKSRNS::KeySwitchGenRaise)
     *
     * @return the precomputed table
     */
    const std::vector<NativeInteger>& GetModRaiseComplPModq() const {
        return m_modRaiseComplPModq;
    }

    /**
     * The digits of the switching key of the modulus raise (see FHECKKSRNS::KeySwitchGenRaise): consecutive
     * groups of limbs of Q' * R, given as ranges [first, last) of limb indices in the extended basis Q' * P
     * (the limbs of Q' first, then the primes of R from index L'), each group being at most 2^4 P' so that the
     * key switching noise, divided by P' and then attenuated by the normalization, stays negligible. Empty when
     * no auxiliary prime is left outside R (P' = 1): the switch back is then done after the rescale with the
     * regular key.
     */
    const std::vector<std::pair<uint32_t, uint32_t>>& GetModRaiseKSDigits() const {
        return m_modRaiseKSDigits;
    }

    /**
     * Whether the switching key of the modulus raise has a single digit (the whole of Q' * R): the switched
     * element is the exact lift of a value below q_0, so when q_0 <= 2^4 P' a single digit (the lift of the
     * bottom limb to Q' * P, with no basis extension) keeps the key switching noise negligible. Single-prime
     * chains only.
     */
    bool IsModRaiseKSSingleDigit() const {
        return m_modRaiseKSSingleDigit;
    }

    /**
     * Tables of the fast basis extension (DCRTPoly::ApproxSwitchCRTBasis) of a digit of the switching key of the
     * modulus raise to the other limbs of Q' * P: the parameters of the digit and of its complement (in the
     * order of the extended basis), [(D_j/q_i)^{-1}]_{q_i} and its precomputation, [D_j/q_i]_q (indexed [i][q])
     * and the Barrett precomputations of the complement moduli
     */
    const std::shared_ptr<ParmType>& GetModRaiseKSParamsExt() const {
        return m_modRaiseKSParamsExt;
    }
    const std::shared_ptr<ParmType>& GetModRaiseKSParamsDigit(uint32_t digit) const {
        return m_modRaiseKSParamsDigit[digit];
    }
    const std::shared_ptr<ParmType>& GetModRaiseKSParamsCompl(uint32_t digit) const {
        return m_modRaiseKSParamsCompl[digit];
    }
    const std::vector<NativeInteger>& GetModRaiseKSDigitHatInvModq(uint32_t digit) const {
        return m_modRaiseKSDigitHatInvModq[digit];
    }
    const std::vector<NativeInteger>& GetModRaiseKSDigitHatInvModqPrecon(uint32_t digit) const {
        return m_modRaiseKSDigitHatInvModqPrecon[digit];
    }
    const std::vector<std::vector<NativeInteger>>& GetModRaiseKSDigitHatModp(uint32_t digit) const {
        return m_modRaiseKSDigitHatModp[digit];
    }
    const std::vector<DoubleNativeInt>& GetModRaiseKSModpBarrettMu(uint32_t digit) const {
        return m_modRaiseKSModpBarrettMu[digit];
    }

    /**
     * Tables of the division by P' = P / R (DCRTPoly::ApproxModDown) that brings the output of the switching
     * key of the modulus raise from Q' * P to Q' * R: the parameters of P' (null when no auxiliary prime is left
     * outside R), [P'^{-1}]_q and its precomputation for q in Q' * R, [(P'/p_j)^{-1}]_{p_j} and its
     * precomputation for p_j in P', [P'/p_j]_q (indexed [j][q]) and the Barrett precomputations of the moduli q
     * of Q' * R
     */
    const std::shared_ptr<ParmType>& GetParamsModRaiseComplP() const {
        return m_paramsModRaiseComplP;
    }
    const std::vector<NativeInteger>& GetModRaiseComplPInvModq() const {
        return m_modRaiseComplPInvModq;
    }
    const std::vector<NativeInteger>& GetModRaiseComplPInvModqPrecon() const {
        return m_modRaiseComplPInvModqPrecon;
    }
    const std::vector<NativeInteger>& GetModRaiseComplPHatInvModp() const {
        return m_modRaiseComplPHatInvModp;
    }
    const std::vector<NativeInteger>& GetModRaiseComplPHatInvModpPrecon() const {
        return m_modRaiseComplPHatInvModpPrecon;
    }
    const std::vector<std::vector<NativeInteger>>& GetModRaiseComplPHatModq() const {
        return m_modRaiseComplPHatModq;
    }
    const std::vector<DoubleNativeInt>& GetModRaiseModqBarrettMu() const {
        return m_modRaiseModqBarrettMu;
    }

    /////////////////////////////////////
    // Composite scaling : bootstrapping modulus raise (ExtendCiphertext)
    // Tables for the exact CRT basis extension (DCRTPoly::ExpandCRTBasis) from the small
    // bottom basis Ql = {q_0, ..., q_{d-1}}, d = compositeDegree (the towers remaining in
    // the depleted ciphertext), to the raised basis Q' * R. ComplQl = {q_d, ..., q_{L-1}, p_0, ..., p_{m-1}}
    // denotes the complement of Ql in the raised basis (the extension moduli).
    // Only populated when compositeDegree > 1; see PrecomputeCRTTables.
    /////////////////////////////////////

    /**
     * Gets the element parameters of the extension basis ComplQl = {q_d, ..., q_{L-1}, p_0, ..., p_{m-1}}
     *
     * @return the precomputed parameters
     */
    const std::shared_ptr<ParmType>& GetParamsModRaiseComplQl() const {
        return m_paramsModRaiseComplQl;
    }

    /**
     * Gets the precomputed table of [(Ql/q_i)^{-1}]_{q_i}, q_i in Ql
     *
     * @return the precomputed table
     */
    const std::vector<NativeInteger>& GetModRaiseQlHatInvModq() const {
        return m_modRaiseQlHatInvModq;
    }

    /**
     * Gets the modular multiplication precomputations for [(Ql/q_i)^{-1}]_{q_i}, q_i in Ql
     *
     * @return the precomputed table
     */
    const std::vector<NativeInteger>& GetModRaiseQlHatInvModqPrecon() const {
        return m_modRaiseQlHatInvModqPrecon;
    }

    /**
     * Gets the precomputed table of [Ql/q_i]_{q_j}, q_i in Ql, q_j in ComplQl
     *
     * @return the precomputed table
     */
    const std::vector<std::vector<NativeInteger>>& GetModRaiseQlHatModComplq() const {
        return m_modRaiseQlHatModComplq;
    }

    /**
     * Gets the precomputed table of [a*Ql]_{q_j}, 0 <= a <= d, q_j in ComplQl (the overflow
     * correction used in the exact CRT reconstruction)
     *
     * @return the precomputed table
     */
    const std::vector<std::vector<NativeInteger>>& GetModRaiseAlphaQlModComplq() const {
        return m_modRaiseAlphaQlModComplq;
    }

    /**
     * Gets the Barrett modulo reduction precomputations for q_j in ComplQl
     *
     * @return the precomputed table
     */
    const std::vector<DoubleNativeInt>& GetModRaiseModComplqBarrettMu() const {
        return m_modRaiseModComplqBarrettMu;
    }

    /**
     * Gets the precomputed table of 1./q_i for q_i in Ql
     *
     * @return the precomputed table
     */
    const std::vector<double>& GetModRaiseqInv() const {
        return m_modRaiseqInv;
    }

    /////////////////////////////////////
    // Sparse secret encapsulation (SPARSE_ENCAPSULATED): switching between the dense and
    // sparse secrets at the bootstrapping modulus raise (FHECKKSRNS::KeySwitchGenSparse /
    // KeySwitchSparse). The GHS-style switching key is generated over Ql*P', where
    // Ql = {q_0, ..., q_{d-1}} (d = compositeDegree) is the basis of the bottom level and
    // P' = p'_0*...*p'_{k-1} is an auxiliary modulus generated here, during parameter generation:
    // two 33-bit primes without composite scaling; with it, ~66 bits when the bottom modulus has at
    // most 60 bits and ~127 bits for a larger one (at most 121 bits), split into primes that fit the
    // register word size. Making P' exceed the bottom modulus by ~6 bits makes
    // the key switching noise floor(Ql*e/P') comparable to the modulus switching noise.
    /////////////////////////////////////

    /**
     * Gets the element parameters of the sparse encapsulation auxiliary basis P' = {p'_0, ..., p'_{k-1}}
     *
     * @return the precomputed parameters
     */
    const std::shared_ptr<ParmType>& GetSparseKSParamsP() const {
        return m_sparseKSParamsP;
    }

    /**
     * Gets the element parameters of the extended basis {q_0, ..., q_{d-1}, p'_0, ..., p'_{k-1}}
     *
     * @return the precomputed parameters
     */
    const std::shared_ptr<ParmType>& GetSparseKSParamsQP() const {
        return m_sparseKSParamsQP;
    }

    /**
     * Gets the element parameters of the bottom basis Ql = {q_0, ..., q_{d-1}}
     *
     * @return the precomputed parameters
     */
    const std::shared_ptr<ParmType>& GetSparseKSParamsQ() const {
        return m_sparseKSParamsQ;
    }

    /**
     * Gets [P']_{q_i} for q_i in Ql
     *
     * @return the precomputed table
     */
    const std::vector<NativeInteger>& GetSparseKSPModq() const {
        return m_sparseKSPModq;
    }

    /**
     * Gets [P'^{-1}]_{q_i} for q_i in Ql
     *
     * @return the precomputed table
     */
    const std::vector<NativeInteger>& GetSparseKSPInvModq() const {
        return m_sparseKSPInvModq;
    }

    /**
     * Gets [(P'/p'_j)^{-1}]_{p'_j}
     *
     * @return the precomputed table
     */
    const std::vector<NativeInteger>& GetSparseKSPHatInvModp() const {
        return m_sparseKSPHatInvModp;
    }

    /**
     * Gets the modular multiplication precomputations for [(P'/p'_j)^{-1}]_{p'_j}
     *
     * @return the precomputed table
     */
    const std::vector<NativeInteger>& GetSparseKSPHatInvModpPrecon() const {
        return m_sparseKSPHatInvModpPrecon;
    }

    /**
     * Gets [P'/p'_j]_{q_i}, indexed as [q_i][p'_j]
     *
     * @return the precomputed table
     */
    const std::vector<std::vector<NativeInteger>>& GetSparseKSPHatModq() const {
        return m_sparseKSPHatModq;
    }

    /**
     * Gets the overflow correction [a*P']_{q_i}, 0 <= a <= k, indexed as [a][q_i]
     *
     * @return the precomputed table
     */
    const std::vector<std::vector<NativeInteger>>& GetSparseKSAlphaPModq() const {
        return m_sparseKSAlphaPModq;
    }

    /**
     * Gets the Barrett modulo reduction precomputations for q_i in Ql
     *
     * @return the precomputed table
     */
    const std::vector<DoubleNativeInt>& GetSparseKSModqBarrettMu() const {
        return m_sparseKSModqBarrettMu;
    }

    /**
     * Gets 1./p'_j
     *
     * @return the precomputed table
     */
    const std::vector<double>& GetSparseKSpInv() const {
        return m_sparseKSpInv;
    }

    /**
     * Gets [Ql/q_i]_{p'_j}, indexed as [p'_j][q_i]
     *
     * @return the precomputed table
     */
    const std::vector<std::vector<NativeInteger>>& GetSparseKSQlHatModp() const {
        return m_sparseKSQlHatModp;
    }

    /**
     * Gets the overflow correction [a*Ql]_{p'_j}, 0 <= a <= d, indexed as [a][p'_j]
     *
     * @return the precomputed table
     */
    const std::vector<std::vector<NativeInteger>>& GetSparseKSAlphaQlModp() const {
        return m_sparseKSAlphaQlModp;
    }

    /**
     * Gets the Barrett modulo reduction precomputations for p'_j
     *
     * @return the precomputed table
     */
    const std::vector<DoubleNativeInt>& GetSparseKSModpBarrettMu() const {
        return m_sparseKSModpBarrettMu;
    }

    /**
     * Gets the Hamming weight of the sparse secret used for sparse encapsulation: 32 for a first (bottom) modulus
     * of at most 60 bits, and 64 for larger first moduli; see SparseKSHammingWeight
     *
     * @return the Hamming weight
     */
    uint32_t GetSparseKSHammingWeight() const {
        return m_sparseKSHammingWeight;
    }

    /**
     * Hamming weight of the sparse secret used for sparse encapsulation, fully determined by the size of the first
     * (bottom) modulus in bits: 32 for a first modulus of at most 60 bits, and 64 for larger first moduli (in the
     * 64-bit build these require composite scaling). The denser secret selects the K = 28 approximations of
     * SPARSE_TERNARY in bootstrapping (K = 16 otherwise). Static so that the bootstrapping depth estimates can
     * apply the same rule before a cryptocontext exists.
     *
     * @param firstModSize size of the first modulus in bits
     * @return the Hamming weight (32 or 64)
     */
    static uint32_t SparseKSHammingWeight(uint32_t firstModSize) {
        return (firstModSize > 60) ? 64 : 32;
    }

    /////////////////////////////////////
    // SERIALIZATION
    /////////////////////////////////////

    template <class Archive>
    void save(Archive& ar, std::uint32_t const version) const {
        ar(cereal::base_class<CryptoParametersRNS>(this));
    }

    template <class Archive>
    void load(Archive& ar, std::uint32_t const version) {
        if (version > SerializedVersion()) {
            std::string errMsg("serialized object version " + std::to_string(version) +
                               " is from a later version of the library");
            OPENFHE_THROW(errMsg);
        }
        ar(cereal::base_class<CryptoParametersRNS>(this));

        if (PrecomputeCRTTablesAfterDeserializaton()) {
            PrecomputeCRTTables(m_ksTechnique, m_scalTechnique, m_encTechnique, m_multTechnique, m_numPartQ, m_auxBits,
                                m_extraBits);
        }
    }

    std::string SerializedObjectName() const override {
        return "CryptoParametersCKKSRNS";
    }

    static uint32_t SerializedVersion() {
        return 1;
    }

  private:
    // Bootstrapping modulus raise: params for the raised basis Q' * R, the number of primes of R, the tables
    // [p_j^{-1}]_q of the rescales dropping R, the constant [P']_q of the switching key of the raise and the
    // tables of the division by P' = P / R (see GetModRaiseComplPInvModq). Not serialized.
    std::shared_ptr<ParmType> m_paramsModRaise;
    uint32_t m_modRaiseNumAux = 0;
    std::vector<std::vector<NativeInteger>> m_modRaiseAuxInvModq;
    std::vector<NativeInteger> m_modRaiseComplPModq;
    std::shared_ptr<ParmType> m_paramsModRaiseComplP;
    std::vector<NativeInteger> m_modRaiseComplPInvModq;
    std::vector<NativeInteger> m_modRaiseComplPInvModqPrecon;
    std::vector<NativeInteger> m_modRaiseComplPHatInvModp;
    std::vector<NativeInteger> m_modRaiseComplPHatInvModpPrecon;
    std::vector<std::vector<NativeInteger>> m_modRaiseComplPHatModq;
    std::vector<DoubleNativeInt> m_modRaiseModqBarrettMu;
    // the digits of the switching key of the raise and the tables of their extension (see GetModRaiseKSDigits)
    std::vector<std::pair<uint32_t, uint32_t>> m_modRaiseKSDigits;
    bool m_modRaiseKSSingleDigit = false;
    std::shared_ptr<ParmType> m_modRaiseKSParamsExt;
    std::vector<std::shared_ptr<ParmType>> m_modRaiseKSParamsDigit;
    std::vector<std::shared_ptr<ParmType>> m_modRaiseKSParamsCompl;
    std::vector<std::vector<NativeInteger>> m_modRaiseKSDigitHatInvModq;
    std::vector<std::vector<NativeInteger>> m_modRaiseKSDigitHatInvModqPrecon;
    std::vector<std::vector<std::vector<NativeInteger>>> m_modRaiseKSDigitHatModp;
    std::vector<std::vector<DoubleNativeInt>> m_modRaiseKSModpBarrettMu;

    // Params for the extension basis ComplQl (the complement of Ql in the raised basis Q' * R)
    std::shared_ptr<ParmType> m_paramsModRaiseComplQl;
    // [(Ql/q_i)^{-1}]_{q_i}, q_i in Ql
    std::vector<NativeInteger> m_modRaiseQlHatInvModq;
    // modular multiplication precomputations for [(Ql/q_i)^{-1}]_{q_i}
    std::vector<NativeInteger> m_modRaiseQlHatInvModqPrecon;
    // [Ql/q_i]_{q_j}, q_i in Ql, q_j in ComplQl
    std::vector<std::vector<NativeInteger>> m_modRaiseQlHatModComplq;
    // [a*Ql]_{q_j}, 0 <= a <= d, q_j in ComplQl
    std::vector<std::vector<NativeInteger>> m_modRaiseAlphaQlModComplq;
    // Barrett modulo reduction precomputations for q_j in ComplQl
    std::vector<DoubleNativeInt> m_modRaiseModComplqBarrettMu;
    // 1./q_i for q_i in Ql
    std::vector<double> m_modRaiseqInv;

    // Sparse secret encapsulation (SPARSE_ENCAPSULATED) precomputations for the key
    // switching to/from the sparse secret at the bootstrapping modulus raise: auxiliary
    // basis P' = {p'_0, ..., p'_{k-1}} and the tables for the exact (HPS-style) CRT basis
    // switches between the bottom basis Ql = {q_0, ..., q_{d-1}} and P'.
    // Not serialized; regenerated by PrecomputeCRTTables (including after deserialization).

    // Params for the auxiliary basis P'
    std::shared_ptr<ParmType> m_sparseKSParamsP;
    // Params for the extended basis {q_0, ..., q_{d-1}, p'_0, ..., p'_{k-1}}
    std::shared_ptr<ParmType> m_sparseKSParamsQP;
    // Params for the bottom basis Ql = {q_0, ..., q_{d-1}}
    std::shared_ptr<ParmType> m_sparseKSParamsQ;
    // [P']_{q_i}
    std::vector<NativeInteger> m_sparseKSPModq;
    // [P'^{-1}]_{q_i}
    std::vector<NativeInteger> m_sparseKSPInvModq;
    // [(P'/p'_j)^{-1}]_{p'_j}
    std::vector<NativeInteger> m_sparseKSPHatInvModp;
    // modular multiplication precomputations for [(P'/p'_j)^{-1}]_{p'_j}
    std::vector<NativeInteger> m_sparseKSPHatInvModpPrecon;
    // [P'/p'_j]_{q_i}, indexed as [q_i][p'_j]
    std::vector<std::vector<NativeInteger>> m_sparseKSPHatModq;
    // [a*P']_{q_i}, 0 <= a <= k, indexed as [a][q_i]
    std::vector<std::vector<NativeInteger>> m_sparseKSAlphaPModq;
    // Barrett modulo reduction precomputations for q_i in Ql
    std::vector<DoubleNativeInt> m_sparseKSModqBarrettMu;
    // 1./p'_j
    std::vector<double> m_sparseKSpInv;
    // [Ql/q_i]_{p'_j}, indexed as [p'_j][q_i]
    std::vector<std::vector<NativeInteger>> m_sparseKSQlHatModp;
    // [a*Ql]_{p'_j}, 0 <= a <= d, indexed as [a][p'_j]
    std::vector<std::vector<NativeInteger>> m_sparseKSAlphaQlModp;
    // Barrett modulo reduction precomputations for p'_j
    std::vector<DoubleNativeInt> m_sparseKSModpBarrettMu;
    // Hamming weight of the sparse secret (32, or 64 for first moduli larger than 60 bits)
    uint32_t m_sparseKSHammingWeight = 32;
};

}  // namespace lbcrypto

#endif  // SRC_PKE_INCLUDE_SCHEME_CKKSRNS_CKKSRNS_CRYPTOPARAMETERS_H_
