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

#ifndef SRC_PKE_INCLUDE_SCHEMEBASE_BASE_SCHEME_H_
#define SRC_PKE_INCLUDE_SCHEMEBASE_BASE_SCHEME_H_

#include <complex>
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include "ciphertext.h"
#include "key/evalkey-fwd.h"
#include "key/keypair.h"
#include "keyswitch/keyswitch-base.h"
#include "scheme/scheme-swch-params.h"
#include "schemebase/base-advancedshe.h"
#include "schemebase/base-fhe.h"
#include "schemebase/base-leveledshe.h"
#include "schemebase/base-multiparty.h"
#include "schemebase/base-parametergeneration.h"
#include "schemebase/base-pke.h"
#include "schemebase/base-pre.h"
#include "utils/caller_info.h"
#include "utils/exception.h"

/**
 * @namespace lbcrypto
 * The namespace of lbcrypto
 */
namespace lbcrypto {

template <typename Element>
class KeyPair;

// TODO: fix DCRTPoly passed by value

/**
 * @brief Abstract interface for public key encryption schemes
 *
 * SchemeBase is a dispatcher rather than an implementation: it owns one object per family of operations, and
 * every public operation forwards to the same-named method of the object implementing that family after checking
 * that the family has been enabled. The families and the members holding them are
 *  - m_ParamsGen (ParameterGenerationBase): parameter generation (ParamsGenBFVRNS, ParamsGenCKKSRNS,
 *    ParamsGenBGVRNS);
 *  - m_PKE (PKEBase): key generation, encryption and decryption, including the EncryptZeroCore and DecryptCore
 *    building blocks;
 *  - m_KeySwitch (KeySwitchBase): key-switching key generation and key switching, including the core operations
 *    and the extended-basis (Ext) variants described below;
 *  - m_PRE (PREBase): proxy re-encryption (ReKeyGen, ReEncrypt);
 *  - m_LeveledSHE (LeveledSHEBase): leveled homomorphic arithmetic: negation, addition, subtraction,
 *    multiplication and relinearization, automorphisms and rotations, modulus/level reduction and the level and
 *    scaling adjustment helpers;
 *  - m_AdvancedSHE (AdvancedSHEBase): operations built on the leveled ones: linear weighted sums, polynomial and
 *    Chebyshev series evaluation, EvalSum/EvalSumRows/EvalSumCols and inner products;
 *  - m_Multiparty (MultipartyBase): threshold key generation, distributed decryption and the interactive
 *    multiparty bootstrapping protocol (IntMPBoot*);
 *  - m_FHE (FHEBase): CKKS bootstrapping and functional bootstrapping (EvalBootstrap*, EvalFBT*, EvalMVB*,
 *    EvalFEFuncBootstrap*) together with their precomputation caches;
 *  - m_SchemeSwitch (FHEBase): CKKS <-> FHEW scheme switching (EvalCKKStoFHEW*, EvalFHEWtoCKKS*,
 *    EvalCompareSchemeSwitching, EvalMinSchemeSwitching, EvalMaxSchemeSwitching and related calls).
 *
 * A family is enabled with Enable(PKESchemeFeature), which the concrete schemes (SchemeCKKSRNS, SchemeBFVRNS,
 * SchemeBGVRNS) override to instantiate the corresponding member; Enable(uint32_t) accepts a bit mask of
 * features, and GetEnabled()/IsFeatureEnabled() report the current state. Calling an operation of a family that
 * is not enabled throws an exception from the corresponding Verify*Enabled() helper naming the operation and the
 * feature that must be enabled.
 *
 * Because the forwarding methods add no behavior of their own, they are not documented individually in this
 * header. The semantics of every operation are documented on the implementing interfaces in the base-*.h and
 * keyswitch-base.h headers (base-parametergeneration.h, base-pke.h, keyswitch-base.h, base-pre.h,
 * base-leveledshe.h, base-advancedshe.h, base-multiparty.h, base-fhe.h) and on the user-facing wrappers in
 * cryptocontext.h. The methods that do more than forward are documented below: the key-generation wrappers
 * implemented in base-scheme.cpp stamp the returned keys with the key tag of the secret key they belong to (or
 * with the caller-supplied keyId in the multiparty variants), a few wrappers validate their arguments or return
 * early, and the serialization methods keep backward compatibility with older serialized contexts.
 *
 * Key switching is exposed at three granularities. KeySwitch and KeySwitchInPlace switch a whole ciphertext.
 * The core operations split the work so that the expensive, key-independent digit decomposition can be reused:
 * EvalKeySwitchPrecomputeCore decomposes a ring element into digits, EvalFastKeySwitchCore multiplies precomputed
 * digits by an evaluation key and returns the result in the basis Q, and KeySwitchCore performs both steps.
 * EvalFastRotationPrecompute and EvalFastRotation build hoisted rotations on the same digits, so several
 * rotations of one ciphertext share a single decomposition. The Ext variants (EvalFastKeySwitchCoreExt,
 * EvalFastRotationExt, KeySwitchExt, KeySwitchDown, KeySwitchDownFirstElement), supported by hybrid key switching
 * only, keep intermediate results in the extended basis P*Q, so that many key-switched or rotated terms can be
 * accumulated before a single scale-down from P*Q to Q.
 *
 * @tparam Element a ring element.
 */
template <typename Element>
class SchemeBase {
    using ParmType = typename Element::Params;
    using IntType = typename Element::Integer;
    using DugType = typename Element::DugType;
    using DggType = typename Element::DggType;
    using TugType = typename Element::TugType;

  public:
    SchemeBase() = default;

    virtual ~SchemeBase() = default;

    /**
     * Compares two scheme objects. The base implementation throws an exception; every concrete scheme overrides
     * it (CryptoContextFactory relies on it to deduplicate crypto contexts).
     *
     * @param sch the scheme to compare with
     * @return true if the schemes are equal
     */
    virtual bool operator==(const SchemeBase& sch) const {
        OPENFHE_THROW("operator== is not supported");
    }

    /**
     * Inequality of scheme objects: negation of operator==.
     *
     * @param sch the scheme to compare with
     * @return true if the schemes differ
     */
    virtual bool operator!=(const SchemeBase& sch) const {
        return !(*this == sch);
    }

    /**
     * Enable features with a bit mask of PKESchemeFeature codes
     * @param mask bitwise OR of PKESchemeFeature codes to enable
     */
    void Enable(uint32_t mask) {
        if (mask & PKE)
            Enable(PKE);
        if (mask & KEYSWITCH)
            Enable(KEYSWITCH);
        if (mask & LEVELEDSHE)
            Enable(LEVELEDSHE);
        if (mask & ADVANCEDSHE)
            Enable(ADVANCEDSHE);
        if (mask & PRE)
            Enable(PRE);
        if (mask & MULTIPARTY)
            Enable(MULTIPARTY);
        if (mask & FHE)
            Enable(FHE);
        if (mask & SCHEMESWITCH)
            Enable(SCHEMESWITCH);
    }

    /**
     * Returns the enabled features, i.e., the families whose implementing object has been instantiated.
     *
     * @return bitwise OR of the PKESchemeFeature codes of the enabled features
     */
    uint32_t GetEnabled() const {
        uint32_t flag = 0;
        if (m_PKE != nullptr)
            flag |= PKE;
        if (m_KeySwitch != nullptr)
            flag |= KEYSWITCH;
        if (m_LeveledSHE != nullptr)
            flag |= LEVELEDSHE;
        if (m_AdvancedSHE != nullptr)
            flag |= ADVANCEDSHE;
        if (m_PRE != nullptr)
            flag |= PRE;
        if (m_Multiparty != nullptr)
            flag |= MULTIPARTY;
        if (m_FHE != nullptr)
            flag |= FHE;
        if (m_SchemeSwitch != nullptr)
            flag |= SCHEMESWITCH;
        return flag;
    }

    /**
     * Checks whether a single feature has been enabled.
     *
     * @param feature the feature to check; an unknown value causes an exception
     * @return true if the object implementing the feature has been instantiated
     */
    bool IsFeatureEnabled(PKESchemeFeature feature) {
        switch (feature) {
            case PKE:
                return (m_PKE != nullptr);
            case KEYSWITCH:
                return (m_KeySwitch != nullptr);
            case LEVELEDSHE:
                return (m_LeveledSHE != nullptr);
            case ADVANCEDSHE:
                return (m_AdvancedSHE != nullptr);
            case PRE:
                return (m_PRE != nullptr);
            case MULTIPARTY:
                return (m_Multiparty != nullptr);
            case FHE:
                return (m_FHE != nullptr);
            case SCHEMESWITCH:
                return (m_SchemeSwitch != nullptr);
            default:
                OPENFHE_THROW("Unknown PKESchemeFeature " + std::to_string(feature));
        }
    }

    /**
     * Enables a single feature by instantiating the object implementing it. The base implementation throws an
     * exception; every concrete scheme overrides it.
     *
     * @param feature the feature to enable
     */
    // instantiated in the scheme implementation class
    virtual void Enable(PKESchemeFeature feature) {
        OPENFHE_THROW("Enable is not implemented");
    }

    //------------------------------------------------------------------------------
    // PARAMETER GENERATION WRAPPER
    // The three methods below forward to m_ParamsGen, which the concrete scheme sets in its constructor,
    // and throw if it has not been set. Their parameters are documented in base-parametergeneration.h.
    //------------------------------------------------------------------------------

    bool ParamsGenBFVRNS(std::shared_ptr<CryptoParametersBase<Element>> cryptoParams, uint32_t evalAddCount,
                         uint32_t multiplicativeDepth, uint32_t keySwitchCount, size_t dcrtBits, uint32_t n,
                         uint32_t numPartQ) const {
        if (!m_ParamsGen)
            OPENFHE_THROW("m_ParamsGen is nullptr");
        return m_ParamsGen->ParamsGenBFVRNSInternal(cryptoParams, evalAddCount, multiplicativeDepth, keySwitchCount,
                                                    dcrtBits, n, numPartQ);
    }

    bool ParamsGenCKKSRNS(std::shared_ptr<CryptoParametersBase<Element>> cryptoParams, uint32_t cyclOrder,
                          uint32_t numPrimes, uint32_t scalingModSize, uint32_t firstModSize, uint32_t numPartQ,
                          CompressionLevel mPIntBootCiphertextCompressionLevel) const {
        if (!m_ParamsGen)
            OPENFHE_THROW("m_ParamsGen is nullptr");
        return m_ParamsGen->ParamsGenCKKSRNSInternal(cryptoParams, cyclOrder, numPrimes, scalingModSize, firstModSize,
                                                     numPartQ, mPIntBootCiphertextCompressionLevel);
    }

    bool ParamsGenBGVRNS(std::shared_ptr<CryptoParametersBase<Element>> cryptoParams, uint32_t evalAddCount,
                         uint32_t keySwitchCount, uint32_t cyclOrder, uint32_t numPrimes, uint32_t firstModSize,
                         uint32_t dcrtBits, uint32_t numPartQ, uint32_t PRENumHops) const {
        if (!m_ParamsGen)
            OPENFHE_THROW("m_ParamsGen is nullptr");
        return m_ParamsGen->ParamsGenBGVRNSInternal(cryptoParams, evalAddCount, keySwitchCount, cyclOrder, numPrimes,
                                                    firstModSize, dcrtBits, numPartQ, PRENumHops);
    }

    /////////////////////////////////////////
    // PKE WRAPPER
    /////////////////////////////////////////

    virtual KeyPair<Element> KeyGen(CryptoContext<Element> cc, bool makeSparse) const {
        VerifyPKEEnabled(__func__);
        return m_PKE->KeyGenInternal(cc, makeSparse);
    }

    virtual Ciphertext<Element> Encrypt(const Element& plaintext, const PrivateKey<Element> privateKey) const {
        VerifyPKEEnabled(__func__);
        return m_PKE->Encrypt(plaintext, privateKey);
    }

    virtual Ciphertext<Element> Encrypt(const Element& plaintext, const PublicKey<Element> publicKey) const {
        VerifyPKEEnabled(__func__);
        return m_PKE->Encrypt(plaintext, publicKey);
    }

    virtual DecryptResult Decrypt(ConstCiphertext<Element>& ciphertext, const PrivateKey<Element> privateKey,
                                  NativePoly* plaintext) const {
        VerifyPKEEnabled(__func__);
        return m_PKE->Decrypt(ciphertext, privateKey, plaintext);
    }

    virtual DecryptResult Decrypt(ConstCiphertext<Element>& ciphertext, const PrivateKey<Element> privateKey,
                                  Poly* plaintext) const {
        VerifyPKEEnabled(__func__);
        return m_PKE->Decrypt(ciphertext, privateKey, plaintext);
    }

    std::shared_ptr<std::vector<Element>> EncryptZeroCore(const PrivateKey<Element> privateKey) const {
        VerifyPKEEnabled(__func__);
        if (!privateKey)
            OPENFHE_THROW("Input private key is nullptr");
        return m_PKE->EncryptZeroCore(privateKey, nullptr);
    }

    std::shared_ptr<std::vector<Element>> EncryptZeroCore(const PublicKey<Element> publicKey) const {
        VerifyPKEEnabled(__func__);
        if (!publicKey)
            OPENFHE_THROW("Input public key is nullptr");
        return m_PKE->EncryptZeroCore(publicKey, nullptr);
    }

    Element DecryptCore(ConstCiphertext<Element>& ciphertext, const PrivateKey<Element> privateKey) const {
        VerifyPKEEnabled(__func__);
        if (!ciphertext)
            OPENFHE_THROW("Input ciphertext is nullptr");
        if (!privateKey)
            OPENFHE_THROW("Input private key is nullptr");
        return m_PKE->DecryptCore(ciphertext->GetElements(), privateKey);
    }

    /////////////////////////////////////////
    // KEY SWITCH WRAPPER
    // Forwarders to m_KeySwitch; the core and Ext methods additionally reject null or empty arguments.
    // See the class description for how the core, fast-rotation and Ext operations relate.
    /////////////////////////////////////////

    virtual EvalKey<Element> KeySwitchGen(const PrivateKey<Element> oldPrivateKey,
                                          const PrivateKey<Element> newPrivateKey, uint32_t levels = 0) const {
        VerifyKeySwitchEnabled(__func__);
        return m_KeySwitch->KeySwitchGenInternal(oldPrivateKey, newPrivateKey, levels);
    }

    virtual EvalKey<Element> KeySwitchGen(const PrivateKey<Element> oldPrivateKey,
                                          const PrivateKey<Element> newPrivateKey, const EvalKey<Element> evalKey,
                                          uint32_t levels = 0) const {
        VerifyKeySwitchEnabled(__func__);
        return m_KeySwitch->KeySwitchGenInternal(oldPrivateKey, newPrivateKey, evalKey, levels);
    }

    virtual EvalKey<Element> KeySwitchGen(const PrivateKey<Element> oldPrivateKey,
                                          const PublicKey<Element> newPublicKey) const {
        VerifyKeySwitchEnabled(__func__);
        return m_KeySwitch->KeySwitchGenInternal(oldPrivateKey, newPublicKey);
    }

    virtual EvalKey<Element> CompressEvalKey(const EvalKey<Element> evalKey, uint32_t levels) const {
        VerifyKeySwitchEnabled(__func__);
        return m_KeySwitch->CompressEvalKey(evalKey, levels);
    }

    virtual uint32_t GetNumEvalKeyTowers(const std::shared_ptr<CryptoParametersBase<Element>> cryptoParams,
                                         uint32_t levels) const {
        VerifyKeySwitchEnabled(__func__);
        return m_KeySwitch->GetNumEvalKeyTowers(cryptoParams, levels);
    }

    virtual Ciphertext<Element> KeySwitch(ConstCiphertext<Element>& ciphertext, const EvalKey<Element> evalKey) const {
        VerifyKeySwitchEnabled(__func__);
        return m_KeySwitch->KeySwitch(ciphertext, evalKey);
    }

    virtual void KeySwitchInPlace(Ciphertext<Element>& ciphertext, const EvalKey<Element> evalKey) const {
        VerifyKeySwitchEnabled(__func__);
        m_KeySwitch->KeySwitchInPlace(ciphertext, evalKey);
    }

    virtual Ciphertext<Element> KeySwitchDown(ConstCiphertext<Element>& ciphertext) const {
        VerifyKeySwitchEnabled(__func__);
        return m_KeySwitch->KeySwitchDown(ciphertext);
    }

    virtual Ciphertext<Element> KeySwitchDownAndModReduce(ConstCiphertext<Element>& ciphertext, uint32_t levels) const {
        VerifyKeySwitchEnabled(__func__);
        return m_KeySwitch->KeySwitchDownAndModReduce(ciphertext, levels);
    }

    virtual Ciphertext<Element> KeySwitchAndModReduce(ConstCiphertext<Element>& ciphertext,
                                                      const EvalKey<Element> evalKey, uint32_t levels) const {
        VerifyKeySwitchEnabled(__func__);
        return m_KeySwitch->KeySwitchAndModReduce(ciphertext, evalKey, levels);
    }

    virtual void KeySwitchAndModReduceInPlace(Ciphertext<Element>& ciphertext, const EvalKey<Element> evalKey,
                                              uint32_t levels) const {
        VerifyKeySwitchEnabled(__func__);
        m_KeySwitch->KeySwitchAndModReduceInPlace(ciphertext, evalKey, levels);
    }

    virtual std::shared_ptr<std::vector<Element>> EvalKeySwitchPrecomputeCore(
            const Element& c, std::shared_ptr<CryptoParametersBase<Element>> cryptoParamsBase) const {
        VerifyKeySwitchEnabled(__func__);
        return m_KeySwitch->EvalKeySwitchPrecomputeCore(c, cryptoParamsBase);
    }

    virtual std::vector<Element> EvalFastKeySwitchCoreExt(const std::shared_ptr<std::vector<Element>> digits,
                                                          const EvalKey<Element> evalKey,
                                                          const std::shared_ptr<ParmType> params) const {
        VerifyKeySwitchEnabled(__func__);
        if (nullptr == digits)
            OPENFHE_THROW("Input digits is nullptr");
        if (digits->size() == 0)
            OPENFHE_THROW("Input digits size is 0");
        if (!evalKey)
            OPENFHE_THROW("Input evaluation key is nullptr");
        if (!params)
            OPENFHE_THROW("Input params is nullptr");
        return m_KeySwitch->EvalFastKeySwitchCoreExt(digits, evalKey, params);
    }

    virtual std::vector<Element> EvalFastKeySwitchCore(const std::shared_ptr<std::vector<Element>> digits,
                                                       const EvalKey<Element> evalKey,
                                                       const std::shared_ptr<ParmType> params) const {
        VerifyKeySwitchEnabled(__func__);
        if (nullptr == digits)
            OPENFHE_THROW("Input digits is nullptr");
        if (digits->size() == 0)
            OPENFHE_THROW("Input digits size is 0");
        if (!evalKey)
            OPENFHE_THROW("Input evaluation key is nullptr");
        if (!params)
            OPENFHE_THROW("Input params is nullptr");
        return m_KeySwitch->EvalFastKeySwitchCore(digits, evalKey, params);
    }

    virtual std::vector<Element> KeySwitchCore(const Element& a, const EvalKey<Element> evalKey) const {
        VerifyKeySwitchEnabled(__func__);
        if (!evalKey)
            OPENFHE_THROW("Input evaluation key is nullptr");
        return m_KeySwitch->KeySwitchCore(a, evalKey);
    }

    /////////////////////////////////////////
    // PRE WRAPPER
    /////////////////////////////////////////

    /**
     * Generates a proxy re-encryption key from oldPrivateKey to newPublicKey via m_PRE and tags it with the key tag
     * of newPublicKey, so that re-encrypted ciphertexts are associated with the new key.
     *
     * @param oldPrivateKey secret key the ciphertexts are currently encrypted under
     * @param newPublicKey public key of the new recipient
     * @return the re-encryption key
     */
    virtual EvalKey<Element> ReKeyGen(const PrivateKey<Element> oldPrivateKey,
                                      const PublicKey<Element> newPublicKey) const;

    /**
     * Re-encrypts a ciphertext to the recipient of the re-encryption key via m_PRE and sets the key tag of the
     * result to the tag of evalKey (that of the new public key).
     *
     * @param ciphertext the ciphertext to re-encrypt
     * @param evalKey the re-encryption key
     * @param publicKey public key of the recipient, used by the PRE modes that re-randomize the result with a fresh
     *        encryption of zero (may be null in the other modes)
     * @return the re-encrypted ciphertext
     */
    virtual Ciphertext<Element> ReEncrypt(ConstCiphertext<Element>& ciphertext, const EvalKey<Element> evalKey,
                                          const PublicKey<Element> publicKey) const;

    /////////////////////////////////////////
    // SHE NEGATION WRAPPER
    /////////////////////////////////////////

    virtual Ciphertext<Element> EvalNegate(ConstCiphertext<Element>& ciphertext) const {
        VerifyLeveledSHEEnabled(__func__);
        return m_LeveledSHE->EvalNegate(ciphertext);
    }

    virtual void EvalNegateInPlace(Ciphertext<Element>& ciphertext) const {
        VerifyLeveledSHEEnabled(__func__);
        m_LeveledSHE->EvalNegateInPlace(ciphertext);
    }

    /////////////////////////////////////////
    // SHE ADDITION Wrapper
    /////////////////////////////////////////

    virtual Ciphertext<Element> EvalAdd(ConstCiphertext<Element>& ciphertext1,
                                        ConstCiphertext<Element>& ciphertext2) const {
        VerifyLeveledSHEEnabled(__func__);
        return m_LeveledSHE->EvalAdd(ciphertext1, ciphertext2);
    }

    virtual void EvalAddInPlace(Ciphertext<Element>& ciphertext1, ConstCiphertext<Element>& ciphertext2) const {
        VerifyLeveledSHEEnabled(__func__);
        m_LeveledSHE->EvalAddInPlace(ciphertext1, ciphertext2);
    }

    virtual Ciphertext<Element> EvalAddMutable(Ciphertext<Element>& ciphertext1,
                                               Ciphertext<Element>& ciphertext2) const {
        VerifyLeveledSHEEnabled(__func__);
        return m_LeveledSHE->EvalAddMutable(ciphertext1, ciphertext2);
    }

    virtual void EvalAddMutableInPlace(Ciphertext<Element>& ciphertext1, Ciphertext<Element>& ciphertext2) const {
        VerifyLeveledSHEEnabled(__func__);
        m_LeveledSHE->EvalAddMutableInPlace(ciphertext1, ciphertext2);
    }

    virtual Ciphertext<Element> EvalAdd(ConstCiphertext<Element>& ciphertext, ConstPlaintext& plaintext) const {
        VerifyLeveledSHEEnabled(__func__);
        return m_LeveledSHE->EvalAdd(ciphertext, plaintext);
    }

    virtual void EvalAddInPlace(Ciphertext<Element>& ciphertext, ConstPlaintext& plaintext) const {
        VerifyLeveledSHEEnabled(__func__);
        m_LeveledSHE->EvalAddInPlace(ciphertext, plaintext);
    }

    virtual Ciphertext<Element> EvalAddMutable(Ciphertext<Element>& ciphertext, Plaintext& plaintext) const {
        VerifyLeveledSHEEnabled(__func__);
        return m_LeveledSHE->EvalAddMutable(ciphertext, plaintext);
    }

    virtual void EvalAddInPlace(Ciphertext<Element>& ciphertext, NativeInteger constant) const {
        VerifyLeveledSHEEnabled(__func__);
        m_LeveledSHE->EvalAddInPlace(ciphertext, constant);
    }

    virtual Ciphertext<Element> EvalAdd(ConstCiphertext<Element>& ciphertext, double constant) const {
        VerifyLeveledSHEEnabled(__func__);
        return m_LeveledSHE->EvalAdd(ciphertext, constant);
    }

    virtual void EvalAddInPlace(Ciphertext<Element>& ciphertext, double constant) const {
        VerifyLeveledSHEEnabled(__func__);
        m_LeveledSHE->EvalAddInPlace(ciphertext, constant);
    }

    virtual Ciphertext<Element> EvalAdd(ConstCiphertext<Element>& ciphertext, std::complex<double> constant) const {
        VerifyLeveledSHEEnabled(__func__);
        return m_LeveledSHE->EvalAdd(ciphertext, constant);
    }

    virtual void EvalAddInPlace(Ciphertext<Element>& ciphertext, std::complex<double> constant) const {
        VerifyLeveledSHEEnabled(__func__);
        m_LeveledSHE->EvalAddInPlace(ciphertext, constant);
    }

    /////////////////////////////////////////
    // SHE SUBTRACTION Wrapper
    /////////////////////////////////////////

    virtual Ciphertext<Element> EvalSub(ConstCiphertext<Element>& ciphertext1,
                                        ConstCiphertext<Element>& ciphertext2) const {
        VerifyLeveledSHEEnabled(__func__);
        return m_LeveledSHE->EvalSub(ciphertext1, ciphertext2);
    }

    virtual void EvalSubInPlace(Ciphertext<Element>& ciphertext1, ConstCiphertext<Element>& ciphertext2) const {
        VerifyLeveledSHEEnabled(__func__);
        m_LeveledSHE->EvalSubInPlace(ciphertext1, ciphertext2);
    }

    virtual Ciphertext<Element> EvalSubMutable(Ciphertext<Element>& ciphertext1,
                                               Ciphertext<Element>& ciphertext2) const {
        VerifyLeveledSHEEnabled(__func__);
        return m_LeveledSHE->EvalSubMutable(ciphertext1, ciphertext2);
    }

    virtual void EvalSubMutableInPlace(Ciphertext<Element>& ciphertext1, Ciphertext<Element>& ciphertext2) const {
        VerifyLeveledSHEEnabled(__func__);
        m_LeveledSHE->EvalSubMutableInPlace(ciphertext1, ciphertext2);
    }

    virtual Ciphertext<Element> EvalSub(ConstCiphertext<Element>& ciphertext, ConstPlaintext& plaintext) const {
        VerifyLeveledSHEEnabled(__func__);
        return m_LeveledSHE->EvalSub(ciphertext, plaintext);
    }

    virtual void EvalSubInPlace(Ciphertext<Element>& ciphertext, ConstPlaintext& plaintext) const {
        VerifyLeveledSHEEnabled(__func__);
        m_LeveledSHE->EvalSubInPlace(ciphertext, plaintext);
    }

    virtual Ciphertext<Element> EvalSubMutable(Ciphertext<Element>& ciphertext, Plaintext& plaintext) const {
        VerifyLeveledSHEEnabled(__func__);
        return m_LeveledSHE->EvalSubMutable(ciphertext, plaintext);
    }

    virtual Ciphertext<Element> EvalSub(ConstCiphertext<Element>& ciphertext, NativeInteger constant) const {
        VerifyLeveledSHEEnabled(__func__);
        return m_LeveledSHE->EvalSub(ciphertext, constant);
    }

    virtual void EvalSubInPlace(Ciphertext<Element>& ciphertext, NativeInteger constant) const {
        VerifyLeveledSHEEnabled(__func__);
        m_LeveledSHE->EvalSubInPlace(ciphertext, constant);
    }

    virtual Ciphertext<Element> EvalSub(ConstCiphertext<Element>& ciphertext, double constant) const {
        VerifyLeveledSHEEnabled(__func__);
        return m_LeveledSHE->EvalSub(ciphertext, constant);
    }

    virtual void EvalSubInPlace(Ciphertext<Element>& ciphertext, double constant) const {
        VerifyLeveledSHEEnabled(__func__);
        m_LeveledSHE->EvalSubInPlace(ciphertext, constant);
    }

    /////////////////////////////////////////
    // SHE MULTIPLICATION Wrapper
    /////////////////////////////////////////

    /**
     * Generates the relinearization key (from s^2 to s) via m_LeveledSHE and tags it with the key tag of privateKey.
     *
     * @param privateKey the secret key
     * @param levels number of RNS limbs to drop from the generated key relative to a full key
     * @return the relinearization key
     */
    virtual EvalKey<Element> EvalMultKeyGen(const PrivateKey<Element> privateKey, uint32_t levels = 0) const;

    /**
     * Generates the relinearization keys for s^2, s^3, ... (used for ciphertexts of more than two elements) via
     * m_LeveledSHE and tags each of them with the key tag of privateKey.
     *
     * @param privateKey the secret key
     * @param levels number of RNS limbs to drop from the generated keys relative to full keys
     * @return the vector of relinearization keys
     */
    virtual std::vector<EvalKey<Element>> EvalMultKeysGen(const PrivateKey<Element> privateKey,
                                                          uint32_t levels = 0) const;

    virtual Ciphertext<Element> EvalMult(ConstCiphertext<Element>& ciphertext1,
                                         ConstCiphertext<Element>& ciphertext2) const {
        VerifyLeveledSHEEnabled(__func__);
        return m_LeveledSHE->EvalMult(ciphertext1, ciphertext2);
    }

    virtual Ciphertext<Element> EvalMultMutable(Ciphertext<Element>& ciphertext1,
                                                Ciphertext<Element>& ciphertext2) const {
        VerifyLeveledSHEEnabled(__func__);
        return m_LeveledSHE->EvalMultMutable(ciphertext1, ciphertext2);
    }

    virtual Ciphertext<Element> EvalSquare(ConstCiphertext<Element>& ciphertext) const {
        VerifyLeveledSHEEnabled(__func__);
        return m_LeveledSHE->EvalSquare(ciphertext);
    }

    virtual Ciphertext<Element> EvalSquareMutable(Ciphertext<Element>& ciphertext) const {
        VerifyLeveledSHEEnabled(__func__);
        return m_LeveledSHE->EvalSquareMutable(ciphertext);
    }

    /////////////////////////////////////////
    // MULTIPLICATION With Eval Key
    /////////////////////////////////////////

    virtual Ciphertext<Element> EvalMult(ConstCiphertext<Element>& ciphertext1, ConstCiphertext<Element>& ciphertext2,
                                         const EvalKey<Element> evalKey) const {
        VerifyLeveledSHEEnabled(__func__);
        return m_LeveledSHE->EvalMult(ciphertext1, ciphertext2, evalKey);
    }

    virtual void EvalMultInPlace(Ciphertext<Element>& ciphertext1, ConstCiphertext<Element>& ciphertext2,
                                 const EvalKey<Element> evalKey) const {
        VerifyLeveledSHEEnabled(__func__);
        m_LeveledSHE->EvalMultInPlace(ciphertext1, ciphertext2, evalKey);
    }

    virtual Ciphertext<Element> EvalMultMutable(Ciphertext<Element>& ciphertext1, Ciphertext<Element>& ciphertext2,
                                                const EvalKey<Element> evalKey) const {
        VerifyLeveledSHEEnabled(__func__);
        return m_LeveledSHE->EvalMultMutable(ciphertext1, ciphertext2, evalKey);
    }

    virtual void EvalMultMutableInPlace(Ciphertext<Element>& ciphertext1, Ciphertext<Element>& ciphertext2,
                                        const EvalKey<Element> evalKey) const {
        VerifyLeveledSHEEnabled(__func__);
        m_LeveledSHE->EvalMultMutableInPlace(ciphertext1, ciphertext2, evalKey);
    }

    virtual Ciphertext<Element> EvalSquare(ConstCiphertext<Element>& ciphertext, const EvalKey<Element> evalKey) const {
        VerifyLeveledSHEEnabled(__func__);
        return m_LeveledSHE->EvalSquare(ciphertext, evalKey);
    }

    virtual void EvalSquareInPlace(Ciphertext<Element>& ciphertext, const EvalKey<Element> evalKey) const {
        VerifyLeveledSHEEnabled(__func__);
        m_LeveledSHE->EvalSquareInPlace(ciphertext, evalKey);
    }

    virtual Ciphertext<Element> EvalSquareMutable(Ciphertext<Element>& ciphertext,
                                                  const EvalKey<Element> evalKey) const {
        VerifyLeveledSHEEnabled(__func__);
        return m_LeveledSHE->EvalSquareMutable(ciphertext, evalKey);
    }

    virtual Ciphertext<Element> EvalMultAndRelinearize(ConstCiphertext<Element>& ciphertext1,
                                                       ConstCiphertext<Element>& ciphertext2,
                                                       const std::vector<EvalKey<Element>>& evalKeyVec) const {
        VerifyLeveledSHEEnabled(__func__);
        return m_LeveledSHE->EvalMultAndRelinearize(ciphertext1, ciphertext2, evalKeyVec);
    }

    virtual Ciphertext<Element> Relinearize(ConstCiphertext<Element>& ciphertext,
                                            const std::vector<EvalKey<Element>>& evalKeyVec) const {
        VerifyLeveledSHEEnabled(__func__);
        return m_LeveledSHE->Relinearize(ciphertext, evalKeyVec);
    }

    virtual void RelinearizeInPlace(Ciphertext<Element>& ciphertext,
                                    const std::vector<EvalKey<Element>>& evalKeyVec) const {
        VerifyLeveledSHEEnabled(__func__);
        m_LeveledSHE->RelinearizeInPlace(ciphertext, evalKeyVec);
    }

    virtual Ciphertext<Element> EvalMult(ConstCiphertext<Element>& ciphertext, ConstPlaintext& plaintext) const {
        VerifyLeveledSHEEnabled(__func__);
        return m_LeveledSHE->EvalMult(ciphertext, plaintext);
    }

    virtual void EvalMultInPlace(Ciphertext<Element>& ciphertext, ConstPlaintext& plaintext) const {
        VerifyLeveledSHEEnabled(__func__);
        m_LeveledSHE->EvalMultInPlace(ciphertext, plaintext);
    }

    virtual Ciphertext<Element> EvalMultMutable(Ciphertext<Element>& ciphertext, Plaintext& plaintext) const {
        VerifyLeveledSHEEnabled(__func__);
        return m_LeveledSHE->EvalMultMutable(ciphertext, plaintext);
    }

    virtual Ciphertext<Element> MultByMonomial(ConstCiphertext<Element>& ciphertext, uint32_t power) const {
        VerifyLeveledSHEEnabled(__func__);
        if (!ciphertext)
            OPENFHE_THROW("Input ciphertext is nullptr");
        return m_LeveledSHE->MultByMonomial(ciphertext, power);
    }

    virtual void MultByMonomialInPlace(Ciphertext<Element>& ciphertext, uint32_t power) const {
        VerifyLeveledSHEEnabled(__func__);
        if (!ciphertext)
            OPENFHE_THROW("Input ciphertext is nullptr");
        m_LeveledSHE->MultByMonomialInPlace(ciphertext, power);
    }

    virtual Ciphertext<Element> EvalMult(ConstCiphertext<Element>& ciphertext, double constant) const {
        VerifyLeveledSHEEnabled(__func__);
        return m_LeveledSHE->EvalMult(ciphertext, constant);
    }

    virtual void EvalMultInPlace(Ciphertext<Element>& ciphertext, double constant) const {
        VerifyLeveledSHEEnabled(__func__);
        m_LeveledSHE->EvalMultInPlace(ciphertext, constant);
    }

    virtual Ciphertext<Element> EvalMult(ConstCiphertext<Element>& ciphertext, std::complex<double> constant) const {
        VerifyLeveledSHEEnabled(__func__);
        return m_LeveledSHE->EvalMult(ciphertext, constant);
    }

    virtual void EvalMultInPlace(Ciphertext<Element>& ciphertext, std::complex<double> constant) const {
        VerifyLeveledSHEEnabled(__func__);
        m_LeveledSHE->EvalMultInPlace(ciphertext, constant);
    }

    virtual Ciphertext<Element> MultByInteger(ConstCiphertext<Element>& ciphertext, uint64_t integer) const {
        VerifyLeveledSHEEnabled(__func__);
        if (!ciphertext)
            OPENFHE_THROW("Input ciphertext is nullptr");
        return m_LeveledSHE->MultByInteger(ciphertext, integer);
    }

    virtual void MultByIntegerInPlace(Ciphertext<Element>& ciphertext, uint64_t integer) const {
        VerifyLeveledSHEEnabled(__func__);
        if (!ciphertext)
            OPENFHE_THROW("Input ciphertext is nullptr");
        m_LeveledSHE->MultByIntegerInPlace(ciphertext, integer);
    }

    /////////////////////////////////////////
    // SHE AUTOMORPHISM Wrapper
    /////////////////////////////////////////

    /**
     * Generates the automorphism (key-switching) keys for the given automorphism indices via m_LeveledSHE and tags
     * each of them with the key tag of privateKey.
     *
     * @param privateKey the secret key
     * @param indexList automorphism indices (elements of the Galois group) to generate keys for
     * @param levels number of RNS limbs to drop from the generated keys relative to full keys
     * @return map from automorphism index to key
     */
    virtual std::shared_ptr<std::map<uint32_t, EvalKey<Element>>> EvalAutomorphismKeyGen(
            const PrivateKey<Element> privateKey, const std::vector<uint32_t>& indexList, uint32_t levels = 0) const;

    /**
     * Generates automorphism keys of several sizes via m_LeveledSHE, in a single parallel region, and tags each of
     * them with the key tag of privateKey.
     *
     * @param privateKey the secret key
     * @param levelsByIndex map from each automorphism index to generate a key for to the number of RNS limbs to
     * drop from its key relative to full keys
     * @return map from automorphism index to key
     */
    virtual std::shared_ptr<std::map<uint32_t, EvalKey<Element>>> EvalAutomorphismKeyGenAtLevels(
            const PrivateKey<Element> privateKey, const std::map<uint32_t, uint32_t>& levelsByIndex) const;

    virtual Ciphertext<Element> EvalAutomorphism(ConstCiphertext<Element>& ciphertext, uint32_t i,
                                                 const std::map<uint32_t, EvalKey<Element>>& evalKeyMap,
                                                 CALLER_INFO_ARGS_HDR) const {
        if (m_LeveledSHE) {
            if (!ciphertext)
                OPENFHE_THROW("Input ciphertext is nullptr");
            if (!evalKeyMap.size())
                OPENFHE_THROW("Input evaluation key map is empty");

            return m_LeveledSHE->EvalAutomorphism(ciphertext, i, evalKeyMap);
        }
        std::string errorMsg(std::string("EvalAutomorphism operation has not been enabled") + CALLER_INFO);
        OPENFHE_THROW(errorMsg);
    }

    virtual Ciphertext<Element> EvalFastRotation(ConstCiphertext<Element>& ciphertext, int32_t index, const uint32_t m,
                                                 const std::shared_ptr<std::vector<Element>> digits) const {
        VerifyLeveledSHEEnabled(__func__);
        if (!ciphertext)
            OPENFHE_THROW("Input ciphertext is nullptr");
        return m_LeveledSHE->EvalFastRotation(ciphertext, index, m, digits);
    }

    virtual std::shared_ptr<std::vector<Element>> EvalFastRotationPrecompute(
            ConstCiphertext<Element> ciphertext) const {
        VerifyLeveledSHEEnabled(__func__);
        if (!ciphertext)
            OPENFHE_THROW("Input ciphertext is nullptr");
        return m_LeveledSHE->EvalFastRotationPrecompute(ciphertext);
    }

    virtual Ciphertext<Element> EvalAutomorphismCore(ConstCiphertext<Element>& ciphertext, uint32_t autoIndex,
                                                     const std::shared_ptr<std::vector<Element>>& digits,
                                                     const EvalKey<Element>& evalKey) const {
        VerifyLeveledSHEEnabled(__func__);
        if (!ciphertext)
            OPENFHE_THROW("Input ciphertext is nullptr");
        return m_LeveledSHE->EvalAutomorphismCore(ciphertext, autoIndex, digits, evalKey);
    }

    /**
     * Only supported for hybrid key switching.
     * Performs fast (hoisted) rotation and returns the results
     * in the extended CRT basis P*Q
     *
     * @param ciphertext input ciphertext
     * @param index the rotation index (positive for left, negative for right).
     * @param digits the precomputed digits for the ciphertext
     * @param addFirst if true, the first element c0 is also computed (otherwise ignored)
     * @param evalKeys the map of automorphism keys
     * @return resulting ciphertext
     */
    virtual Ciphertext<Element> EvalFastRotationExt(ConstCiphertext<Element>& ciphertext, int32_t index,
                                                    const std::shared_ptr<std::vector<Element>> digits, bool addFirst,
                                                    const std::map<uint32_t, EvalKey<Element>>& evalKeys) const {
        VerifyLeveledSHEEnabled(__func__);
        if (!ciphertext)
            OPENFHE_THROW("Input ciphertext is nullptr");
        return m_LeveledSHE->EvalFastRotationExt(ciphertext, index, digits, addFirst, evalKeys);
    }

    /**
     * Only supported for hybrid key switching.
     * Scales down the polynomial c0 from extended basis P*Q to Q.
     *
     * @param ciphertext input ciphertext in the extended basis
     * @return resulting polynomial
     */
    Element KeySwitchDownFirstElement(ConstCiphertext<Element>& ciphertext) const {
        VerifyKeySwitchEnabled(__func__);
        return m_KeySwitch->KeySwitchDownFirstElement(ciphertext);
    }

    virtual Ciphertext<Element> KeySwitchExt(ConstCiphertext<Element>& ciphertext, bool addFirst) const {
        VerifyKeySwitchEnabled(__func__);
        return m_KeySwitch->KeySwitchExt(ciphertext, addFirst);
    }

    /**
     * Generates the rotation keys for the given rotation indices via m_LeveledSHE and tags each of them with the
     * key tag of privateKey.
     *
     * @param privateKey the secret key
     * @param indexList rotation indices (positive for left, negative for right rotations)
     * @param levels number of RNS limbs to drop from the generated keys relative to full keys
     * @return map from automorphism index to key
     */
    virtual std::shared_ptr<std::map<uint32_t, EvalKey<Element>>> EvalAtIndexKeyGen(
            const PrivateKey<Element> privateKey, const std::vector<int32_t>& indexList, uint32_t levels = 0) const;

    virtual Ciphertext<Element> EvalAtIndex(ConstCiphertext<Element>& ciphertext, int32_t index,
                                            const std::map<uint32_t, EvalKey<Element>>& evalKeyMap) const {
        VerifyLeveledSHEEnabled(__func__);
        if (!evalKeyMap.size())
            OPENFHE_THROW("Input evaluation key map is empty");
        return m_LeveledSHE->EvalAtIndex(ciphertext, index, evalKeyMap);
    }

    virtual uint32_t FindAutomorphismIndex(int32_t index, uint32_t m) {
        VerifyLeveledSHEEnabled(__func__);
        return m_LeveledSHE->FindAutomorphismIndex(index, m);
    }

    /////////////////////////////////////////
    // SHE Leveled Methods Wrapper
    /////////////////////////////////////////

    /**
     * Multiplies two ciphertexts, relinearizes and rescales the product via m_LeveledSHE, and sets the key tag of
     * the result to the tag of evalKey.
     *
     * @param ciphertext1 first operand
     * @param ciphertext2 second operand
     * @param evalKey the relinearization key
     * @return the relinearized and rescaled product
     */
    virtual Ciphertext<Element> ComposedEvalMult(ConstCiphertext<Element>& ciphertext1,
                                                 ConstCiphertext<Element>& ciphertext2,
                                                 const EvalKey<Element> evalKey) const;

    /**
     * Rescales a ciphertext by the given number of levels via m_LeveledSHE; the result keeps the key tag of the
     * input.
     *
     * @param ciphertext the ciphertext to rescale
     * @param levels number of levels (RNS limbs) to drop
     * @return the rescaled ciphertext
     */
    virtual Ciphertext<Element> ModReduce(ConstCiphertext<Element>& ciphertext, size_t levels) const;

    virtual void ModReduceInPlace(Ciphertext<Element>& ciphertext, size_t levels) const {
        VerifyLeveledSHEEnabled(__func__);
        m_LeveledSHE->ModReduceInPlace(ciphertext, levels);
    }

    virtual Ciphertext<Element> ModReduceInternal(ConstCiphertext<Element>& ciphertext, size_t levels) const {
        VerifyLeveledSHEEnabled(__func__);
        return m_LeveledSHE->ModReduceInternal(ciphertext, levels);
    }

    /**
     * Rescales a ciphertext in place by the given number of levels via m_LeveledSHE; does nothing for levels == 0.
     *
     * @param ciphertext the ciphertext to rescale
     * @param levels number of levels (RNS limbs) to drop
     */
    virtual void ModReduceInternalInPlace(Ciphertext<Element>& ciphertext, size_t levels) const {
        VerifyLeveledSHEEnabled(__func__);
        if (levels > 0)
            m_LeveledSHE->ModReduceInternalInPlace(ciphertext, levels);
    }

    virtual Ciphertext<Element> LevelReduce(ConstCiphertext<Element>& ciphertext, const EvalKey<Element> evalKey,
                                            size_t levels) const {
        VerifyLeveledSHEEnabled(__func__);
        auto result = m_LeveledSHE->LevelReduce(ciphertext, evalKey, levels);
        result->SetKeyTag(ciphertext->GetKeyTag());
        return result;
    }

    virtual void LevelReduceInPlace(Ciphertext<Element>& ciphertext, const EvalKey<Element> evalKey,
                                    size_t levels) const {
        VerifyLeveledSHEEnabled(__func__);
        m_LeveledSHE->LevelReduceInPlace(ciphertext, evalKey, levels);
    }

    virtual Ciphertext<Element> LevelReduceInternal(ConstCiphertext<Element>& ciphertext, size_t levels) const {
        VerifyLeveledSHEEnabled(__func__);
        if (!ciphertext)
            OPENFHE_THROW("Input ciphertext is nullptr");
        return m_LeveledSHE->LevelReduceInternal(ciphertext, levels);
    }

    virtual void LevelReduceInternalInPlace(Ciphertext<Element>& ciphertext, size_t levels) const {
        VerifyLeveledSHEEnabled(__func__);
        m_LeveledSHE->LevelReduceInternalInPlace(ciphertext, levels);
    }

    virtual Ciphertext<Element> Compress(ConstCiphertext<Element>& ciphertext, size_t towersLeft,
                                         size_t noiseScaleDeg) const {
        VerifyLeveledSHEEnabled(__func__);
        return m_LeveledSHE->Compress(ciphertext, towersLeft, noiseScaleDeg);
    }

    virtual void AdjustLevelsInPlace(Ciphertext<Element>& ciphertext1, Ciphertext<Element>& ciphertext2) const {
        VerifyLeveledSHEEnabled(__func__);
        if (!ciphertext1)
            OPENFHE_THROW("Input ciphertext1 is nullptr");
        if (!ciphertext2)
            OPENFHE_THROW("Input ciphertext2 is nullptr");
        m_LeveledSHE->AdjustLevelsInPlace(ciphertext1, ciphertext2);
    }

    virtual void AdjustLevelsAndDepthInPlace(Ciphertext<Element>& ciphertext1, Ciphertext<Element>& ciphertext2) const {
        VerifyLeveledSHEEnabled(__func__);
        if (!ciphertext1)
            OPENFHE_THROW("Input ciphertext1 is nullptr");
        if (!ciphertext2)
            OPENFHE_THROW("Input ciphertext2 is nullptr");
        m_LeveledSHE->AdjustLevelsAndDepthInPlace(ciphertext1, ciphertext2);
    }

    virtual void AdjustLevelsAndDepthToOneInPlace(Ciphertext<Element>& ciphertext1,
                                                  Ciphertext<Element>& ciphertext2) const {
        VerifyLeveledSHEEnabled(__func__);
        if (!ciphertext1)
            OPENFHE_THROW("Input ciphertext1 is nullptr");
        if (!ciphertext2)
            OPENFHE_THROW("Input ciphertext2 is nullptr");
        m_LeveledSHE->AdjustLevelsAndDepthToOneInPlace(ciphertext1, ciphertext2);
    }

    /////////////////////////////////////////
    // Advanced SHE Wrapper
    /////////////////////////////////////////

    virtual Ciphertext<Element> EvalAddMany(const std::vector<Ciphertext<Element>>& ciphertextVec) const {
        VerifyAdvancedSHEEnabled(__func__);
        return m_AdvancedSHE->EvalAddMany(ciphertextVec);
    }

    virtual Ciphertext<Element> EvalAddManyInPlace(std::vector<Ciphertext<Element>>& ciphertextVec) const {
        VerifyAdvancedSHEEnabled(__func__);
        return m_AdvancedSHE->EvalAddManyInPlace(ciphertextVec);
    }

    virtual Ciphertext<Element> EvalMultMany(const std::vector<Ciphertext<Element>>& ciphertextVec,
                                             const std::vector<EvalKey<Element>>& evalKeyVec) const {
        VerifyAdvancedSHEEnabled(__func__);
        return m_AdvancedSHE->EvalMultMany(ciphertextVec, evalKeyVec);
    }

    /////////////////////////////////////
    // Advanced SHE LINEAR WEIGHTED SUM
    /////////////////////////////////////

    template <typename VectorDataType = double>
    Ciphertext<Element> EvalLinearWSum(std::vector<ReadOnlyCiphertext<Element>>& ciphertextVec,
                                       const std::vector<VectorDataType>& constantVec) const {
        VerifyAdvancedSHEEnabled(__func__);
        if (!ciphertextVec.size())
            OPENFHE_THROW("Input ciphertext vector is empty");
        return m_AdvancedSHE->EvalLinearWSum(ciphertextVec, constantVec);
    }

    template <typename VectorDataType = double>
    Ciphertext<Element> EvalLinearWSumMutable(std::vector<Ciphertext<Element>>& ciphertextVec,
                                              const std::vector<VectorDataType>& constantVec) const {
        VerifyAdvancedSHEEnabled(__func__);
        if (!ciphertextVec.size())
            OPENFHE_THROW("Input ciphertext vector is empty");
        return m_AdvancedSHE->EvalLinearWSumMutable(ciphertextVec, constantVec);
    }

    /////////////////////////////////////
    // Advanced SHE EVAL POLYNOMIAL
    /////////////////////////////////////

    template <typename VectorDataType = double>
    std::shared_ptr<seriesPowers<Element>> EvalPowers(ConstCiphertext<Element>& ciphertext,
                                                      const std::vector<VectorDataType>& coefficients) const {
        VerifyAdvancedSHEEnabled(__func__);
        return m_AdvancedSHE->EvalPowers(ciphertext, coefficients);
    }

    template <typename VectorDataType = double>
    Ciphertext<Element> EvalPoly(ConstCiphertext<Element>& ciphertext,
                                 const std::vector<VectorDataType>& coefficients) const {
        VerifyAdvancedSHEEnabled(__func__);
        return m_AdvancedSHE->EvalPoly(ciphertext, coefficients);
    }

    template <typename VectorDataType = double>
    Ciphertext<Element> EvalPolyWithPrecomp(std::shared_ptr<seriesPowers<Element>> powers,
                                            const std::vector<VectorDataType>& coefficients) const {
        VerifyAdvancedSHEEnabled(__func__);
        return m_AdvancedSHE->EvalPolyWithPrecomp(powers, coefficients);
    }

    template <typename VectorDataType = double>
    Ciphertext<Element> EvalPolyLinear(ConstCiphertext<Element>& ciphertext,
                                       const std::vector<VectorDataType>& coefficients) const {
        VerifyAdvancedSHEEnabled(__func__);
        return m_AdvancedSHE->EvalPolyLinear(ciphertext, coefficients);
    }

    template <typename VectorDataType = double>
    Ciphertext<Element> EvalPolyPS(ConstCiphertext<Element>& ciphertext,
                                   const std::vector<VectorDataType>& coefficients) const {
        VerifyAdvancedSHEEnabled(__func__);
        return m_AdvancedSHE->EvalPolyPS(ciphertext, coefficients);
    }

    /////////////////////////////////////
    // Advanced SHE EVAL CHEBYSHEV SERIES
    /////////////////////////////////////

    template <typename VectorDataType = double>
    std::shared_ptr<seriesPowers<Element>> EvalChebyPolys(ConstCiphertext<Element>& ciphertext,
                                                          const std::vector<VectorDataType>& coefficients, double a,
                                                          double b) const {
        VerifyAdvancedSHEEnabled(__func__);
        return m_AdvancedSHE->EvalChebyPolys(ciphertext, coefficients, a, b);
    }

    template <typename VectorDataType = double>
    Ciphertext<Element> EvalChebyshevSeries(ConstCiphertext<Element>& ciphertext,
                                            const std::vector<VectorDataType>& coefficients, double a, double b) const {
        VerifyAdvancedSHEEnabled(__func__);
        return m_AdvancedSHE->EvalChebyshevSeries(ciphertext, coefficients, a, b);
    }

    template <typename VectorDataType = double>
    Ciphertext<Element> EvalChebyshevSeriesWithPrecomp(std::shared_ptr<seriesPowers<Element>> polys,
                                                       const std::vector<VectorDataType>& coefficients) const {
        VerifyAdvancedSHEEnabled(__func__);
        return m_AdvancedSHE->EvalChebyshevSeriesWithPrecomp(polys, coefficients);
    }

    template <typename VectorDataType = double>
    Ciphertext<Element> EvalChebyshevSeriesLinear(ConstCiphertext<Element>& ciphertext,
                                                  const std::vector<VectorDataType>& coefficients, double a,
                                                  double b) const {
        VerifyAdvancedSHEEnabled(__func__);
        return m_AdvancedSHE->EvalChebyshevSeriesLinear(ciphertext, coefficients, a, b);
    }

    template <typename VectorDataType = double>
    Ciphertext<Element> EvalChebyshevSeriesPS(ConstCiphertext<Element>& ciphertext,
                                              const std::vector<VectorDataType>& coefficients, double a,
                                              double b) const {
        VerifyAdvancedSHEEnabled(__func__);
        return m_AdvancedSHE->EvalChebyshevSeriesPS(ciphertext, coefficients, a, b);
    }

    /////////////////////////////////////
    // Advanced SHE EVAL SUM
    /////////////////////////////////////

    /**
     * Generates the rotation keys needed by EvalSum via m_AdvancedSHE and tags each of them with the key tag of
     * privateKey.
     *
     * @param privateKey the secret key
     * @param levels number of RNS limbs to drop from the generated keys relative to full keys
     * @return map from automorphism index to key
     */
    virtual std::shared_ptr<std::map<uint32_t, EvalKey<Element>>> EvalSumKeyGen(const PrivateKey<Element> privateKey,
                                                                                uint32_t levels = 0) const;

    /**
     * Generates the rotation keys needed by EvalSumRows via m_AdvancedSHE and tags each of them with the key tag
     * of privateKey.
     *
     * @param privateKey the secret key
     * @param rowSize number of slots per row of the packed matrix
     * @param subringDim subring dimension (0 selects the cyclotomic order)
     * @param indices receives the automorphism indices the keys were generated for
     * @param levels number of RNS limbs to drop from the generated keys relative to full keys
     * @return map from automorphism index to key
     */
    virtual std::shared_ptr<std::map<uint32_t, EvalKey<Element>>> EvalSumRowsKeyGen(
            const PrivateKey<Element> privateKey, uint32_t rowSize, uint32_t subringDim, std::vector<uint32_t>& indices,
            uint32_t levels = 0) const;

    /**
     * Generates the rotation keys needed by EvalSumCols via m_AdvancedSHE and tags each of them with the key tag
     * of privateKey.
     *
     * @param privateKey the secret key
     * @param indices receives the automorphism indices the keys were generated for
     * @param levels number of RNS limbs to drop from the generated keys relative to full keys
     * @return map from automorphism index to key
     */
    virtual std::shared_ptr<std::map<uint32_t, EvalKey<Element>>> EvalSumColsKeyGen(
            const PrivateKey<Element> privateKey, std::vector<uint32_t>& indices, uint32_t levels = 0) const;

    virtual Ciphertext<Element> EvalSum(ConstCiphertext<Element> ciphertext, uint32_t batchSize,
                                        const std::map<uint32_t, EvalKey<Element>>& evalKeyMap) const {
        VerifyAdvancedSHEEnabled(__func__);
        if (!evalKeyMap.size())
            OPENFHE_THROW("Input evaluation key map is empty");
        return m_AdvancedSHE->EvalSum(ciphertext, batchSize, evalKeyMap);
    }

    virtual Ciphertext<Element> EvalSumRows(ConstCiphertext<Element>& ciphertext, uint32_t rowSize,
                                            const std::map<uint32_t, EvalKey<Element>>& evalKeyMap,
                                            uint32_t subringDim) const {
        VerifyAdvancedSHEEnabled(__func__);
        if (!evalKeyMap.size())
            OPENFHE_THROW("Input evaluation key map is empty");
        return m_AdvancedSHE->EvalSumRows(ciphertext, rowSize, evalKeyMap, subringDim);
    }

    virtual Ciphertext<Element> EvalSumCols(ConstCiphertext<Element>& ciphertext, uint32_t batchSize,
                                            const std::map<uint32_t, EvalKey<Element>>& evalKeyMap,
                                            const std::map<uint32_t, EvalKey<Element>>& rightEvalKeyMap) const {
        VerifyAdvancedSHEEnabled(__func__);
        if (!evalKeyMap.size())
            OPENFHE_THROW("Input first evaluation key map is empty");
        if (!rightEvalKeyMap.size())
            OPENFHE_THROW("Input second evaluation key map is empty");
        return m_AdvancedSHE->EvalSumCols(ciphertext, batchSize, evalKeyMap, rightEvalKeyMap);
    }

    /////////////////////////////////////
    // Advanced SHE EVAL INNER PRODUCT
    /////////////////////////////////////

    /**
     * Computes the inner product of two packed ciphertexts via m_AdvancedSHE after checking that the summation key
     * map is not empty and the relinearization key is not null; the result is tagged with the key tag of the
     * summation keys.
     *
     * @param ciphertext1 first operand
     * @param ciphertext2 second operand
     * @param batchSize number of slots to sum over
     * @param evalSumKeyMap rotation keys generated by EvalSumKeyGen
     * @param evalMultKey the relinearization key
     * @return ciphertext with the inner product in every slot
     */
    virtual Ciphertext<Element> EvalInnerProduct(ConstCiphertext<Element>& ciphertext1,
                                                 ConstCiphertext<Element>& ciphertext2, uint32_t batchSize,
                                                 const std::map<uint32_t, EvalKey<Element>>& evalSumKeyMap,
                                                 const EvalKey<Element> evalMultKey) const;

    virtual Ciphertext<Element> EvalInnerProduct(ConstCiphertext<Element>& ciphertext, ConstPlaintext& plaintext,
                                                 uint32_t batchSize,
                                                 const std::map<uint32_t, EvalKey<Element>>& evalSumKeyMap) const {
        VerifyAdvancedSHEEnabled(__func__);
        if (!evalSumKeyMap.size())
            OPENFHE_THROW("Input evaluation key map is empty");
        return m_AdvancedSHE->EvalInnerProduct(ciphertext, plaintext, batchSize, evalSumKeyMap);
    }

    virtual Ciphertext<Element> AddRandomNoise(ConstCiphertext<Element> ciphertext) const {
        VerifyAdvancedSHEEnabled(__func__);
        if (!ciphertext)
            OPENFHE_THROW("Input ciphertext is nullptr");
        return m_AdvancedSHE->AddRandomNoise(ciphertext);
    }

    virtual Ciphertext<Element> EvalMerge(const std::vector<Ciphertext<Element>>& ciphertextVec,
                                          const std::map<uint32_t, EvalKey<Element>>& evalKeyMap) const {
        VerifyAdvancedSHEEnabled(__func__);
        if (!evalKeyMap.size())
            OPENFHE_THROW("Input evaluation key map is empty");
        return m_AdvancedSHE->EvalMerge(ciphertextVec, evalKeyMap);
    }

    /////////////////////////////////////
    // Advanced SHE LINEAR TRANSFORMATION
    /////////////////////////////////////

    virtual std::vector<int32_t> FindLinearTransformRotationIndices(uint32_t slots, uint32_t dim1) const {
        VerifyAdvancedSHEEnabled(__func__);
        return m_AdvancedSHE->FindLinearTransformRotationIndices(slots, dim1);
    }

    virtual std::shared_ptr<LinearTransformPrecom> EvalLinearTransformPrecompute(
            const CryptoContextImpl<Element>& cc, const std::vector<std::vector<std::complex<double>>>& matrix,
            uint32_t dim1, uint32_t level) const {
        VerifyAdvancedSHEEnabled(__func__);
        return m_AdvancedSHE->EvalLinearTransformPrecompute(cc, matrix, dim1, level);
    }

    virtual Ciphertext<Element> EvalLinearTransform(ConstCiphertext<Element>& ciphertext,
                                                    const std::shared_ptr<LinearTransformPrecom>& precom) const {
        VerifyAdvancedSHEEnabled(__func__);
        return m_AdvancedSHE->EvalLinearTransform(ciphertext, precom);
    }

    /////////////////////////////////////////
    // MULTIPARTY WRAPPER
    /////////////////////////////////////////

    /**
     * Threshold key generation from the secret keys of several parties via m_Multiparty. Checks that the context
     * and the key vector are not empty and sets the key tag of the joint public key to that of the joint secret key.
     *
     * @param cc the crypto context
     * @param privateKeyVec secret keys of the participating parties
     * @param makeSparse use ring reduction (no longer supported)
     * @return the joint key pair
     */
    virtual KeyPair<Element> MultipartyKeyGen(CryptoContext<Element> cc,
                                              const std::vector<PrivateKey<Element>>& privateKeyVec, bool makeSparse);

    /**
     * Threshold key generation for one party given the joint public key of the previous parties, via m_Multiparty.
     * Checks that the context and the public key are not null and sets the key tag of the returned public key to
     * that of the returned secret key.
     *
     * @param cc the crypto context
     * @param publicKey joint public key of the prior parties
     * @param makeSparse use ring reduction (no longer supported)
     * @param PRE true if proxy re-encryption or the star topology is used in the multiparty protocol, in which case
     *        a fresh public key is generated instead of a joint one
     * @return this party's key pair
     */
    virtual KeyPair<Element> MultipartyKeyGen(CryptoContext<Element> cc, const PublicKey<Element> publicKey,
                                              bool makeSparse, bool PRE);

    /**
     * Computes a non-lead party's partial decryption via m_Multiparty after checking that the ciphertext has at
     * most two elements.
     *
     * @param ciphertext the ciphertext to partially decrypt
     * @param privateKey this party's secret key share
     * @return the partial decryption
     */
    virtual Ciphertext<Element> MultipartyDecryptMain(ConstCiphertext<Element>& ciphertext,
                                                      const PrivateKey<Element> privateKey) const;

    /**
     * Computes the lead party's partial decryption via m_Multiparty after checking that the ciphertext has at most
     * two elements.
     *
     * @param ciphertext the ciphertext to partially decrypt
     * @param privateKey the lead party's secret key share
     * @return the partial decryption
     */
    virtual Ciphertext<Element> MultipartyDecryptLead(ConstCiphertext<Element>& ciphertext,
                                                      const PrivateKey<Element> privateKey) const;

    virtual DecryptResult MultipartyDecryptFusion(const std::vector<Ciphertext<Element>>& ciphertextVec,
                                                  NativePoly* plaintext) const {
        VerifyMultipartyEnabled(__func__);
        return m_Multiparty->MultipartyDecryptFusion(ciphertextVec, plaintext);
    }

    virtual DecryptResult MultipartyDecryptFusion(const std::vector<Ciphertext<Element>>& ciphertextVec,
                                                  Poly* plaintext) const {
        VerifyMultipartyEnabled(__func__);
        return m_Multiparty->MultipartyDecryptFusion(ciphertextVec, plaintext);
    }

    /**
     * Generates this party's share of a key-switching key (used for joint relinearization keys) via m_Multiparty
     * and tags it with the key tag of newPrivateKey.
     *
     * @param oldPrivateKey this party's share of the original secret key
     * @param newPrivateKey this party's share of the new secret key
     * @param evalKey the key-switching key accumulated so far by the previous parties
     * @return the updated key-switching key
     */
    virtual EvalKey<Element> MultiKeySwitchGen(const PrivateKey<Element> oldPrivateKey,
                                               const PrivateKey<Element> newPrivateKey,
                                               const EvalKey<Element> evalKey) const;

    /**
     * Adds this party's share to the joint automorphism keys via m_Multiparty and tags every returned key with
     * keyId.
     *
     * @param privateKey this party's secret key share
     * @param evalAutoKeyMap automorphism keys accumulated so far by the previous parties
     * @param indexList automorphism indices to generate keys for
     * @param keyId key tag assigned to the returned keys
     * @return map from automorphism index to the updated key
     */
    virtual std::shared_ptr<std::map<uint32_t, EvalKey<Element>>> MultiEvalAutomorphismKeyGen(
            const PrivateKey<Element> privateKey,
            const std::shared_ptr<std::map<uint32_t, EvalKey<Element>>> evalAutoKeyMap,
            const std::vector<uint32_t>& indexList, const std::string& keyId);

    /**
     * Adds this party's share to the joint rotation keys via m_Multiparty and tags every returned key with keyId.
     *
     * @param privateKey this party's secret key share
     * @param evalAutoKeyMap rotation keys accumulated so far by the previous parties
     * @param indexList rotation indices to generate keys for
     * @param keyId key tag assigned to the returned keys
     * @return map from automorphism index to the updated key
     */
    virtual std::shared_ptr<std::map<uint32_t, EvalKey<Element>>> MultiEvalAtIndexKeyGen(
            const PrivateKey<Element> privateKey,
            const std::shared_ptr<std::map<uint32_t, EvalKey<Element>>> evalAutoKeyMap,
            const std::vector<int32_t>& indexList, const std::string& keyId);

    /**
     * Adds this party's share to the joint EvalSum keys via m_Multiparty and tags every returned key with keyId.
     *
     * @param privateKey this party's secret key share
     * @param evalSumKeyMap summation keys accumulated so far by the previous parties
     * @param keyId key tag assigned to the returned keys
     * @return map from automorphism index to the updated key
     */
    virtual std::shared_ptr<std::map<uint32_t, EvalKey<Element>>> MultiEvalSumKeyGen(
            const PrivateKey<Element> privateKey,
            const std::shared_ptr<std::map<uint32_t, EvalKey<Element>>> evalSumKeyMap, const std::string& keyId = "");

    /**
     * Adds two evaluation (key-switching) key shares via m_Multiparty and tags the sum with keyId.
     *
     * @param evalKey1 first key share
     * @param evalKey2 second key share
     * @param keyId key tag assigned to the result
     * @return the summed key
     */
    virtual EvalKey<Element> MultiAddEvalKeys(EvalKey<Element> evalKey1, EvalKey<Element> evalKey2,
                                              const std::string& keyId);

    /**
     * Multiplies an evaluation key by this party's secret key share (a step of the joint relinearization key
     * generation) via m_Multiparty and tags the result with keyId.
     *
     * @param privateKey this party's secret key share
     * @param evalKey the evaluation key to multiply
     * @param keyId key tag assigned to the result
     * @return the resulting key
     */
    virtual EvalKey<Element> MultiMultEvalKey(PrivateKey<Element> privateKey, EvalKey<Element> evalKey,
                                              const std::string& keyId);

    /**
     * Adds two maps of EvalSum key shares index by index via m_Multiparty and tags every resulting key with keyId.
     *
     * @param evalSumKeyMap1 first map of key shares
     * @param evalSumKeyMap2 second map of key shares
     * @param keyId key tag assigned to the resulting keys
     * @return map from automorphism index to the summed key
     */
    virtual std::shared_ptr<std::map<uint32_t, EvalKey<Element>>> MultiAddEvalSumKeys(
            const std::shared_ptr<std::map<uint32_t, EvalKey<Element>>> evalSumKeyMap1,
            const std::shared_ptr<std::map<uint32_t, EvalKey<Element>>> evalSumKeyMap2, const std::string& keyId);

    /**
     * Adds two maps of automorphism key shares index by index via m_Multiparty and tags every resulting key with
     * keyId.
     *
     * @param evalSumKeyMap1 first map of key shares
     * @param evalSumKeyMap2 second map of key shares
     * @param keyId key tag assigned to the resulting keys
     * @return map from automorphism index to the summed key
     */
    virtual std::shared_ptr<std::map<uint32_t, EvalKey<Element>>> MultiAddEvalAutomorphismKeys(
            const std::shared_ptr<std::map<uint32_t, EvalKey<Element>>> evalSumKeyMap1,
            const std::shared_ptr<std::map<uint32_t, EvalKey<Element>>> evalSumKeyMap2, const std::string& keyId);

    /**
     * Adds two public key shares via m_Multiparty and tags the joint public key with keyId.
     *
     * @param publicKey1 first public key share
     * @param publicKey2 second public key share
     * @param keyId key tag assigned to the result
     * @return the joint public key
     */
    virtual PublicKey<Element> MultiAddPubKeys(PublicKey<Element> publicKey1, PublicKey<Element> publicKey2,
                                               const std::string& keyId);

    /**
     * Adds two relinearization key shares via m_Multiparty and tags the sum with keyId.
     *
     * @param evalKey1 first relinearization key share
     * @param evalKey2 second relinearization key share
     * @param keyId key tag assigned to the result
     * @return the joint relinearization key
     */
    virtual EvalKey<Element> MultiAddEvalMultKeys(EvalKey<Element> evalKey1, EvalKey<Element> evalKey2,
                                                  const std::string& keyId);

    Ciphertext<Element> IntBootAdjustScale(ConstCiphertext<Element>& ciphertext) const {
        VerifyMultipartyEnabled(__func__);
        return m_Multiparty->IntBootAdjustScale(ciphertext);
    }

    Ciphertext<Element> IntBootDecrypt(const PrivateKey<Element> privateKey,
                                       ConstCiphertext<Element>& ciphertext) const {
        VerifyMultipartyEnabled(__func__);
        return m_Multiparty->IntBootDecrypt(privateKey, ciphertext);
    }

    Ciphertext<Element> IntBootEncrypt(const PublicKey<Element> publicKey, ConstCiphertext<Element>& ciphertext) const {
        VerifyMultipartyEnabled(__func__);
        return m_Multiparty->IntBootEncrypt(publicKey, ciphertext);
    }

    Ciphertext<Element> IntBootAdd(ConstCiphertext<Element> ciphertext1, ConstCiphertext<Element>& ciphertext2) const {
        VerifyMultipartyEnabled(__func__);
        return m_Multiparty->IntBootAdd(ciphertext1, ciphertext2);
    }

    Ciphertext<Element> IntMPBootAdjustScale(ConstCiphertext<Element>& ciphertext) const {
        VerifyMultipartyEnabled(__func__);
        return m_Multiparty->IntMPBootAdjustScale(ciphertext);
    }

    Ciphertext<Element> IntMPBootRandomElementGen(std::shared_ptr<CryptoParametersCKKSRNS> cryptoParameters,
                                                  const PublicKey<Element> publicKey) const {
        VerifyMultipartyEnabled(__func__);
        return m_Multiparty->IntMPBootRandomElementGen(cryptoParameters, publicKey);
    }

    Ciphertext<Element> IntMPBootRandomElementGen(std::shared_ptr<CryptoParametersCKKSRNS> cryptoParameters,
                                                  ConstCiphertext<Element>& ciphertext) const {
        VerifyMultipartyEnabled(__func__);
        return m_Multiparty->IntMPBootRandomElementGen(cryptoParameters, ciphertext);
    }

    std::vector<Ciphertext<Element>> IntMPBootDecrypt(const PrivateKey<Element> privateKey,
                                                      ConstCiphertext<Element> ciphertext,
                                                      ConstCiphertext<Element> a) const {
        VerifyMultipartyEnabled(__func__);
        return m_Multiparty->IntMPBootDecrypt(privateKey, ciphertext, a);
    }

    std::vector<Ciphertext<Element>> IntMPBootAdd(std::vector<std::vector<Ciphertext<Element>>>& sharesPairVec) const {
        VerifyMultipartyEnabled(__func__);
        return m_Multiparty->IntMPBootAdd(sharesPairVec);
    }

    Ciphertext<Element> IntMPBootEncrypt(const PublicKey<Element> publicKey,
                                         const std::vector<Ciphertext<Element>>& sharesPair,
                                         ConstCiphertext<Element>& a, ConstCiphertext<Element>& ciphertext) const {
        VerifyMultipartyEnabled(__func__);
        return m_Multiparty->IntMPBootEncrypt(publicKey, sharesPair, a, ciphertext);
    }

    // FHE METHODS

    // TODO Andrey: do we need this method?
    //  const std::shared_ptr<PKEBase<Element>> getAlgorithm() const { return m_PKE; }

    void EvalBootstrapSetup(const CryptoContextImpl<Element>& cc, const std::vector<uint32_t>& levelBudget = {5, 4},
                            const std::vector<uint32_t>& dim1 = {0, 0}, uint32_t slots = 0,
                            uint32_t correctionFactor = 0, bool precompute = true, bool BTSlotsEncoding = false) {
        VerifyFHEEnabled(__func__);
        m_FHE->EvalBootstrapSetup(cc, levelBudget, dim1, slots, correctionFactor, precompute, BTSlotsEncoding);
    }

    // Cache teardown is best-effort and must stay noexcept: a scheme that never enabled the
    // feature simply holds nothing to clear, so these are no-ops rather than errors.
    /**
     * Drops the bootstrapping precomputations cached by the FHE object; a no-op if FHE has not been enabled.
     */
    void ClearBootstrapPrecom() noexcept {
        if (m_FHE)
            m_FHE->ClearBootstrapPrecom();
    }

    /**
     * Drops the scheme-switching precomputations cached by the scheme-switching object; a no-op if SCHEMESWITCH has
     * not been enabled.
     */
    void ClearSchemeSwitchPrecom() noexcept {
        if (m_SchemeSwitch)
            m_SchemeSwitch->ClearSchemeSwitchPrecom();
    }

    std::shared_ptr<std::map<uint32_t, EvalKey<Element>>> EvalBootstrapKeyGen(const PrivateKey<Element> privateKey,
                                                                              uint32_t slots) {
        VerifyFHEEnabled(__func__);
        return m_FHE->EvalBootstrapKeyGen(privateKey, slots);
    }

    std::vector<uint32_t> EvalBootstrapKeyMapIndices(const CryptoContext<Element>& cc, uint32_t slots) {
        VerifyFHEEnabled(__func__);
        return m_FHE->EvalBootstrapKeyMapIndices(cc, slots);
    }

    void EvalBootstrapPrecompute(const CryptoContextImpl<Element>& cc, uint32_t slots = 0) {
        VerifyFHEEnabled(__func__);
        m_FHE->EvalBootstrapPrecompute(cc, slots);
    }

    Ciphertext<Element> EvalBootstrap(ConstCiphertext<Element>& ciphertext, uint32_t numIterations = 1,
                                      uint32_t precision = 0, bool correctionApplied = false) const {
        VerifyFHEEnabled(__func__);
        return m_FHE->EvalBootstrap(ciphertext, numIterations, precision, correctionApplied);
    }

    Ciphertext<Element> EvalBootstrapStCFirst(ConstCiphertext<Element>& ciphertext, uint32_t numIterations = 1,
                                              uint32_t precision = 0) const {
        VerifyFHEEnabled(__func__);
        return m_FHE->EvalBootstrapStCFirst(ciphertext, numIterations, precision);
    }

    void EvalFEFuncBootstrapSetup(const CryptoContextImpl<Element>& cc,
                                  const std::vector<uint32_t>& levelBudget = {5, 4},
                                  const std::vector<uint32_t>& dim1 = {0, 0}, uint32_t slots = 0) {
        VerifyFHEEnabled(__func__);
        m_FHE->EvalFEFuncBootstrapSetup(cc, levelBudget, dim1, slots);
    }

    Ciphertext<Element> EvalFEFuncBootstrap(ConstCiphertext<Element>& ciphertext,
                                            const std::vector<std::complex<double>>& coefficients) const {
        VerifyFHEEnabled(__func__);
        return m_FHE->EvalFEFuncBootstrap(ciphertext, coefficients);
    }

    std::shared_ptr<seriesPowers<Element>> EvalFEFuncBootstrapPrecompute(
            ConstCiphertext<Element>& ciphertext, const std::vector<std::complex<double>>& coefficients) const {
        VerifyFHEEnabled(__func__);
        return m_FHE->EvalFEFuncBootstrapPrecompute(ciphertext, coefficients);
    }

    Ciphertext<Element> EvalFEFuncBootstrapWithPrecomp(const std::shared_ptr<seriesPowers<Element>>& powers,
                                                       const std::vector<std::complex<double>>& coefficients) const {
        VerifyFHEEnabled(__func__);
        return m_FHE->EvalFEFuncBootstrapWithPrecomp(powers, coefficients);
    }

    template <typename VectorDataType>
    void EvalFBTSetup(const CryptoContextImpl<Element>& cc, const std::vector<VectorDataType>& coeffs,
                      uint32_t numSlots, const BigInteger& PIn, const BigInteger& POut, const BigInteger& Bigq,
                      const PublicKey<DCRTPoly>& pubKey, const std::vector<uint32_t>& dim1,
                      const std::vector<uint32_t>& levelBudget, uint32_t lvlsAfterBoot = 0,
                      uint32_t depthLeveledComputation = 0, size_t order = 1, uint32_t numValues = 0) {
        VerifyFHEEnabled(__func__);
        m_FHE->EvalFBTSetup(cc, coeffs, numSlots, PIn, POut, Bigq, pubKey, dim1, levelBudget, lvlsAfterBoot,
                            depthLeveledComputation, order, numValues);
    }

    template <typename VectorDataType>
    Ciphertext<Element> EvalFBT(ConstCiphertext<Element>& ciphertext, const std::vector<VectorDataType>& coeffs,
                                uint32_t digitBitSize, const BigInteger& initialScaling, uint64_t postScaling,
                                uint32_t levelToReduce = 0, size_t order = 1) {
        VerifyFHEEnabled(__func__);
        return m_FHE->EvalFBT(ciphertext, coeffs, digitBitSize, initialScaling, postScaling, levelToReduce, order);
    }

    template <typename VectorDataType>
    Ciphertext<Element> EvalFBTNoDecoding(ConstCiphertext<Element>& ciphertext,
                                          const std::vector<VectorDataType>& coeffs, uint32_t digitBitSize,
                                          const BigInteger& initialScaling, size_t order = 1) {
        VerifyFHEEnabled(__func__);
        return m_FHE->EvalFBTNoDecoding(ciphertext, coeffs, digitBitSize, initialScaling, order);
    }

    Ciphertext<Element> EvalHomDecoding(ConstCiphertext<Element>& ciphertext, uint64_t postScaling,
                                        uint32_t levelToReduce = 0) {
        VerifyFHEEnabled(__func__);
        return m_FHE->EvalHomDecoding(ciphertext, postScaling, levelToReduce);
    }

    template <typename VectorDataType>
    std::shared_ptr<seriesPowers<Element>> EvalMVBPrecompute(ConstCiphertext<Element>& ciphertext,
                                                             const std::vector<VectorDataType>& coeffs,
                                                             uint32_t digitBitSize, const BigInteger& initialScaling,
                                                             size_t order = 1) {
        VerifyFHEEnabled(__func__);
        return m_FHE->EvalMVBPrecompute(ciphertext, coeffs, digitBitSize, initialScaling, order);
    }

    template <typename VectorDataType>
    Ciphertext<Element> EvalMVB(const std::shared_ptr<seriesPowers<Element>> ciphertexts,
                                const std::vector<VectorDataType>& coeffs, uint32_t digitBitSize, uint64_t postScaling,
                                uint32_t levelToReduce = 0, size_t order = 1) {
        VerifyFHEEnabled(__func__);
        return m_FHE->EvalMVB(ciphertexts, coeffs, digitBitSize, postScaling, levelToReduce, order);
    }

    template <typename VectorDataType>
    Ciphertext<Element> EvalMVBNoDecoding(const std::shared_ptr<seriesPowers<Element>> ciphertexts,
                                          const std::vector<VectorDataType>& coeffs, uint32_t digitBitSize,
                                          size_t order = 1) {
        VerifyFHEEnabled(__func__);
        return m_FHE->EvalMVBNoDecoding(ciphertexts, coeffs, digitBitSize, order);
    }

    template <typename VectorDataType>
    Ciphertext<Element> EvalHermiteTrigSeries(ConstCiphertext<Element>& ciphertext,
                                              const std::vector<std::complex<double>>& coefficientsCheb, double a,
                                              double b, const std::vector<VectorDataType>& coefficientsHerm,
                                              size_t precomp = 0) {
        VerifyFHEEnabled(__func__);
        return m_FHE->EvalHermiteTrigSeries(ciphertext, coefficientsCheb, a, b, coefficientsHerm, precomp);
    }

    uint32_t GetCKKSBootCorrectionFactor() {
        VerifyFHEEnabled(__func__);
        return m_FHE->GetCKKSBootCorrectionFactor();
    }

    uint32_t GetCKKSBootCorrection(const std::shared_ptr<CryptoParametersBase<Element>>& cryptoParams) const {
        VerifyFHEEnabled(__func__);
        return m_FHE->GetCKKSBootCorrection(cryptoParams);
    }

    void SetCKKSBootCorrectionFactor(uint32_t cf) {
        VerifyFHEEnabled(__func__);
        return m_FHE->SetCKKSBootCorrectionFactor(cf);
    }

    // SCHEMESWITCHING methods

    LWEPrivateKey EvalCKKStoFHEWSetup(const SchSwchParams& params) {
        VerifySchemeSwitchEnabled(__func__);
        return m_SchemeSwitch->EvalCKKStoFHEWSetup(params);
    }

    std::shared_ptr<std::map<uint32_t, EvalKey<Element>>> EvalCKKStoFHEWKeyGen(const KeyPair<Element>& keyPair,
                                                                               ConstLWEPrivateKey& lwesk) {
        VerifySchemeSwitchEnabled(__func__);
        return m_SchemeSwitch->EvalCKKStoFHEWKeyGen(keyPair, lwesk);
    }

    void EvalCKKStoFHEWPrecompute(const CryptoContextImpl<Element>& cc, double scale = 1.0) {
        VerifySchemeSwitchEnabled(__func__);
        return m_SchemeSwitch->EvalCKKStoFHEWPrecompute(cc, scale);
    }

    std::vector<std::shared_ptr<LWECiphertextImpl>> EvalCKKStoFHEW(ConstCiphertext<Element>& ciphertext,
                                                                   uint32_t numCtxts = 0) {
        VerifySchemeSwitchEnabled(__func__);
        return m_SchemeSwitch->EvalCKKStoFHEW(ciphertext, numCtxts);
    }

    void EvalFHEWtoCKKSSetup(const CryptoContextImpl<Element>& ccCKKS, const std::shared_ptr<BinFHEContext>& ccLWE,
                             uint32_t numSlotsCKKS = 0, uint32_t logQ = 25) {
        VerifySchemeSwitchEnabled(__func__);
        m_SchemeSwitch->EvalFHEWtoCKKSSetup(ccCKKS, ccLWE, numSlotsCKKS, logQ);
    }

    std::shared_ptr<std::map<uint32_t, EvalKey<Element>>> EvalFHEWtoCKKSKeyGen(const KeyPair<Element>& keyPair,
                                                                               ConstLWEPrivateKey& lwesk,
                                                                               uint32_t numSlots = 0,
                                                                               uint32_t numCtxts = 0, uint32_t dim1 = 0,
                                                                               uint32_t L = 0) {
        VerifySchemeSwitchEnabled(__func__);
        return m_SchemeSwitch->EvalFHEWtoCKKSKeyGen(keyPair, lwesk, numSlots, numCtxts, dim1, L);
    }

    void EvalCompareSwitchPrecompute(const CryptoContextImpl<Element>& ccCKKS, uint32_t pLWE = 0,
                                     double scaleSign = 1.0, bool unit = false) {
        VerifySchemeSwitchEnabled(__func__);
        m_SchemeSwitch->EvalCompareSwitchPrecompute(ccCKKS, pLWE, scaleSign, unit);
    }

    Ciphertext<Element> EvalFHEWtoCKKS(std::vector<std::shared_ptr<LWECiphertextImpl>>& LWECiphertexts,
                                       uint32_t numCtxts = 0, uint32_t numSlots = 0, uint32_t p = 4, double pmin = 0.0,
                                       double pmax = 2.0, uint32_t dim1 = 0) const {
        VerifySchemeSwitchEnabled(__func__);
        return m_SchemeSwitch->EvalFHEWtoCKKS(LWECiphertexts, numCtxts, numSlots, p, pmin, pmax, dim1);
    }

    LWEPrivateKey EvalSchemeSwitchingSetup(const SchSwchParams& params) {
        VerifySchemeSwitchEnabled(__func__);
        return m_SchemeSwitch->EvalSchemeSwitchingSetup(params);
    }

    std::shared_ptr<std::map<uint32_t, EvalKey<Element>>> EvalSchemeSwitchingKeyGen(const KeyPair<Element>& keyPair,
                                                                                    ConstLWEPrivateKey& lwesk) {
        VerifySchemeSwitchEnabled(__func__);
        return m_SchemeSwitch->EvalSchemeSwitchingKeyGen(keyPair, lwesk);
    }

    Ciphertext<Element> EvalCompareSchemeSwitching(ConstCiphertext<Element>& ciphertext1,
                                                   ConstCiphertext<Element>& ciphertext2, uint32_t numCtxts = 0,
                                                   uint32_t numSlots = 0, uint32_t pLWE = 0, double scaleSign = 1.0,
                                                   bool unit = false) {
        VerifySchemeSwitchEnabled(__func__);
        return m_SchemeSwitch->EvalCompareSchemeSwitching(ciphertext1, ciphertext2, numCtxts, numSlots, pLWE, scaleSign,
                                                          unit);
    }

    std::vector<Ciphertext<Element>> EvalMinSchemeSwitching(ConstCiphertext<Element>& ciphertext,
                                                            PublicKey<Element> publicKey, uint32_t numValues = 0,
                                                            uint32_t numSlots = 0, uint32_t pLWE = 0,
                                                            double scaleSign = 1.0) {
        VerifySchemeSwitchEnabled(__func__);
        return m_SchemeSwitch->EvalMinSchemeSwitching(ciphertext, publicKey, numValues, numSlots, pLWE, scaleSign);
    }

    std::vector<Ciphertext<Element>> EvalMinSchemeSwitchingAlt(ConstCiphertext<Element>& ciphertext,
                                                               PublicKey<Element> publicKey, uint32_t numValues = 0,
                                                               uint32_t numSlots = 0, uint32_t pLWE = 0,
                                                               double scaleSign = 1.0) {
        VerifySchemeSwitchEnabled(__func__);
        return m_SchemeSwitch->EvalMinSchemeSwitchingAlt(ciphertext, publicKey, numValues, numSlots, pLWE, scaleSign);
    }

    std::vector<Ciphertext<Element>> EvalMaxSchemeSwitching(ConstCiphertext<Element>& ciphertext,
                                                            PublicKey<Element> publicKey, uint32_t numValues = 0,
                                                            uint32_t numSlots = 0, uint32_t pLWE = 0,
                                                            double scaleSign = 1.0) {
        VerifySchemeSwitchEnabled(__func__);
        return m_SchemeSwitch->EvalMaxSchemeSwitching(ciphertext, publicKey, numValues, numSlots, pLWE, scaleSign);
    }

    std::vector<Ciphertext<Element>> EvalMaxSchemeSwitchingAlt(ConstCiphertext<Element>& ciphertext,
                                                               PublicKey<Element> publicKey, uint32_t numValues = 0,
                                                               uint32_t numSlots = 0, uint32_t pLWE = 0,
                                                               double scaleSign = 1.0) {
        VerifySchemeSwitchEnabled(__func__);
        return m_SchemeSwitch->EvalMaxSchemeSwitchingAlt(ciphertext, publicKey, numValues, numSlots, pLWE, scaleSign);
    }

    std::shared_ptr<lbcrypto::BinFHEContext> GetBinCCForSchemeSwitch() {
        VerifySchemeSwitchEnabled(__func__);
        return m_SchemeSwitch->GetBinCCForSchemeSwitch();
    }

    void SetBinCCForSchemeSwitch(std::shared_ptr<lbcrypto::BinFHEContext> ccLWE) {
        VerifySchemeSwitchEnabled(__func__);
        m_SchemeSwitch->SetBinCCForSchemeSwitch(ccLWE);
    }

    Ciphertext<Element> GetSwkFC() {
        VerifySchemeSwitchEnabled(__func__);
        return m_SchemeSwitch->GetSwkFC();
    }

    void SetSwkFC(Ciphertext<Element> FHEWtoCKKSswk) {
        VerifySchemeSwitchEnabled(__func__);
        m_SchemeSwitch->SetSwkFC(FHEWtoCKKSswk);
    }

    /**
     * Serializes the scheme: only the FHE and scheme-switching objects (which carry precomputed data) and the mask
     * of enabled features are written; the other family objects are stateless and are recreated by Enable() on
     * load.
     *
     * @param ar the archive to write to
     * @param version serialized version of the object
     */
    template <class Archive>
    void save(Archive& ar, std::uint32_t const version) const {
        // TODO (dsuponit): should we serialize all feature pointers???
        // if (IsFeatureEnabled()) {
        // }
        // ar(::cereal::make_nvp("params", m_ParamsGen));
        // ar(::cereal::make_nvp("pke", m_PKE));
        // ar(::cereal::make_nvp("keyswitch", m_KeySwitch));
        // ar(::cereal::make_nvp("pre", m_PRE));
        // ar(::cereal::make_nvp("lvldshe", m_LeveledSHE));
        // ar(::cereal::make_nvp("advshe", m_AdvancedSHE));
        ar(::cereal::make_nvp("fhe", m_FHE));
        ar(::cereal::make_nvp("schswitch", m_SchemeSwitch));
        ar(::cereal::make_nvp("enabled", GetEnabled()));
    }

    /**
     * Deserializes the scheme: reads the FHE and scheme-switching objects, tolerating archives written before
     * these fields existed (JSON encoding only; the fields are then left null), then re-enables every feature in
     * the serialized mask through Enable().
     *
     * @param ar the archive to read from
     * @param version serialized version of the object; must not exceed SerializedVersion()
     */
    template <class Archive>
    void load(Archive& ar, std::uint32_t const version) {
        if (version > SerializedVersion()) {
            OPENFHE_THROW("serialized object version " + std::to_string(version) +
                          " is from a later version of the library");
        }

        // ar(::cereal::make_nvp("params", m_ParamsGen));
        // ar(::cereal::make_nvp("pke", m_PKE));
        // ar(::cereal::make_nvp("keyswitch", m_KeySwitch));
        // ar(::cereal::make_nvp("pre", m_PRE));
        // ar(::cereal::make_nvp("lvldshe", m_LeveledSHE));
        // ar(::cereal::make_nvp("advshe", m_AdvancedSHE));

        // try-catch is used for backwards compatibility down to 1.0.x
        // only works for JSON encoding
        // m_FHE was added in v1.1.2
        try {
            ar(::cereal::make_nvp("fhe", m_FHE));
        } catch (cereal::Exception&) {
            m_FHE = nullptr;
        }

        // try-catch is used for backwards compatibility down to 1.0.x
        // only works for JSON encoding
        // m_SchemeSwitch was added in v1.1.3
        try {
            ar(::cereal::make_nvp("schswitch", m_SchemeSwitch));
        } catch (cereal::Exception&) {
            m_SchemeSwitch = nullptr;
        }

        uint32_t enabled = 0;
        ar(::cereal::make_nvp("enabled", enabled));
        Enable(enabled);
    }

    virtual std::string SerializedObjectName() const {
        return "SchemeBase";
    }

    static uint32_t SerializedVersion() {
        return 1;
    }

    //=================================================================================================================
    // Functions to check enabled features in the cryptocontext
    //=================================================================================================================
    /**
     * @brief VerifyAdvancedSHEEnabled is to check if Enable(ADVANCEDSHE) has been called and if it has not
     *        it will throw an exception
     * @param functionName is the calling function name. __func__ can be used instead
     */
    inline void VerifyAdvancedSHEEnabled(const std::string& functionName) const {
        if (m_AdvancedSHE == nullptr) {
            std::string errMsg = std::string(functionName) +
                                 " operation has not been enabled. Enable(ADVANCEDSHE) must be called to enable it.";
            OPENFHE_THROW(errMsg);
        }
    }
    /**
     * @brief VerifyMultipartyEnabled is to check if Enable(MULTIPARTY) has been called and if it has not
     *        it will throw an exception
     * @param functionName is the calling function name. __func__ can be used instead
     */
    inline void VerifyMultipartyEnabled(const std::string& functionName) const {
        if (m_Multiparty == nullptr) {
            std::string errMsg = std::string(functionName) +
                                 " operation has not been enabled. Enable(MULTIPARTY) must be called to enable it.";
            OPENFHE_THROW(errMsg);
        }
    }
    /**
     * @brief VerifyLeveledSHEEnabled is to check if Enable(LEVELEDSHE) has been called and if it has not
     *        it will throw an exception
     * @param functionName is the calling function name. __func__ can be used instead
     */
    inline void VerifyLeveledSHEEnabled(const std::string& functionName) const {
        if (m_LeveledSHE == nullptr) {
            std::string errMsg = std::string(functionName) +
                                 " operation has not been enabled. Enable(LEVELEDSHE) must be called to enable it.";
            OPENFHE_THROW(errMsg);
        }
    }
    /**
     * @brief VerifyPKEEnabled is to check if Enable(PKE) has been called and if it has not
     *        it will throw an exception
     * @param functionName is the calling function name. __func__ can be used instead
     */
    inline void VerifyPKEEnabled(const std::string& functionName) const {
        if (m_PKE == nullptr) {
            std::string errMsg = std::string(functionName) +
                                 " operation has not been enabled. Enable(PKE) must be called to enable it.";
            OPENFHE_THROW(errMsg);
        }
    }
    /**
     * @brief VerifyPREEnabled is to check if Enable(PRE) has been called and if it has not
     *        it will throw an exception
     * @param functionName is the calling function name. __func__ can be used instead
     */
    inline void VerifyPREEnabled(const std::string& functionName) const {
        if (m_PRE == nullptr) {
            std::string errMsg = std::string(functionName) +
                                 " operation has not been enabled. Enable(PRE) must be called to enable it.";
            OPENFHE_THROW(errMsg);
        }
    }
    /**
     * @brief VerifyKeySwitchEnabled is to check if Enable(KEYSWITCH) has been called and if it has not
     *        it will throw an exception
     * @param functionName is the calling function name. __func__ can be used instead
     */
    inline void VerifyKeySwitchEnabled(const std::string& functionName) const {
        if (m_KeySwitch == nullptr) {
            std::string errMsg = std::string(functionName) +
                                 " operation has not been enabled. Enable(KEYSWITCH) must be called to enable it.";
            OPENFHE_THROW(errMsg);
        }
    }
    /**
     * @brief VerifyFHEEnabled is to check if Enable(FHE) has been called and if it has not
     *        it will throw an exception
     * @param functionName is the calling function name. __func__ can be used instead
     */
    inline void VerifyFHEEnabled(const std::string& functionName) const {
        if (m_FHE == nullptr) {
            std::string errMsg = std::string(functionName) +
                                 " operation has not been enabled. Enable(FHE) must be called to enable it.";
            OPENFHE_THROW(errMsg);
        }
    }

    /**
     * @brief VerifySchemeSwitchEnabled is to check if Enable(SCHEMESWITCH) has been called and if it has not
     *        it will throw an exception
     * @param functionName is the calling function name. __func__ can be used instead
     */
    inline void VerifySchemeSwitchEnabled(const std::string& functionName) const {
        if (m_SchemeSwitch == nullptr) {
            std::string errMsg = std::string(functionName) +
                                 " operation has not been enabled. Enable(SCHEMESWITCH) must be called to enable it.";
            OPENFHE_THROW(errMsg);
        }
    }

    /**
     * Prints the dynamic type of the scheme and, for every family, the dynamic type of the implementing object or
     * "none" if the family is not enabled.
     *
     * @param out the output stream
     * @param s the scheme to print
     * @return the output stream
     */
    friend std::ostream& operator<<(std::ostream& out, const SchemeBase<Element>& s) {
        out << typeid(s).name() << ":";
        out << " ParamsGen " << (s.m_ParamsGen == 0 ? "none" : typeid(*s.m_ParamsGen).name());
        out << ", PKE " << (s.m_PKE == 0 ? "none" : typeid(*s.m_PKE).name());
        out << ", KeySwitch " << (s.m_KeySwitch == 0 ? "none" : typeid(*s.m_KeySwitch).name());
        out << ", PRE " << (s.m_PRE == 0 ? "none" : typeid(*s.m_PRE).name());
        out << ", LeveledSHE " << (s.m_LeveledSHE == 0 ? "none" : typeid(*s.m_LeveledSHE).name());
        out << ", AdvancedSHE " << (s.m_AdvancedSHE == 0 ? "none" : typeid(*s.m_AdvancedSHE).name());
        out << ", Multiparty " << (s.m_Multiparty == 0 ? "none" : typeid(*s.m_Multiparty).name());
        out << ", FHE " << (s.m_FHE == 0 ? "none" : typeid(*s.m_FHE).name());
        out << ", SchemeSwitch " << (s.m_SchemeSwitch == 0 ? "none" : typeid(*s.m_SchemeSwitch).name());
        return out;
    }

  protected:
    /** parameter generation; set by the concrete scheme's constructor */
    std::shared_ptr<ParameterGenerationBase<Element>> m_ParamsGen;
    /** key generation, encryption and decryption; set by Enable(PKE) */
    std::shared_ptr<PKEBase<Element>> m_PKE;
    /** key switching; set by Enable(KEYSWITCH) */
    std::shared_ptr<KeySwitchBase<Element>> m_KeySwitch;
    /** proxy re-encryption; set by Enable(PRE) */
    std::shared_ptr<PREBase<Element>> m_PRE;
    /** leveled homomorphic arithmetic; set by Enable(LEVELEDSHE) */
    std::shared_ptr<LeveledSHEBase<Element>> m_LeveledSHE;
    /** polynomial evaluation, summation and inner products; set by Enable(ADVANCEDSHE) */
    std::shared_ptr<AdvancedSHEBase<Element>> m_AdvancedSHE;
    /** threshold key generation and decryption; set by Enable(MULTIPARTY) */
    std::shared_ptr<MultipartyBase<Element>> m_Multiparty;
    /** CKKS bootstrapping and functional bootstrapping; set by Enable(FHE) */
    std::shared_ptr<FHEBase<Element>> m_FHE;
    /** CKKS <-> FHEW scheme switching; set by Enable(SCHEMESWITCH) */
    std::shared_ptr<FHEBase<Element>> m_SchemeSwitch;

    /**
     * Throws an exception if the ciphertext has more than two elements, since multiparty decryption requires a
     * relinearized ciphertext. The remaining (macro-supplied) parameters identify the caller for the error message.
     *
     * @param ciphertext the ciphertext to check
     */
    inline void CheckMultipartyDecryptCompatibility(ConstCiphertext<Element>& ciphertext, CALLER_INFO_ARGS_HDR) const {
        if (ciphertext->NumberCiphertextElements() > 2) {
            std::string errorMsg(std::string("ciphertext's number of elements is [") +
                                 std::to_string(ciphertext->NumberCiphertextElements()) +
                                 "]. Must be 2 or less for Multiparty Decryption." + CALLER_INFO);
            OPENFHE_THROW(errorMsg);
        }
    }
};

}  // namespace lbcrypto

#endif  // SRC_PKE_INCLUDE_SCHEMEBASE_BASE_SCHEME_H_
