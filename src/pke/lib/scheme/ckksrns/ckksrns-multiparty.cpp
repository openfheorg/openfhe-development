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
CKKS implementation. See https://eprint.iacr.org/2020/1118 for details.
 */

#include "scheme/ckksrns/ckksrns-multiparty.h"

#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "ciphertext.h"
#include "cryptocontext.h"
#include "scheme/ckksrns/ckksrns-cryptoparameters.h"
#include "scheme/ckksrns/ckksrns-decrypt-internal.h"

namespace lbcrypto {

// {Q} = {q_1,...,q_l}, original RNS basis
// {P} = {p_1,...,p_k}, extended RNS basis
struct RNSExtensionTables {
    std::shared_ptr<ILDCRTParams<BigInteger>> paramsQP;  // the whole RNS basis
    std::shared_ptr<ILDCRTParams<BigInteger>> paramsP;   // only the new RNS basis
    std::vector<NativeInteger> QHatInvModq;              // done
    std::vector<NativeInteger> QHatInvModqPrecon;        // done
    std::vector<std::vector<NativeInteger>> QHatModp;    // done
    std::vector<std::vector<NativeInteger>> alphaQModp;  // done
    std::vector<DoubleNativeInt> modpBarrettMu;          // done
    std::vector<double> qInv;                            // done
    Format resultFormat;
};

namespace {
// Threshold decryption share of a ciphertext with pending rescales: the share s_i * c1 (plus c0 for the lead party)
// is computed at the towers of the ciphertext, rescaled to noise scaling degree 1, and only then given its noise,
// which is calibrated for that degree. Rounding every share separately changes their sum by at most half the number
// of parties per coefficient. The noise is the one MultipartyRNS adds outside NOISE_FLOODING_MULTIPARTY mode, which
// is not supported for CKKS.
Ciphertext<DCRTPoly> RescaledDecryptionShare(ConstCiphertext<DCRTPoly>& ciphertext,
                                             const PrivateKey<DCRTPoly>& privateKey, uint32_t levels, bool lead) {
    const auto cryptoParams = std::dynamic_pointer_cast<CryptoParametersCKKSRNS>(privateKey->GetCryptoParameters());
    if (cryptoParams->GetMultipartyMode() == NOISE_FLOODING_MULTIPARTY)
        OPENFHE_THROW("NOISE_FLOODING_MULTIPARTY is not supported in CKKSRNS.");

    const std::vector<DCRTPoly>& cv = ciphertext->GetElements();
    const size_t sizeQl = cv[0].GetNumOfElements();
    DCRTPoly b = privateKey->GetPrivateElement().CloneTowers(0, sizeQl - 1) * cv[1];
    if (lead)
        b += cv[0];
    detail::RescaleDecryptionInPlaceCKKSRNS(b, *cryptoParams, levels);

    const bool flooding = cryptoParams->GetDecryptionNoiseMode() == NOISE_FLOODING_DECRYPT &&
                          cryptoParams->GetExecutionMode() == EXEC_EVALUATION;
    DCRTPoly noise = flooding ? DCRTPoly(cryptoParams->GetFloodingDiscreteGaussianGenerator(), b.GetParams(),
                                         Format::EVALUATION) :
                                DCRTPoly(DCRTPoly::DggType(NoiseFlooding::MP_SD), b.GetParams(), Format::EVALUATION);
    const auto ns = cryptoParams->GetNoiseScale();
    if (ns != 1)
        noise *= DCRTPoly::Integer(ns);
    b += noise;

    return detail::RescaledDecryptionCKKSRNS(ciphertext, levels, std::move(b));
}
}  // namespace

Ciphertext<DCRTPoly> MultipartyCKKSRNS::MultipartyDecryptMain(ConstCiphertext<DCRTPoly> ciphertext,
                                                              const PrivateKey<DCRTPoly> privateKey) const {
    const uint32_t levels = detail::PendingRescaleTowersCKKSRNS(ciphertext);
    if (levels == 0)
        return MultipartyRNS::MultipartyDecryptMain(ciphertext, privateKey);
    return RescaledDecryptionShare(ciphertext, privateKey, levels, false);
}

Ciphertext<DCRTPoly> MultipartyCKKSRNS::MultipartyDecryptLead(ConstCiphertext<DCRTPoly> ciphertext,
                                                              const PrivateKey<DCRTPoly> privateKey) const {
    const uint32_t levels = detail::PendingRescaleTowersCKKSRNS(ciphertext);
    if (levels == 0)
        return MultipartyRNS::MultipartyDecryptLead(ciphertext, privateKey);
    return RescaledDecryptionShare(ciphertext, privateKey, levels, true);
}

DecryptResult MultipartyCKKSRNS::MultipartyDecryptFusion(const std::vector<Ciphertext<DCRTPoly>>& ciphertextVec,
                                                         Poly* plaintext) const {
    const auto cryptoParams =
            std::dynamic_pointer_cast<CryptoParametersCKKSRNS>(ciphertextVec[0]->GetCryptoParameters());
    const std::vector<DCRTPoly>& cv0 = ciphertextVec[0]->GetElements();

    DCRTPoly b = cv0[0];
    for (size_t i = 1; i < ciphertextVec.size(); i++) {
        const std::vector<DCRTPoly>& cvi = ciphertextVec[i]->GetElements();
        b += cvi[0];
    }
    b.SetFormat(Format::COEFFICIENT);

    *plaintext = b.CRTInterpolate();

    //  size_t sizeQl = b.GetParams()->GetParams().size();
    //  if (sizeQl > 1) {
    //    *plaintext = b.CRTInterpolate();
    //  } else if (sizeQl == 1) {
    //    *plaintext = Poly(b.GetElementAtIndex(0), Format::COEFFICIENT);
    //  } else {
    //    OPENFHE_THROW(
    //        "Decryption failure: No towers left; consider increasing the depth.");
    //  }

    return DecryptResult(plaintext->GetLength());
}

DecryptResult MultipartyCKKSRNS::MultipartyDecryptFusion(const std::vector<Ciphertext<DCRTPoly>>& ciphertextVec,
                                                         NativePoly* plaintext) const {
    const auto cryptoParams =
            std::dynamic_pointer_cast<CryptoParametersCKKSRNS>(ciphertextVec[0]->GetCryptoParameters());

    const std::vector<DCRTPoly>& cv0 = ciphertextVec[0]->GetElements();

    DCRTPoly b = cv0[0];
    for (size_t i = 1; i < ciphertextVec.size(); i++) {
        const std::vector<DCRTPoly>& cvi = ciphertextVec[i]->GetElements();
        b += cvi[0];
    }
    b.SetFormat(Format::COEFFICIENT);

    //  const size_t sizeQl = b.GetParams()->GetParams().size();
    //  if (sizeQl == 1)
    //    *plaintext = b.GetElementAtIndex(0);
    //  else
    //    OPENFHE_THROW(
    //        "Decryption failure: No towers left; consider increasing the depth.");

    *plaintext = b.GetElementAtIndex(0);

    return DecryptResult(plaintext->GetLength());
}

Ciphertext<DCRTPoly> MultipartyCKKSRNS::IntMPBootAdjustScale(ConstCiphertext<DCRTPoly> ciphertext) const {
    if (ciphertext->NumberCiphertextElements() == 0)
        OPENFHE_THROW("No polynomials in the input ciphertext.");

    auto cc = ciphertext->GetCryptoContext();
    const auto cryptoParams = std::dynamic_pointer_cast<CryptoParametersCKKSRNS>(cc->GetCryptoParameters());

    auto st = cryptoParams->GetScalingTechnique();
    if (st == COMPOSITESCALINGAUTO || st == COMPOSITESCALINGMANUAL)
        OPENFHE_THROW("Current composite scaling implementation does not yet support interactive bootstrapping");

    auto compressionLevel = cryptoParams->GetMPIntBootCiphertextCompressionLevel();

    // Compress ctxt and reduce it to numPrimesToKeep towers
    // 1 is for the message itself (assuming 1 tower (60-bit) for msg)
    size_t scalingFactorBits = cc->GetEncodingParams()->GetPlaintextModulus();
    size_t firstModulusSize = ciphertext->GetElements()[0].GetAllElements()[0].GetParams()->GetModulus().GetMSB();
    size_t numTowersToKeep = (scalingFactorBits / firstModulusSize + 1) + compressionLevel;

    if (ciphertext->GetElements()[0].GetNumOfElements() < numTowersToKeep)
        OPENFHE_THROW("Not enough towers in the input polynomial.");

    if (st == FLEXIBLEAUTO || st == FLEXIBLEAUTOEXT) {
        auto ciphertextAdjusted = cc->Compress(ciphertext, numTowersToKeep + 1);

        uint32_t lvl = st == FLEXIBLEAUTO ? 0 : 1;
        double targetSF = cryptoParams->GetScalingFactorReal(lvl);
        double sourceSF = ciphertextAdjusted->GetScalingFactor();
        uint32_t numTowers = ciphertextAdjusted->GetElements()[0].GetNumOfElements();
        double modToDrop = cryptoParams->GetElementParams()->GetParams()[numTowers - 1]->GetModulus().ConvertToDouble();
        double adjustmentFactor = (targetSF / sourceSF) * (modToDrop / sourceSF);

        ciphertextAdjusted = cc->EvalMult(ciphertextAdjusted, adjustmentFactor);
        cc->GetScheme()->ModReduceInternalInPlace(ciphertextAdjusted, 1);
        ciphertextAdjusted->SetScalingFactor(targetSF);
        return ciphertextAdjusted;
    }

    return cc->Compress(ciphertext, numTowersToKeep);
}

Ciphertext<DCRTPoly> MultipartyCKKSRNS::IntMPBootRandomElementGen(std::shared_ptr<CryptoParametersCKKSRNS> params,
                                                                  const PublicKey<DCRTPoly> publicKey) const {
    typename DCRTPoly::DugType dug;
    DCRTPoly crp(dug, params->GetElementParams());
    crp.SetFormat(Format::EVALUATION);

    Ciphertext<DCRTPoly> outCtxt(std::make_shared<CiphertextImpl<DCRTPoly>>(publicKey));

    std::vector<DCRTPoly> crpElems;
    crpElems.push_back(std::move(crp));
    outCtxt->SetElements(std::move(crpElems));
    outCtxt->SetEncodingType(CKKS_PACKED_ENCODING);

    return outCtxt;
}

Ciphertext<DCRTPoly> MultipartyCKKSRNS::IntMPBootRandomElementGen(std::shared_ptr<CryptoParametersCKKSRNS> params,
                                                                  ConstCiphertext<DCRTPoly>& ciphertext) const {
    const auto& ctxtElems = ciphertext->GetElements();

    typename DCRTPoly::DugType dug;
    DCRTPoly crp(dug, ctxtElems[0].GetParams());
    crp.SetFormat(Format::EVALUATION);

    Ciphertext<DCRTPoly> outCtxt(std::make_shared<CiphertextImpl<DCRTPoly>>(*ciphertext));

    std::vector<DCRTPoly> crpElems;
    crpElems.push_back(std::move(crp));
    outCtxt->SetElements(std::move(crpElems));
    return outCtxt;
}

// Subroutines for Interactive Multi-Party Bootstrapping
// Calculating RNS parameters
void PrecomputeRNSExtensionTables(CryptoContext<DCRTPoly>& cc, uint32_t from, uint32_t to,
                                  RNSExtensionTables& rnsExtTables) {
    const auto elemParams = cc->GetCryptoParameters()->GetElementParams();

    std::vector<NativeInteger> moduliQ;
    moduliQ.reserve(from);
    std::vector<NativeInteger> moduliP;
    moduliP.reserve(to - from);

    for (size_t i = 0; i < from; i++)
        moduliQ.push_back(elemParams->GetParams()[i]->GetModulus());

    for (size_t i = from; i < to; i++)
        moduliP.push_back(elemParams->GetParams()[i]->GetModulus());

    size_t sizeQ = moduliQ.size();
    size_t sizeP = moduliP.size();
    BigInteger modulusQ(1);
    for (auto& it : moduliQ)
        modulusQ *= it;

    // CRT basis P: towers [from, to) of the element params (may be empty when no
    // extension is needed); QP: towers [0, to)
    auto towersP = (to > from) ? elemParams->GetParamPartition(from, to - 1) :
                                 std::vector<std::shared_ptr<ILDCRTParams<BigInteger>::ILNativeParams>>{};
    rnsExtTables.paramsP = std::make_shared<ILDCRTParams<BigInteger>>(elemParams->GetCyclotomicOrder(), towersP);
    rnsExtTables.paramsQP = std::make_shared<ILDCRTParams<BigInteger>>(*elemParams, to);

    rnsExtTables.QHatInvModq.resize(sizeQ);
    rnsExtTables.QHatInvModqPrecon.resize(sizeQ);
    for (uint32_t i = 0; i < sizeQ; i++) {
        BigInteger qi(moduliQ[i].ConvertToInt());
        BigInteger QHati = modulusQ / qi;
        rnsExtTables.QHatInvModq[i] = QHati.ModInverse(qi).Mod(qi).ConvertToInt();
        rnsExtTables.QHatInvModqPrecon[i] = rnsExtTables.QHatInvModq[i].PrepModMulConst(qi.ConvertToInt());
    }

    // compute the [Q/q_i]_{p_j}
    // used for homomorphic multiplication
    rnsExtTables.QHatModp.resize(sizeP, std::vector<NativeInteger>(sizeQ));
    for (uint32_t j = 0; j < sizeP; j++) {
        BigInteger pj(moduliP[j].ConvertToInt());
        for (uint32_t i = 0; i < sizeQ; i++) {
            BigInteger qi(moduliQ[i].ConvertToInt());
            BigInteger QHati = modulusQ / qi;
            rnsExtTables.QHatModp[j][i] = QHati.Mod(pj).ConvertToInt();
        }
    }

    // compute the [\alpha*Q]p_j for 0 <= alpha <= sizeQ
    // used for homomorphic multiplication
    rnsExtTables.alphaQModp.resize(sizeQ + 1, std::vector<NativeInteger>(sizeP));
    for (uint32_t j = 0; j < sizeP; j++) {
        BigInteger pj(moduliP[j].ConvertToInt());
        NativeInteger QModpj = modulusQ.Mod(pj).ConvertToInt();
        for (uint32_t i = 0; i < sizeQ + 1; i++) {
            rnsExtTables.alphaQModp[i][j] = QModpj.ModMul(NativeInteger(i), moduliP[j]);
        }
    }

    const auto BarrettBase128Bit(BigInteger(1).LShiftEq(128));
    rnsExtTables.modpBarrettMu.resize(sizeP);
    for (uint32_t j = 0; j < moduliP.size(); j++) {
        rnsExtTables.modpBarrettMu[j] = (BarrettBase128Bit / BigInteger(moduliP[j])).ConvertToInt<DoubleNativeInt>();
    }

    rnsExtTables.qInv.resize(sizeQ);
    for (size_t i = 0; i < sizeQ; i++) {
        rnsExtTables.qInv[i] = 1. / static_cast<double>(moduliQ[i].ConvertToInt());
    }
}

// Utility function to compute noisy multiplication ( sk * poly + noise )
// noise will not be added if IsZeroNoise is set to true (as in computing h_0,i)
DCRTPoly ComputeNoisyMult(CryptoContext<DCRTPoly>& cc, const DCRTPoly& sk, const DCRTPoly& poly, bool IsZeroNoise) {
    if (sk.GetNumOfElements() != poly.GetNumOfElements())
        OPENFHE_THROW("Number of towers in input polys does not match!");
    DCRTPoly res = sk * poly;
    if (false == IsZeroNoise) {
        const auto cryptoParams = std::dynamic_pointer_cast<CryptoParametersRNS>(cc->GetCryptoParameters());
        const DCRTPoly::DggType& dgg = cryptoParams->GetDiscreteGaussianGenerator();
        res += DCRTPoly(dgg, poly.GetParams(), Format::EVALUATION);
    }
    return res;
}

// Generate random mask
DCRTPoly GenerateMi(const DCRTPoly& c1, uint32_t maskBoundNumTowers) {
    // only the parameters of the first maskBoundNumTowers towers are needed here, not their contents
    auto params = std::make_shared<DCRTPoly::Params>(*c1.GetParams(), maskBoundNumTowers);

    typename DCRTPoly::DugType dug;
    return DCRTPoly(dug, params, Format::EVALUATION);
}

// Compute h_{0,i}
DCRTPoly GenerateMaskedDecryptionShare(CryptoContext<DCRTPoly>& cc, const PrivateKey<DCRTPoly> privateKey,
                                       const DCRTPoly& c1, DCRTPoly& Mi, uint32_t compressionLevel) {
    // reduce sk's numTowers to c1's numTowers
    DCRTPoly sk = privateKey->GetPrivateElement().CloneTowers(0, c1.GetAllElements().size() - 1);

    DCRTPoly maskedDecryptionShare = ComputeNoisyMult(cc, sk, c1, true);

    DCRTPoly MiCopy = Mi;

    // Init RNS parameters - we generate these params online as of now - should be cheap
    // Extending Mi parameters:
    RNSExtensionTables MiForDecryptionShareRNSExtTables;  // extending Mi from R_t to R_q
    PrecomputeRNSExtensionTables(cc, compressionLevel, c1.GetAllElements().size(), MiForDecryptionShareRNSExtTables);

    MiCopy.ExpandCRTBasis(MiForDecryptionShareRNSExtTables.paramsQP, MiForDecryptionShareRNSExtTables.paramsP,
                          MiForDecryptionShareRNSExtTables.QHatInvModq,
                          MiForDecryptionShareRNSExtTables.QHatInvModqPrecon, MiForDecryptionShareRNSExtTables.QHatModp,
                          MiForDecryptionShareRNSExtTables.alphaQModp, MiForDecryptionShareRNSExtTables.modpBarrettMu,
                          MiForDecryptionShareRNSExtTables.qInv, EVALUATION);

    maskedDecryptionShare = maskedDecryptionShare - MiCopy;

    return maskedDecryptionShare;
}

// Compute h_{1,i}
DCRTPoly GenerateReEncryptionShare(CryptoContext<DCRTPoly>& cc, const PrivateKey<DCRTPoly> privateKey,
                                   ConstCiphertext<DCRTPoly> a, DCRTPoly& Mi, uint32_t compressionLevel) {
    DCRTPoly sk = privateKey->GetPrivateElement();
    auto negsk = sk.Negate();
    DCRTPoly reEncryptionShare = ComputeNoisyMult(cc, negsk, a->GetElements()[0], false);

    DCRTPoly MiCopy = Mi;
    // Init RNS parameters - we generate these params online as of now - should be cheap
    // Extending Mi parameters:
    RNSExtensionTables MiForReEncryptionShareRNSExtTables;  // extending Mi from R_t to R_Q
    PrecomputeRNSExtensionTables(cc, compressionLevel, a->GetElements()[0].GetAllElements().size(),
                                 MiForReEncryptionShareRNSExtTables);

    MiCopy.ExpandCRTBasis(
            MiForReEncryptionShareRNSExtTables.paramsQP, MiForReEncryptionShareRNSExtTables.paramsP,
            MiForReEncryptionShareRNSExtTables.QHatInvModq, MiForReEncryptionShareRNSExtTables.QHatInvModqPrecon,
            MiForReEncryptionShareRNSExtTables.QHatModp, MiForReEncryptionShareRNSExtTables.alphaQModp,
            MiForReEncryptionShareRNSExtTables.modpBarrettMu, MiForReEncryptionShareRNSExtTables.qInv, EVALUATION);
    reEncryptionShare = reEncryptionShare + MiCopy;

    return reEncryptionShare;
}

std::vector<Ciphertext<DCRTPoly>> MultipartyCKKSRNS::IntMPBootDecrypt(const PrivateKey<DCRTPoly> privateKey,
                                                                      ConstCiphertext<DCRTPoly> ciphertext,
                                                                      ConstCiphertext<DCRTPoly> a) const {
    // Generate maskedDecryptionShares: secretShare M_i and publicShare: s_i*c_1+e_{0,i} to compute h_{0,i}
    // Generate secretShare M_i \in R_{q*2^{\lambda}} where lambda is the security level
    // Calculate publicShare s_i*c_1 + e_{0,i} in R_{q*2^{\lambda}}
    // Calculate h_{0,i} = publicShare - secretShare

    auto cc = ciphertext->GetCryptoContext();
    const auto cryptoParams = std::dynamic_pointer_cast<CryptoParametersCKKSRNS>(cc->GetCryptoParameters());

    auto compressionLevel = cryptoParams->GetMPIntBootCiphertextCompressionLevel();

    auto& c1 = ciphertext->GetElements()[0];         // input ctxt must only include one element which is c1
    DCRTPoly Mi = GenerateMi(c1, compressionLevel);  // Mi is in NTT domain

    // Encryption to Share protocol to compute: h_{0,i}
    DCRTPoly mdsp = GenerateMaskedDecryptionShare(cc, privateKey, c1, Mi, compressionLevel);
    Ciphertext<DCRTPoly> maskedDecryptionShare(std::make_shared<CiphertextImpl<DCRTPoly>>(privateKey));
    std::vector<DCRTPoly> mdsElems;
    mdsElems.push_back(std::move(mdsp));
    maskedDecryptionShare->SetElements(std::move(mdsElems));

    // Generate reEncryptionShares: secretShare M_i (no need to recompute, use M_i from above)
    // and publicShare: -s_i*a + e_{1,i} in R_{Q}
    // Get screteShare M_i
    // Calculate publicShare: -s_i*a + e_{1,i}
    // // Calculate h_{1,i} = publicShare + secretShare

    // Shares to Encryption protocol to compute h_{1,i}
    DCRTPoly rsp = GenerateReEncryptionShare(cc, privateKey, a, Mi, compressionLevel);
    Ciphertext<DCRTPoly> reEncryptionShare(std::make_shared<CiphertextImpl<DCRTPoly>>(privateKey));
    std::vector<DCRTPoly> rsElems;
    rsElems.push_back(std::move(rsp));
    reEncryptionShare->SetElements(std::move(rsElems));

    std::vector<Ciphertext<DCRTPoly>> result = {maskedDecryptionShare, reEncryptionShare};

    return result;
}

std::vector<Ciphertext<DCRTPoly>> MultipartyCKKSRNS::IntMPBootAdd(
        std::vector<std::vector<Ciphertext<DCRTPoly>>>& sharesPairVec) const {
    if (sharesPairVec.size() == 0) {
        OPENFHE_THROW("No polynomials in input share(s).");
    }

    std::vector<Ciphertext<DCRTPoly>> result = sharesPairVec[0];
    for (size_t i = 1; i < sharesPairVec.size(); i++) {
        // h_0 = h_0,0 + h_0,i
        result[0]->GetElements()[0] = result[0]->GetElements()[0] + sharesPairVec[i][0]->GetElements()[0];
        // h_1 = h_1,0 + h_1,i
        result[1]->GetElements()[0] = result[1]->GetElements()[0] + sharesPairVec[i][1]->GetElements()[0];
    }

    return result;
}

Ciphertext<DCRTPoly> MultipartyCKKSRNS::IntMPBootEncrypt(const PublicKey<DCRTPoly> publicKey,
                                                         const std::vector<Ciphertext<DCRTPoly>>& sharesPair,
                                                         ConstCiphertext<DCRTPoly> a,
                                                         ConstCiphertext<DCRTPoly> ciphertext) const {
    if (ciphertext->NumberCiphertextElements() == 0) {
        OPENFHE_THROW("No polynomials in the input ciphertext.");
    }

    auto cc = ciphertext->GetCryptoContext();

    DCRTPoly c0Prime = ciphertext->GetElements()[0] + sharesPair[0]->GetElements()[0];
    // Init RNS parameters - we generate these params online as of now - should be cheap
    // Extending Mi parameters:
    RNSExtensionTables C0ForReEncryptRNSExtTables;  // extending c0 from R_q to R_Q
    PrecomputeRNSExtensionTables(cc, c0Prime.GetAllElements().size(), a->GetElements()[0].GetAllElements().size(),
                                 C0ForReEncryptRNSExtTables);

    c0Prime.ExpandCRTBasis(C0ForReEncryptRNSExtTables.paramsQP, C0ForReEncryptRNSExtTables.paramsP,
                           C0ForReEncryptRNSExtTables.QHatInvModq, C0ForReEncryptRNSExtTables.QHatInvModqPrecon,
                           C0ForReEncryptRNSExtTables.QHatModp, C0ForReEncryptRNSExtTables.alphaQModp,
                           C0ForReEncryptRNSExtTables.modpBarrettMu, C0ForReEncryptRNSExtTables.qInv, EVALUATION);

    c0Prime = c0Prime + sharesPair[1]->GetElements()[0];

    Ciphertext<DCRTPoly> outCtxt(std::make_shared<CiphertextImpl<DCRTPoly>>(publicKey));

    std::vector<DCRTPoly> outElems;
    outElems.reserve(2);
    outElems.push_back(std::move(c0Prime));
    outElems.push_back(std::move(a->GetElements()[0]));
    outCtxt->SetElements(std::move(outElems));

    // Ciphertext depth, level, and scaling factor should be
    // equal to that of the plaintext. However, Encrypt does
    // not take Plaintext as input (only DCRTPoly), so we
    // don't have access to these here and we copy them
    // from the input ciphertext.

    outCtxt->SetEncodingType(ciphertext->GetEncodingType());
    outCtxt->SetScalingFactor(ciphertext->GetScalingFactor());
    outCtxt->SetNoiseScaleDeg(ciphertext->GetNoiseScaleDeg());
    outCtxt->SetLevel(0);
    outCtxt->SetMetadataMap(ciphertext->GetMetadataMap());
    outCtxt->SetSlots(ciphertext->GetSlots());

    return outCtxt;
}

Ciphertext<DCRTPoly> MultipartyCKKSRNS::IntBootAdjustScale(ConstCiphertext<DCRTPoly> ciphertext) const {
    if (ciphertext->GetElements().empty())
        OPENFHE_THROW("No polynomials in the input ciphertext");

    const std::shared_ptr<CryptoParametersCKKSRNS> cryptoParams =
            std::dynamic_pointer_cast<CryptoParametersCKKSRNS>(ciphertext->GetCryptoParameters());

    auto st = cryptoParams->GetScalingTechnique();
    if (st == COMPOSITESCALINGAUTO || st == COMPOSITESCALINGMANUAL)
        OPENFHE_THROW("Current composite scaling implementation does not yet support interactive bootstrapping");

    auto cc = ciphertext->GetCryptoContext();

    if (st == FLEXIBLEAUTO || st == FLEXIBLEAUTOEXT) {
        if (ciphertext->GetElements()[0].GetNumOfElements() < 3)
            OPENFHE_THROW("Not enough towers in the input polynomial");

        auto ciphertextAdjusted = cc->Compress(ciphertext, 3);

        uint32_t lvl = st == FLEXIBLEAUTO ? 0 : 1;
        double targetSF = cryptoParams->GetScalingFactorReal(lvl);
        double sourceSF = ciphertextAdjusted->GetScalingFactor();
        uint32_t numTowers = ciphertextAdjusted->GetElements()[0].GetNumOfElements();
        double modToDrop = cryptoParams->GetElementParams()->GetParams()[numTowers - 1]->GetModulus().ConvertToDouble();
        double adjustmentFactor = (targetSF / sourceSF) * (modToDrop / sourceSF);

        // in the case of FLEXIBLEAUTO, we need to bring the ciphertext to the right scale using a
        // a scaling multiplication. Note the at currently FLEXIBLEAUTO is only supported for NATIVEINT = 64.

        ciphertextAdjusted = cc->EvalMult(ciphertextAdjusted, adjustmentFactor);

        ciphertextAdjusted = cc->GetScheme()->ModReduceInternal(ciphertextAdjusted, BASE_NUM_LEVELS_TO_DROP);
        ciphertextAdjusted->SetScalingFactor(targetSF);

        return ciphertextAdjusted;
    }

    if (ciphertext->GetElements()[0].GetNumOfElements() < 2)
        OPENFHE_THROW("Not enough towers in the input polynomial");
    return cc->Compress(ciphertext, 2);
}

}  // namespace lbcrypto
