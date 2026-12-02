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
CKKS implementation. If NOISE_FLOODING_DECRYPT is set, we flood the decryption bits with noise.
 */

#define PROFILE

#include "scheme/ckksrns/ckksrns-pke.h"

#include <memory>
#include <utility>
#include <vector>

#include "ciphertext.h"
#include "scheme/ckksrns/ckksrns-cryptoparameters.h"
#include "scheme/ckksrns/ckksrns-decrypt-internal.h"
#include "scheme/ckksrns/ckksrns-leveledshe.h"
#include "utils/parallel.h"

namespace lbcrypto {

uint32_t detail::PendingRescaleTowersCKKSRNS(ConstCiphertext<DCRTPoly>& ciphertext) {
    if (ciphertext->GetEncodingType() != CKKS_PACKED_ENCODING || ciphertext->GetNoiseScaleDeg() <= 1)
        return 0;

    const auto cryptoParams = std::dynamic_pointer_cast<CryptoParametersCKKSRNS>(ciphertext->GetCryptoParameters());
    if (!cryptoParams)
        return 0;

    const uint32_t levels = (ciphertext->GetNoiseScaleDeg() - 1) * cryptoParams->GetCompositeDegree();
    if (ciphertext->GetElements()[0].GetNumOfElements() <= levels)
        OPENFHE_THROW(
                "Decryption adds its noise at noise scaling degree 1, which requires rescaling the decryption of a "
                "ciphertext with noise scaling degree > 1, but not enough RNS limbs remain. Leave enough levels for the "
                "pending rescales.");
    return levels;
}

uint32_t detail::FloodingRescaleTowersCKKSRNS(ConstCiphertext<DCRTPoly>& ciphertext) {
    const auto cryptoParams = std::dynamic_pointer_cast<CryptoParametersCKKSRNS>(ciphertext->GetCryptoParameters());
    if (!cryptoParams || cryptoParams->GetDecryptionNoiseMode() != NOISE_FLOODING_DECRYPT)
        return 0;
    return PendingRescaleTowersCKKSRNS(ciphertext);
}

void detail::RescaleDecryptionInPlaceCKKSRNS(DCRTPoly& b, const CryptoParametersCKKSRNS& cryptoParams,
                                             uint32_t levels) {
    const size_t sizeQ = cryptoParams.GetElementParams()->GetParams().size();
    const size_t diffQl = sizeQ - b.GetNumOfElements();

    for (size_t k = 0; k < levels; ++k) {
        const auto& qlInvModq = cryptoParams.GetqlInvModq(diffQl + k);
        if (b.GetFormat() == Format::EVALUATION) {
            b.DropLastElementAndScale(qlInvModq);
            continue;
        }
        // (b - [b]_ql) / ql with the centered representative [b]_ql = round(b / ql), computed in coefficient format
        auto& towers = b.GetAllElements();
        DCRTPoly::PolyType last(std::move(towers.back()));
        b.DropLastElement();
        const uint32_t size = b.GetNumOfElements();
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(size))
        for (uint32_t i = 0; i < size; ++i) {
            auto& tower = b.GetAllElements()[i];
            DCRTPoly::PolyType tmp(tower.GetParams(), Format::COEFFICIENT);
            tmp.SetValues(NativeVector(last.GetValues(), tower.GetModulus()), Format::COEFFICIENT);
            tower -= tmp;
            tower *= qlInvModq[i];
        }
    }
}

Ciphertext<DCRTPoly> detail::RescaledDecryptionCKKSRNS(ConstCiphertext<DCRTPoly>& ciphertext, uint32_t levels,
                                                       DCRTPoly element) {
    const auto cryptoParams = std::dynamic_pointer_cast<CryptoParametersCKKSRNS>(ciphertext->GetCryptoParameters());
    auto result = ciphertext->CloneEmpty();
    // set first: SetLevel, called by ModReduceMetadataInPlace, checks the towers of the element against the degree
    result->SetElement(std::move(element));
    LeveledSHECKKSRNS::ModReduceMetadataInPlace(result, ciphertext->GetElements()[0].GetNumOfElements(), levels,
                                                cryptoParams);
    return result;
}

namespace {
// Decryption up to the extraction of the plaintext polynomial: c0 + c1 * s, the rescale of a pending rescale in
// NOISE_FLOODING_DECRYPT mode, and the flooding noise in EXEC_EVALUATION mode, which is added at noise scaling
// degree 1 where it is calibrated. Returns the result in COEFFICIENT format.
DCRTPoly DecryptToCoefficientsCKKSRNS(DCRTPoly b, ConstCiphertext<DCRTPoly>& ciphertext,
                                      const std::shared_ptr<CryptoParametersCKKSRNS>& cryptoParams) {
    const uint32_t levels = detail::FloodingRescaleTowersCKKSRNS(ciphertext);
    b.SetFormat(Format::COEFFICIENT);
    detail::RescaleDecryptionInPlaceCKKSRNS(b, *cryptoParams, levels);
    if (cryptoParams->GetDecryptionNoiseMode() == NOISE_FLOODING_DECRYPT &&
        cryptoParams->GetExecutionMode() == EXEC_EVALUATION) {
        auto dgg = cryptoParams->GetFloodingDiscreteGaussianGenerator();
        b += DCRTPoly(dgg, b.GetParams(), Format::COEFFICIENT);
    }
    return b;
}
}  // namespace

DecryptResult PKECKKSRNS::Decrypt(ConstCiphertext<DCRTPoly> ciphertext, const PrivateKey<DCRTPoly> privateKey,
                                  NativePoly* plaintext) const {
    const auto cryptoParams = std::dynamic_pointer_cast<CryptoParametersCKKSRNS>(ciphertext->GetCryptoParameters());
    DCRTPoly b =
            DecryptToCoefficientsCKKSRNS(DecryptCore(ciphertext->GetElements(), privateKey), ciphertext, cryptoParams);
    const size_t sizeQl = b.GetParams()->GetParams().size();

    if (sizeQl != 1) {
        OPENFHE_THROW(
                "sizeQl " + std::to_string(sizeQl) +
                "!= 1. If sizeQl = 0, consider increasing the depth. If sizeQl > 1, check parameters (this is unsupported for NativePoly).");
    }

    *plaintext = b.GetElementAtIndex(0);

    return DecryptResult(plaintext->GetLength());
}

DecryptResult PKECKKSRNS::Decrypt(ConstCiphertext<DCRTPoly> ciphertext, const PrivateKey<DCRTPoly> privateKey,
                                  Poly* plaintext) const {
    const auto cryptoParams = std::dynamic_pointer_cast<CryptoParametersCKKSRNS>(ciphertext->GetCryptoParameters());
    DCRTPoly b =
            DecryptToCoefficientsCKKSRNS(DecryptCore(ciphertext->GetElements(), privateKey), ciphertext, cryptoParams);
    const size_t sizeQl = b.GetParams()->GetParams().size();

    if (sizeQl == 0)
        OPENFHE_THROW("No towers left; consider increasing the depth.");

    if (sizeQl == 1) {
        *plaintext = Poly(b.GetElementAtIndex(0), Format::COEFFICIENT);
    } else {
        *plaintext = b.CRTInterpolate();
    }

    return DecryptResult(plaintext->GetLength());
}

}  // namespace lbcrypto
