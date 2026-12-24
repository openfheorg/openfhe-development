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
  Definitions for scheme parameter default class
 */

#include <cstdint>
#include <ostream>
#include <string>
#include <vector>

#include "scheme/gen-cryptocontext-params-defaults.h"
#include "scheme/gen-cryptocontext-params.h"
#include "utils/exception.h"

namespace lbcrypto {

//====================================================================================================================
#define SET_TO_SCHEME_DEFAULT(SCHEME, var) this->m_##var = SCHEME##_DEFAULTS::var  // see cryptocontextparams-defaults.h
#define SET_TO_SCHEME_DEFAULTS(SCHEME)                                  \
    {                                                                   \
        SET_TO_SCHEME_DEFAULT(SCHEME, scheme);                          \
        SET_TO_SCHEME_DEFAULT(SCHEME, ptModulus);                       \
        SET_TO_SCHEME_DEFAULT(SCHEME, digitSize);                       \
        SET_TO_SCHEME_DEFAULT(SCHEME, standardDeviation);               \
        SET_TO_SCHEME_DEFAULT(SCHEME, secretKeyDist);                   \
        SET_TO_SCHEME_DEFAULT(SCHEME, maxRelinSkDeg);                   \
        SET_TO_SCHEME_DEFAULT(SCHEME, ksTech);                          \
        SET_TO_SCHEME_DEFAULT(SCHEME, scalTech);                        \
        SET_TO_SCHEME_DEFAULT(SCHEME, batchSize);                       \
        SET_TO_SCHEME_DEFAULT(SCHEME, firstModSize);                    \
        SET_TO_SCHEME_DEFAULT(SCHEME, numLargeDigits);                  \
        SET_TO_SCHEME_DEFAULT(SCHEME, multiplicativeDepth);             \
        SET_TO_SCHEME_DEFAULT(SCHEME, scalingModSize);                  \
        SET_TO_SCHEME_DEFAULT(SCHEME, securityLevel);                   \
        SET_TO_SCHEME_DEFAULT(SCHEME, ringDim);                         \
        SET_TO_SCHEME_DEFAULT(SCHEME, evalAddCount);                    \
        SET_TO_SCHEME_DEFAULT(SCHEME, keySwitchCount);                  \
        SET_TO_SCHEME_DEFAULT(SCHEME, encryptionTechnique);             \
        SET_TO_SCHEME_DEFAULT(SCHEME, multiplicationTechnique);         \
        SET_TO_SCHEME_DEFAULT(SCHEME, PRENumHops);                      \
        SET_TO_SCHEME_DEFAULT(SCHEME, PREMode);                         \
        SET_TO_SCHEME_DEFAULT(SCHEME, multipartyMode);                  \
        SET_TO_SCHEME_DEFAULT(SCHEME, executionMode);                   \
        SET_TO_SCHEME_DEFAULT(SCHEME, decryptionNoiseMode);             \
        SET_TO_SCHEME_DEFAULT(SCHEME, noiseEstimate);                   \
        SET_TO_SCHEME_DEFAULT(SCHEME, desiredPrecision);                \
        SET_TO_SCHEME_DEFAULT(SCHEME, statisticalSecurity);             \
        SET_TO_SCHEME_DEFAULT(SCHEME, numAdversarialQueries);           \
        SET_TO_SCHEME_DEFAULT(SCHEME, thresholdNumOfParties);           \
        SET_TO_SCHEME_DEFAULT(SCHEME, interactiveBootCompressionLevel); \
        SET_TO_SCHEME_DEFAULT(SCHEME, compositeDegree);                 \
        SET_TO_SCHEME_DEFAULT(SCHEME, registerWordSize);                \
        SET_TO_SCHEME_DEFAULT(SCHEME, ckksDataType);                    \
    }
void Params::SetToDefaults(SCHEME scheme) {
    switch (scheme) {
        case CKKSRNS_SCHEME:
            SET_TO_SCHEME_DEFAULTS(CKKSRNS_SCHEME);
            break;
        case BFVRNS_SCHEME:
            SET_TO_SCHEME_DEFAULTS(BFVRNS_SCHEME);
            break;
        case BGVRNS_SCHEME:
            SET_TO_SCHEME_DEFAULTS(BGVRNS_SCHEME);
            break;
        default:
            std::string errorMsg(std::string("Invalid scheme id: ") + std::to_string(scheme));
            OPENFHE_THROW(errorMsg);
            break;
    }
}
//====================================================================================================================
Params::Params(const std::vector<std::string>& vals) {
    if (getAllParamsDataMembers().size() != vals.size()) {
        std::string errMsg(std::string("The number of data members and the number of values do not match: ") +
                           std::to_string(getAllParamsDataMembers().size()) + " != " + std::to_string(vals.size()));
        OPENFHE_THROW(errMsg);
    }

    auto it = vals.begin();
    SetToDefaults(convertToSCHEME(*it));

    if (!(++it)->empty())
        m_ptModulus = static_cast<PlaintextModulus>(std::stoul(*it));
    if (!(++it)->empty())
        m_digitSize = static_cast<uint32_t>(std::stoul(*it));
    if (!(++it)->empty())
        m_standardDeviation = static_cast<float>(std::stof(*it));
    if (!(++it)->empty())
        m_secretKeyDist = convertToSecretKeyDist(*it);
    if (!(++it)->empty())
        m_maxRelinSkDeg = static_cast<uint32_t>(std::stoul(*it));
    if (!(++it)->empty())
        m_ksTech = convertToKeySwitchTechnique(*it);
    if (!(++it)->empty())
        m_scalTech = convertToScalingTechnique(*it);
    if (!(++it)->empty())
        m_firstModSize = static_cast<uint32_t>(std::stoul(*it));
    if (!(++it)->empty())
        m_batchSize = static_cast<uint32_t>(std::stoul(*it));
    if (!(++it)->empty())
        m_numLargeDigits = static_cast<uint32_t>(std::stoul(*it));
    if (!(++it)->empty())
        m_multiplicativeDepth = static_cast<uint32_t>(std::stoul(*it));
    if (!(++it)->empty())
        m_scalingModSize = static_cast<uint32_t>(std::stoul(*it));
    if (!(++it)->empty())
        m_securityLevel = convertToSecurityLevel(*it);
    if (!(++it)->empty())
        m_ringDim = static_cast<uint32_t>(std::stoul(*it));
    if (!(++it)->empty())
        m_evalAddCount = static_cast<uint32_t>(std::stoul(*it));
    if (!(++it)->empty())
        m_keySwitchCount = static_cast<uint32_t>(std::stoul(*it));
    if (!(++it)->empty())
        m_encryptionTechnique = convertToEncryptionTechnique(*it);
    if (!(++it)->empty())
        m_multiplicationTechnique = convertToMultiplicationTechnique(*it);
    if (!(++it)->empty())
        m_PRENumHops = static_cast<uint32_t>(std::stoul(*it));
    if (!(++it)->empty())
        m_PREMode = convertToProxyReEncryptionMode(*it);
    if (!(++it)->empty())
        m_multipartyMode = convertToMultipartyMode(*it);
    if (!(++it)->empty())
        m_executionMode = convertToExecutionMode(*it);
    if (!(++it)->empty())
        m_decryptionNoiseMode = convertToDecryptionNoiseMode(*it);
    if (!(++it)->empty())
        m_noiseEstimate = std::stod(*it);
    if (!(++it)->empty())
        m_desiredPrecision = std::stod(*it);
    if (!(++it)->empty())
        m_statisticalSecurity = static_cast<uint32_t>(std::stoul(*it));
    if (!(++it)->empty())
        m_numAdversarialQueries = static_cast<uint32_t>(std::stoul(*it));
    if (!(++it)->empty())
        m_thresholdNumOfParties = static_cast<uint32_t>(std::stoul(*it));
    if (!(++it)->empty())
        m_interactiveBootCompressionLevel = convertToCompressionLevel(*it);
    if (!(++it)->empty())
        m_compositeDegree = static_cast<uint32_t>(std::stoul(*it));
    if (!(++it)->empty())
        m_registerWordSize = static_cast<uint32_t>(std::stoul(*it));
    if (!(++it)->empty())
        m_ckksDataType = convertToCKKSDataType(*it);
}
//====================================================================================================================
// clang-format off
std::ostream& operator<<(std::ostream& os, const Params& obj) {
    os  << "scheme: " << obj.m_scheme
        << "; ptModulus: " << obj.m_ptModulus
        << "; digitSize: " << obj.m_digitSize
        << "; standardDeviation: " << obj.m_standardDeviation
        << "; secretKeyDist: " << obj.m_secretKeyDist
        << "; maxRelinSkDeg: " << obj.m_maxRelinSkDeg
        << "; ksTech: " << obj.m_ksTech
        << "; scalTech: " << obj.m_scalTech
        << "; batchSize: " << obj.m_batchSize
        << "; firstModSize: " << obj.m_firstModSize
        << "; numLargeDigits: " << obj.m_numLargeDigits
        << "; multiplicativeDepth:" << obj.m_multiplicativeDepth
        << "; scalingModSize: " << obj.m_scalingModSize
        << "; securityLevel: " << obj.m_securityLevel
        << "; ringDim: " << obj.m_ringDim
        << "; evalAddCount: " << obj.m_evalAddCount
        << "; keySwitchCount: " << obj.m_keySwitchCount
        << "; encryptionTechnique: " << obj.m_encryptionTechnique
        << "; multiplicationTechnique: " << obj.m_multiplicationTechnique
        << "; PRENumHops: " << obj.m_PRENumHops
        << "; PREMode: " << obj.m_PREMode
        << "; multipartyMode: " << obj.m_multipartyMode
        << "; executionMode: " << obj.m_executionMode
        << "; decryptionNoiseMode: " << obj.m_decryptionNoiseMode
        << "; noiseEstimate: " << obj.m_noiseEstimate
        << "; desiredPrecision: " << obj.m_desiredPrecision
        << "; statisticalSecurity: " << obj.m_statisticalSecurity
        << "; numAdversarialQueries: " << obj.m_numAdversarialQueries
        << "; thresholdNumOfParties: " << obj.m_thresholdNumOfParties
        << "; interactiveBootCompressionLevel: " << obj.m_interactiveBootCompressionLevel
        << "; compositeDegree: " << obj.m_compositeDegree
        << "; registerWordSize: " << obj.m_registerWordSize
        << "; ckksDataType: " << obj.m_ckksDataType;

    return os;
}
// clang-format on
//====================================================================================================================

}  // namespace lbcrypto
