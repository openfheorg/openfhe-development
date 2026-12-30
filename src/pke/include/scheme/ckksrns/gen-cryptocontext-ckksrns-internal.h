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
  API to generate CKKS crypto context. MUST NOT (!) be used without a wrapper function
 */

#ifndef SRC_PKE_INCLUDE_SCHEME_CKKSRNS_GEN_CRYPTOCONTEXT_CKKSRNS_INTERNAL_H_
#define SRC_PKE_INCLUDE_SCHEME_CKKSRNS_GEN_CRYPTOCONTEXT_CKKSRNS_INTERNAL_H_

#include <cmath>
#include <cstdint>
#include <memory>

#include "constants.h"
#include "cryptocontext-fwd.h"
#include "encoding/encodingparams.h"
#include "scheme/scheme-id.h"
#include "scheme/scheme-utils.h"
#include "schemerns/rns-modulus-limits.h"
#include "utils/exception.h"

namespace lbcrypto {

// forward declarations (don't include headers as compilation fails when you do)
template <typename T>
class CCParams;

/**
 * Generates a CKKS cryptocontext from validated parameters: builds the encoding parameters (the scaling modulus
 * size acts as the plaintext modulus), the crypto parameters and the scheme, sets the flooding noise of the
 * NOISE_FLOODING_DECRYPT mode, runs the CKKS parameter generation and registers the context with the factory. In
 * the NOISE_FLOODING_DECRYPT mode with EXEC_EVALUATION, 128-bit builds derive the scaling and first modulus sizes
 * from the desired precision, and the other builds keep the requested sizes and check the precision that the
 * flooding noise leaves in a plaintext of the batch size. Must not be called directly; use GenCryptoContext.
 *
 * @param parameters the CKKS parameters
 * @return the cryptocontext
 */
template <typename ContextGeneratorType, typename Element>
typename ContextGeneratorType::ContextType genCryptoContextCKKSRNSInternal(
        const CCParams<ContextGeneratorType>& parameters) {
    using ParmType = typename Element::Params;
    constexpr float assuranceMeasure = 36.0f;

    auto ep = std::make_shared<ParmType>();

    uint32_t scalingModSize = parameters.GetScalingModSize();
    uint32_t firstModSize = parameters.GetFirstModSize();
    double floodingNoiseStd = 0;
    if (parameters.GetDecryptionNoiseMode() == NOISE_FLOODING_DECRYPT &&
        parameters.GetExecutionMode() == EXEC_EVALUATION) {
        double logstd = parameters.GetStatisticalSecurity() / 2 +
                        std::log2(std::sqrt(12 * parameters.GetNumAdversarialQueries()));
        floodingNoiseStd = std::pow(2, logstd + parameters.GetNoiseEstimate());
        if (logstd + parameters.GetNoiseEstimate() > 59) {
            OPENFHE_THROW("The flooding noise 2^" + std::to_string(logstd + parameters.GetNoiseEstimate()) +
                          " exceeds 2^59. Lower noiseEstimate, statisticalSecurity or numAdversarialQueries.");
        }
#if NATIVEINT == 128
        const double logScalingMod = parameters.GetDesiredPrecision() + parameters.GetNoiseEstimate() + logstd +
                                     0.5 * std::log2(parameters.GetRingDim());
        if (!(logScalingMod >= DCRT_MODULUS::MIN_SIZE && logScalingMod + 11 <= MAX_MODULUS_SIZE)) {
            OPENFHE_THROW("The scalingModSize derived for NOISE_FLOODING_DECRYPT [" + std::to_string(logScalingMod) +
                          "] should be at least " + std::to_string(DCRT_MODULUS::MIN_SIZE) + " and at most " +
                          std::to_string(MAX_MODULUS_SIZE - 11));
        }
        scalingModSize = static_cast<uint32_t>(logScalingMod);
        firstModSize = scalingModSize + 11;
#endif
    }
    EncodingParams encodingParams(std::make_shared<EncodingParamsImpl>(scalingModSize, parameters.GetBatchSize()));

    // clang-format off
    auto params = std::make_shared<typename ContextGeneratorType::CryptoParams>(
        ep,
        encodingParams,
        parameters.GetStandardDeviation(),
        assuranceMeasure,
        parameters.GetSecurityLevel(),
        parameters.GetDigitSize(),
        parameters.GetSecretKeyDist(),
        parameters.GetMaxRelinSkDeg(),
        parameters.GetKeySwitchTechnique(),
        parameters.GetScalingTechnique(),
        parameters.GetEncryptionTechnique(),
        parameters.GetMultiplicationTechnique(),
        parameters.GetPREMode(),
        parameters.GetMultipartyMode(),
        parameters.GetExecutionMode(),
        parameters.GetDecryptionNoiseMode(),
        1,  // noise scale: TODO (dsuponit): this should be reviewed as we also call SetNoiseScale(1) (see below)
        parameters.GetStatisticalSecurity(),
        parameters.GetNumAdversarialQueries(),
        parameters.GetThresholdNumOfParties(),
        parameters.GetInteractiveBootCompressionLevel(),
        parameters.GetCompositeDegree(),
        parameters.GetRegisterWordSize(),
        parameters.GetCKKSDataType());

    // for CKKS scheme noise scale is always set to 1
    params->SetNoiseScale(1);
    params->SetFloodingDistributionParameter(floodingNoiseStd);
    params->SetMultiplicativeDepth(parameters.GetMultiplicativeDepth());
    params->SetNoiseEstimate(parameters.GetNoiseEstimate());

    uint32_t numLargeDigits =
        ComputeNumLargeDigits(parameters.GetNumLargeDigits(), parameters.GetMultiplicativeDepth());

    auto scheme = std::make_shared<typename ContextGeneratorType::PublicKeyEncryptionScheme>();
    scheme->SetKeySwitchingTechnique(parameters.GetKeySwitchTechnique());
    scheme->ParamsGenCKKSRNS(
        params,
        2 * parameters.GetRingDim(),
        parameters.GetMultiplicativeDepth() + 1,
        scalingModSize,
        firstModSize,
        numLargeDigits,
        parameters.GetInteractiveBootCompressionLevel());
    // clang-format on

    params->CheckFloodingPrecision(params->GetEncodingParams()->GetBatchSize());

    auto cc = ContextGeneratorType::Factory::GetContext(params, scheme);
    cc->setSchemeId(SCHEME::CKKSRNS_SCHEME);
    return cc;
}
}  // namespace lbcrypto

#endif  // SRC_PKE_INCLUDE_SCHEME_CKKSRNS_GEN_CRYPTOCONTEXT_CKKSRNS_INTERNAL_H_
