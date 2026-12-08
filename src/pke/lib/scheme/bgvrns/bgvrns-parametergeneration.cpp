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
BGV implementation. See https://eprint.iacr.org/2021/204 for details.
 */

#define PROFILE

#include "scheme/bgvrns/bgvrns-parametergeneration.h"

#include <cmath>
#include <cstdint>
#include <limits>
#include <memory>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "scheme/bgvrns/bgvrns-cryptoparameters.h"

namespace lbcrypto {

namespace {

// Error for a CRT modulus that the noise estimates need to be larger than the native word allows
std::string ModulusTooLargeMessage(const std::string& which, uint64_t plainModulus, uint32_t modSize) {
    return "The " + which + " CRT modulus needs more than " + std::to_string(modSize) +
           " bits for the plaintext modulus " + std::to_string(plainModulus) +
           ". Reduce the plaintext modulus, the number of additions or key switches per level, or the digit size. " +
           "We do not support moduli greater than " + std::to_string(DCRT_MODULUS::MAX_SIZE) + " bits.";
}

}  // namespace

uint32_t ParameterGenerationBGVRNS::computeRingDimension(
        const std::shared_ptr<CryptoParametersBase<DCRTPoly>>& cryptoParams, uint32_t qBound,
        uint32_t cyclOrder) const {
    const auto cryptoParamsBGVRNS = std::dynamic_pointer_cast<CryptoParametersBGVRNS>(cryptoParams);

    // HE Standards compliance logic/check
    SecurityLevel stdLevel = cryptoParamsBGVRNS->GetStdLevel();
    DistributionType distType = StdLatticeParm::GetDistributionType(cryptoParamsBGVRNS->GetSecretKeyDist(), stdLevel);

    uint32_t ringDimension = cyclOrder / 2;

    // Case 1: SecurityLevel specified as HEStd_NotSet -> Do nothing
    if (stdLevel != HEStd_NotSet) {
        auto he_std_n = StdLatticeParm::FindRingDim(distType, stdLevel, qBound);
        if (ringDimension == 0) {
            // Case 2: SecurityLevel specified, but ring dimension not specified
            // Choose ring dimension based on security standards
            ringDimension = he_std_n;
        } else if (ringDimension < he_std_n) {
            // Case 3: Both SecurityLevel and ring dimension specified
            // Check whether particular selection is standards-compliant
            OPENFHE_THROW("The specified ring dimension (" + std::to_string(ringDimension) +
                          ") does not comply with HE standards recommendation (" + std::to_string(he_std_n) + ").");
        }
    } else if (ringDimension == 0) {
        OPENFHE_THROW("Please specify the ring dimension or desired security level.");
    }
    return ringDimension;
}

BGVNoiseEstimates ParameterGenerationBGVRNS::computeNoiseEstimates(
        const std::shared_ptr<CryptoParametersBase<DCRTPoly>>& cryptoParams, uint32_t ringDimension,
        uint32_t evalAddCount, uint32_t keySwitchCount, uint32_t auxTowers, uint32_t numPrimes,
        uint32_t numPartQ) const {
    const auto cryptoParamsBGVRNS = std::dynamic_pointer_cast<CryptoParametersBGVRNS>(cryptoParams);
    uint32_t digitSize = cryptoParamsBGVRNS->GetDigitSize();
    KeySwitchTechnique ksTech = cryptoParamsBGVRNS->GetKeySwitchTechnique();
    ScalingTechnique scalTech = cryptoParamsBGVRNS->GetScalingTechnique();
    double sigma = cryptoParamsBGVRNS->GetDistributionParameter();
    double alpha = cryptoParamsBGVRNS->GetAssuranceMeasure();

    // Bound of the Gaussian error polynomial
    double Berr = sigma * std::sqrt(alpha);
    // Bound of the key polynomial
    // supports both discrete Gaussian (GAUSSIAN) and ternary uniform distribution
    // (UNIFORM_TERNARY) cases
    uint32_t thresholdParties = cryptoParamsBGVRNS->GetThresholdNumOfParties();

    // Bkey set to thresholdParties * 1 for ternary distribution
    double Bkey = (cryptoParamsBGVRNS->GetSecretKeyDist() == GAUSSIAN) ? std::sqrt(thresholdParties) * Berr :
                                                                         thresholdParties;
    // delta for multiplication of a Gaussian polynomial by a random polynomial
    auto expansionFactor = 2. * std::sqrt(ringDimension);
    // delta for modulus switching
    auto expansionFactorMS = 4. * std::sqrt(ringDimension);
    // Vnorm
    auto freshEncryptionNoise = Berr * (1. + 2. * expansionFactor * Bkey);

    double keySwitchingNoise = 0;
    if (ksTech == BV) {
        if (digitSize == 0) {
            OPENFHE_THROW("digitSize is not allowed to be 0 for BV key switching in BGV when scalingModSize = 0.");
        }
        double relinBase = std::pow(2.0, digitSize);
        uint32_t modSizeEstimate = DCRT_MODULUS::MAX_SIZE;
        uint32_t numWindows = (modSizeEstimate / digitSize) + 1;
        keySwitchingNoise = numWindows * numPrimes * expansionFactor * relinBase * Berr / 2.0;
    } else {
        // GetNumPartQ() and GetNumPerPartQ() are still 0 here, as PrecomputeCRTTables sets them after the moduli
        // are selected, so we compute the values it will set. numPartQ is not 0: EstimateLogP has checked it.
        uint32_t sizeQ = numPrimes;
        if (scalTech == FLEXIBLEAUTOEXT)
            ++sizeQ;
        if (cryptoParamsBGVRNS->GetMultipartyMode() == NOISE_FLOODING_MULTIPARTY)
            sizeQ += NoiseFlooding::NUM_MODULI_MULTIPARTY;
        uint32_t numTowersPerDigit = (sizeQ + numPartQ - 1) / numPartQ;
        keySwitchingNoise = numTowersPerDigit * numPartQ * expansionFactor * Berr;
        keySwitchingNoise += auxTowers * (1. + expansionFactorMS * Bkey);
        keySwitchingNoise /= 2.0;
    }

    // V_ms
    auto modSwitchingNoise = (1. + expansionFactorMS * Bkey) / 2.;

    // V_c
    double noisePerLevel = 0;
    if (scalTech == FLEXIBLEAUTOEXT) {
        noisePerLevel = 1. + expansionFactorMS * Bkey;
    } else {
        noisePerLevel = (evalAddCount + 1.) * freshEncryptionNoise + (keySwitchCount + 1.) * keySwitchingNoise;
    }

    return BGVNoiseEstimates(Berr, Bkey, expansionFactor, freshEncryptionNoise, keySwitchingNoise, modSwitchingNoise,
                             noisePerLevel);
}

uint64_t ParameterGenerationBGVRNS::getCyclicOrder(const uint32_t ringDimension, const PlaintextModulus plainModulus,
                                                   const ScalingTechnique scalTech) const {
    // Moduli need to be primes that are 1 (mod 2n)
    uint32_t cyclOrder = 2 * ringDimension;
    uint64_t lcmCyclOrderPtm = 0;

    if (scalTech == FIXEDAUTO) {
        // In FIXEDAUTO, moduli also need to be 1 (mod t)
        PlaintextModulus plaintextModulus = plainModulus;
        uint64_t pow2ptm = 1;  // The largest power of 2 dividing ptm (check whether it
                               // is larger than cyclOrder or not)
        while (plaintextModulus % 2 == 0) {
            plaintextModulus >>= 1;
            pow2ptm <<= 1;
        }

        if (pow2ptm < cyclOrder)
            pow2ptm = cyclOrder;

        if (plaintextModulus > std::numeric_limits<uint64_t>::max() / pow2ptm)
            OPENFHE_THROW("The plaintext modulus is too large for FIXEDAUTO: lcm(2n, t) does not fit in 64 bits");
        lcmCyclOrderPtm = pow2ptm * plaintextModulus;
    } else {
        lcmCyclOrderPtm = cyclOrder;
    }
    return lcmCyclOrderPtm;
}

std::pair<std::vector<NativeInteger>, uint32_t> ParameterGenerationBGVRNS::computeModuli(
        const std::shared_ptr<CryptoParametersBase<DCRTPoly>>& cryptoParams, uint32_t ringDimension,
        uint32_t evalAddCount, uint32_t keySwitchCount, uint32_t auxTowers, uint32_t numPrimes,
        uint32_t numPartQ) const {
    if (numPrimes < 1) {
        OPENFHE_THROW("numPrimes must be at least 1");
    }

    const auto cryptoParamsBGVRNS = std::dynamic_pointer_cast<CryptoParametersBGVRNS>(cryptoParams);
    ScalingTechnique scalTech = cryptoParamsBGVRNS->GetScalingTechnique();

    size_t numModuli = scalTech == FLEXIBLEAUTOEXT ? numPrimes + 1 : numPrimes;
    std::vector<NativeInteger> moduliQ(numModuli);

    uint64_t plainModulus = cryptoParamsBGVRNS->GetPlaintextModulus();
    NativeInteger plainModulusInt = NativeInteger(plainModulus);

    BGVNoiseEstimates noiseEstimates = computeNoiseEstimates(cryptoParams, ringDimension, evalAddCount, keySwitchCount,
                                                             auxTowers, numPrimes, numPartQ);
    uint64_t cyclOrder = getCyclicOrder(ringDimension, plainModulus, scalTech);

    double firstModLowerBound = 0;
    if (scalTech == FLEXIBLEAUTOEXT)
        firstModLowerBound = 2.0 * plainModulus * noiseEstimates.freshEncryptionNoise - plainModulus;
    else
        firstModLowerBound = 2.0 * plainModulus * noiseEstimates.noisePerLevel - plainModulus;
    uint32_t firstModSize = std::ceil(std::log2(firstModLowerBound));
    if (firstModSize >= DCRT_MODULUS::MAX_SIZE)
        OPENFHE_THROW(ModulusTooLargeMessage("first", plainModulus, firstModSize));

    moduliQ[0] = FirstPrime<NativeInteger>(firstModSize, cyclOrder);

    if (scalTech == FLEXIBLEAUTOEXT) {
        double extraModLowerBound =
                noiseEstimates.freshEncryptionNoise / noiseEstimates.noisePerLevel * (evalAddCount + 1);
        extraModLowerBound += keySwitchCount * noiseEstimates.keySwitchingNoise / noiseEstimates.noisePerLevel;
        extraModLowerBound *= 2;
        uint32_t extraModSize = std::ceil(std::log2(extraModLowerBound));

        if (extraModSize >= DCRT_MODULUS::MAX_SIZE) {
            OPENFHE_THROW(std::string("Reduce the number of additions or key switches per level or the digit size. ") +
                          "We do not support moduli greater than " + std::to_string(DCRT_MODULUS::MAX_SIZE) + " bits.");
        }

        moduliQ[numPrimes] = FirstPrime<NativeInteger>(extraModSize, cyclOrder);
        while (moduliQ[numPrimes] == moduliQ[0] || moduliQ[numPrimes] == plainModulusInt) {
            moduliQ[numPrimes] = NextPrime<NativeInteger>(moduliQ[numPrimes], cyclOrder);
        }
    }

    if (numPrimes > 1) {
        // Compute bounds.
        double modLowerBound = 0;
        if (scalTech == FLEXIBLEAUTOEXT) {
            modLowerBound = 2 * noiseEstimates.noisePerLevel + 2 +
                            std::sqrt(ringDimension) / 2.0 / noiseEstimates.noisePerLevel;
            modLowerBound *= noiseEstimates.expansionFactor * plainModulus * (evalAddCount + 1) / 2.0;
            modLowerBound += (keySwitchCount + 1) * noiseEstimates.keySwitchingNoise / noiseEstimates.noisePerLevel;
            modLowerBound *= 2;
        } else {
            double modLowerBoundNumerator = 2 * noiseEstimates.noisePerLevel * noiseEstimates.noisePerLevel +
                                            2 * noiseEstimates.noisePerLevel + std::sqrt(ringDimension) / 2.0;
            modLowerBoundNumerator *= noiseEstimates.expansionFactor * plainModulus / 2. * (evalAddCount + 1);
            modLowerBoundNumerator += (keySwitchCount + 1) * noiseEstimates.keySwitchingNoise;
            double modLowerBoundDenom = noiseEstimates.noisePerLevel - noiseEstimates.modSwitchingNoise;
            modLowerBound = modLowerBoundNumerator / modLowerBoundDenom;
        }

        uint32_t modSize = std::ceil(std::log2(modLowerBound));
        if (modSize >= DCRT_MODULUS::MAX_SIZE)
            OPENFHE_THROW(ModulusTooLargeMessage("scaling", plainModulus, modSize));

        // Compute moduli.
        moduliQ[1] = FirstPrime<NativeInteger>(modSize, cyclOrder);
        if (scalTech == FLEXIBLEAUTOEXT) {
            while (moduliQ[1] == moduliQ[0] || moduliQ[1] == moduliQ[numPrimes] || moduliQ[1] == plainModulusInt) {
                moduliQ[1] = NextPrime<NativeInteger>(moduliQ[1], cyclOrder);
            }

            for (size_t i = 2; i < numPrimes; i++) {
                moduliQ[i] = NextPrime<NativeInteger>(moduliQ[i - 1], cyclOrder);
                while (moduliQ[i] == moduliQ[0] || moduliQ[i] == moduliQ[numPrimes] || moduliQ[i] == plainModulusInt) {
                    moduliQ[i] = NextPrime<NativeInteger>(moduliQ[i], cyclOrder);
                }
            }
        } else {
            while (moduliQ[1] == moduliQ[0] || moduliQ[1] == plainModulusInt) {
                moduliQ[1] = NextPrime<NativeInteger>(moduliQ[1], cyclOrder);
            }

            for (size_t i = 2; i < numPrimes; i++) {
                moduliQ[i] = NextPrime<NativeInteger>(moduliQ[i - 1], cyclOrder);
                while (moduliQ[i] == moduliQ[0] || moduliQ[i] == plainModulusInt) {
                    moduliQ[i] = NextPrime<NativeInteger>(moduliQ[i], cyclOrder);
                }
            }
        }
    }

    BigInteger composite(1);
    for (BigInteger m : moduliQ)
        composite *= m;

    return std::make_pair(moduliQ, composite.GetMSB());
}

void ParameterGenerationBGVRNS::InitializeFloodingDgg(
        const std::shared_ptr<CryptoParametersBase<DCRTPoly>>& cryptoParams, uint32_t numPrimes,
        uint32_t ringDimension) const {
    const auto cryptoParamsBGVRNS = std::dynamic_pointer_cast<CryptoParametersBGVRNS>(cryptoParams);

    KeySwitchTechnique ksTech = cryptoParamsBGVRNS->GetKeySwitchTechnique();
    ProxyReEncryptionMode PREMode = cryptoParamsBGVRNS->GetPREMode();

    // compute the flooding distribution parameter based on the security mode for pre
    // get the re-encryption level and set the level after re-encryption
    double sigma = cryptoParamsBGVRNS->GetDistributionParameter();
    double alpha = cryptoParamsBGVRNS->GetAssuranceMeasure();
    uint32_t r = cryptoParamsBGVRNS->GetDigitSize();
    double B_e = std::sqrt(alpha) * sigma;
    uint32_t modSizeEstimate = DCRT_MODULUS::MAX_SIZE;
    uint32_t thresholdParties = cryptoParamsBGVRNS->GetThresholdNumOfParties();
    // bound on the secret key is sigma*sqrt(alpha)*sqrt(thresholdParties) if the secret is sampled from discrete gaussian distribution
    // and is 1 * threshold number of parties if the secret is sampled from ternary distribution. The threshold number of
    // parties is 1 by default but can be set to the number of parties in a threshold application.
    // Bkey set to thresholdParties * 1 for ternary distribution
    double Bkey =
            (cryptoParamsBGVRNS->GetSecretKeyDist() == GAUSSIAN) ? B_e * std::sqrt(thresholdParties) : thresholdParties;

    double stat_sec_half = cryptoParamsBGVRNS->GetStatisticalSecurity() / 2;
    double num_queries = cryptoParamsBGVRNS->GetNumAdversarialQueries();

    // get the flooding discrete gaussian distribution
    auto dggFlooding = cryptoParamsBGVRNS->GetFloodingDiscreteGaussianGenerator();
    double noise_param = 1;
    if (PREMode == FIXED_NOISE_HRA) {
        noise_param = NoiseFlooding::PRE_SD;
    } else if (PREMode == NOISE_FLOODING_HRA) {
        // delta for multiplication of a Gaussian polynomial by a random polynomial
        auto expansionFactor = 2. * std::sqrt(ringDimension);
        // delta for modulus switching
        auto expansionFactorMS = 4. * std::sqrt(ringDimension);
        // re-randomization noise
        auto freshEncryptionNoise = B_e * (1. + 2. * expansionFactor * Bkey);

        if (ksTech == BV) {
            if (r > 0) {
                // sqrt(12*num_queries) * pow(2, stat_sec_half) factor required for security analysis
                // 2*freshEncryptionNoise is done because after modulus switching the noise will be
                // bounded by freshEncryptionNoise
                // Note: std::pow(2, stat_sec_half - 1) == std::pow(2, stat_sec_half) / 2.0
                noise_param = std::sqrt(12 * num_queries) * std::pow(2, stat_sec_half - 1) *
                              (2 * freshEncryptionNoise +
                               numPrimes * (modSizeEstimate / r + 1) * expansionFactor * (std::pow(2, r) - 1) * B_e);
            } else {
                OPENFHE_THROW("Digit size value cannot be 0 for BV keyswitching");
            }
        } else if (ksTech == HYBRID) {
            if (r == 0) {
                // 2*freshEncryptionNoise is done because after modulus switching the noise will be
                // bounded by freshEncryptionNoise
                noise_param = 2 * freshEncryptionNoise;
                // we use numPrimes here as an approximation of numDigits * [towers per digit]
                noise_param += numPrimes * expansionFactor * B_e / 2.0;
                // we use numPrimes (larger bound) instead of auxPrimes because we do not know auxPrimes yet
                noise_param += numPrimes * (1 + expansionFactorMS * Bkey) / 2.0;
                // sqrt(12*num_queries) * pow(2, stat_sec_half) factor required for security analysis
                noise_param = std::sqrt(12 * num_queries) * std::pow(2, stat_sec_half) * noise_param;
            } else {
                OPENFHE_THROW("Digit size can only be zero for Hybrid keyswitching");
            }
        }
    }
    // set the flooding distribution parameter to the distribution.
    dggFlooding.SetStd(noise_param);
    const auto cryptoParamsRNS = std::dynamic_pointer_cast<CryptoParametersRNS>(cryptoParams);
    cryptoParamsRNS->SetFloodingDistributionParameter(noise_param);
}

bool ParameterGenerationBGVRNS::ParamsGenBGVRNSInternal(std::shared_ptr<CryptoParametersBase<DCRTPoly>> cryptoParams,
                                                        uint32_t evalAddCount, uint32_t keySwitchCount,
                                                        uint32_t cyclOrder, uint32_t numPrimes, uint32_t firstModSize,
                                                        uint32_t dcrtBits, uint32_t numPartQ, uint32_t numHops) const {
    const auto cryptoParamsBGVRNS = std::dynamic_pointer_cast<CryptoParametersBGVRNS>(cryptoParams);

    PlaintextModulus ptm = cryptoParamsBGVRNS->GetPlaintextModulus();
    KeySwitchTechnique ksTech = cryptoParamsBGVRNS->GetKeySwitchTechnique();
    ScalingTechnique scalTech = cryptoParamsBGVRNS->GetScalingTechnique();
    EncryptionTechnique encTech = cryptoParamsBGVRNS->GetEncryptionTechnique();
    MultiplicationTechnique multTech = cryptoParamsBGVRNS->GetMultiplicationTechnique();
    ProxyReEncryptionMode PREMode = cryptoParamsBGVRNS->GetPREMode();
    MultipartyMode multipartyMode = cryptoParamsBGVRNS->GetMultipartyMode();
    if (!ptm)
        OPENFHE_THROW("plaintextModulus cannot be zero.");
    // the plaintext encodings return int64_t values and compute t/2 in int64_t when decoding
    if (ptm > static_cast<PlaintextModulus>(std::numeric_limits<int64_t>::max()))
        OPENFHE_THROW("The plaintext modulus " + std::to_string(ptm) +
                      " is too large: plaintext moduli above 2^63 - 1 are not supported");

    if ((PREMode != INDCPA) && (PREMode != FIXED_NOISE_HRA) && (PREMode != NOISE_FLOODING_HRA) &&
        (PREMode != NOT_SET)) {
        std::stringstream s;
        s << "This PRE mode " << PREMode << " is not supported for BGVRNS";
        OPENFHE_THROW(s.str());
    }

    uint32_t ringDimension = cyclOrder / 2;
    InitializeFloodingDgg(cryptoParams, numHops, ringDimension);

    if (scalTech == FIXEDMANUAL) {
        if (PREMode != NOISE_FLOODING_HRA) {
            // Select the size of moduli according to the plaintext modulus
            if (dcrtBits == 0) {
                dcrtBits =
                        ((28 + GetMSB64(ptm)) > DCRT_MODULUS::MAX_SIZE) ? DCRT_MODULUS::MAX_SIZE : (28 + GetMSB64(ptm));
            }
            // Select firstModSize to be dcrtBits if not indicated otherwise
            if (firstModSize == 0)
                firstModSize = dcrtBits;
        } else {
            // we only support PRE in the HRA-secure mode; no FHE operations are supported yet
            numPrimes = numHops;

            double sigma = cryptoParamsBGVRNS->GetDistributionParameter();
            double alpha = cryptoParamsBGVRNS->GetAssuranceMeasure();

            // Bound of the Gaussian error polynomial
            double Berr = sigma * std::sqrt(alpha);

            // Bound of the key polynomial supports both
            // discrete Gaussian (GAUSSIAN) and ternary uniform distribution (UNIFORM_TERNARY) cases
            uint32_t thresholdParties = cryptoParamsBGVRNS->GetThresholdNumOfParties();
            // Bkey set to thresholdParties * 1 for ternary distribution
            double Bkey = (cryptoParamsBGVRNS->GetSecretKeyDist() == GAUSSIAN) ? std::sqrt(thresholdParties) * Berr :
                                                                                 thresholdParties;
            // delta
            auto expansionFactor = 2. * std::sqrt(ringDimension);
            // Vnorm
            auto freshEncryptionNoise = Berr * (1. + 2. * expansionFactor * Bkey);

            // the logic for finding the parameters for NOISE_FLOODING_HRA
            double floodingBound = alpha * cryptoParamsBGVRNS->GetFloodingDistributionParameter();
            double firstModLowerBound = 2.0 * ptm * floodingBound - ptm;
            firstModSize = std::ceil(std::log2(firstModLowerBound));

            // Use one modulus if the first hop fits in 60 bits
            // Otherwise use two moduli
            if (firstModSize > DCRT_MODULUS::MAX_SIZE) {
                firstModSize = 20;
                numPrimes++;
            }

            // selects the size of moduli for individual hops
            // the noise after modulus swicthing is set to roughly the fresh encryption noise
            // which is significantly less than fresh encryption noise + key switching noise that is incurred as
            // part of proxy re-encryption
            double dcrtBitsNoise = floodingBound / freshEncryptionNoise;
            dcrtBits = std::ceil(std::log2(dcrtBitsNoise));

            // check that the mod size needed for each hop fits in 60 bits
            if (dcrtBits > DCRT_MODULUS::MAX_SIZE) {
                OPENFHE_THROW("The modulus size for HRA-secure PRE (" + std::to_string(dcrtBits) +
                              " bits) is above the maximum:" + std::to_string(DCRT_MODULUS::MAX_SIZE) +
                              ". Try reducing reducing the parameters for noise flooding.");
            }
        }
    }

    // Size of modulus P
    uint32_t auxBits = DCRT_MODULUS::AUX_SIZE;

    // Estimate ciphertext modulus Q bound (in case of GHS/HYBRID P*Q)
    uint32_t extraModSize = (scalTech == FLEXIBLEAUTOEXT) ? DCRT_MODULUS::DEFAULT_EXTRA_MOD_SIZE : 0;
    uint32_t qBound = firstModSize + (numPrimes - 1) * dcrtBits + extraModSize;

    // estimate the extra modulus Q needed for threshold FHE flooding
    if (multipartyMode == NOISE_FLOODING_MULTIPARTY)
        qBound += cryptoParamsBGVRNS->EstimateMultipartyFloodingLogQ();

    uint32_t auxTowers = 0;
    // number of towers in P from the latest estimate; validated in PrecomputeCRTTables()
    uint32_t sizePEstimate = 0;
    if (ksTech == HYBRID) {
        // we add an extra bit to account for the special logic of selecting the RNS moduli in BGV
        // ignore the case when there is only one max size modulus
        // no extra bit needs to be added for FIXEDMANUAL
        bool addOne = false;
        if ((qBound != auxBits) && (scalTech != FIXEDMANUAL)) {
            qBound++;
            addOne = true;
        }

        uint32_t numPrimesEst = numPrimes;
        bool isNoiseFloodingMultiparty = (multipartyMode == NOISE_FLOODING_MULTIPARTY);
        if (isNoiseFloodingMultiparty)
            numPrimesEst += NoiseFlooding::NUM_MODULI_MULTIPARTY;
        auto hybridKSInfo =
                CryptoParametersRNS::EstimateLogP(numPartQ, firstModSize, dcrtBits, extraModSize, numPrimesEst, auxBits,
                                                  scalTech, addOne, isNoiseFloodingMultiparty);
        qBound += std::get<0>(hybridKSInfo);
        auxTowers = std::get<1>(hybridKSInfo);
        sizePEstimate = auxTowers;
    }

    // HE Standards compliance logic/check
    uint32_t n = computeRingDimension(cryptoParams, qBound, cyclOrder);

    uint32_t vecSize = (scalTech != FLEXIBLEAUTOEXT) ? numPrimes : numPrimes + 1;
    std::vector<NativeInteger> moduliQ(vecSize);
    std::vector<NativeInteger> rootsQ(vecSize);
    uint64_t modulusOrder = 0;

    if ((dcrtBits == 0) && (scalTech == FIXEDAUTO || scalTech == FLEXIBLEAUTO || scalTech == FLEXIBLEAUTOEXT)) {
        auto moduliInfo = computeModuli(cryptoParams, n, evalAddCount, keySwitchCount, auxTowers, numPrimes, numPartQ);
        moduliQ = std::get<0>(moduliInfo);
        uint32_t newQBound = std::get<1>(moduliInfo);

        // the loop must be executed at least once
        do {
            qBound = newQBound;
            n = computeRingDimension(cryptoParams, newQBound, cyclOrder);
            auto moduliInfo =
                    computeModuli(cryptoParams, n, evalAddCount, keySwitchCount, auxTowers, numPrimes, numPartQ);
            moduliQ = std::get<0>(moduliInfo);
            newQBound = std::get<1>(moduliInfo);
            if (multipartyMode == NOISE_FLOODING_MULTIPARTY)
                newQBound += cryptoParamsBGVRNS->EstimateMultipartyFloodingLogQ();
            if (ksTech == HYBRID) {
                // the moduli after the first one are selected in increasing order, so the largest of them and
                // the extra bit give an upper bound for the size of each digit
                double dcrtBitsEst = std::log2(moduliQ[numPrimes - 1].ConvertToDouble());
                uint32_t numPrimesEst = (scalTech == FLEXIBLEAUTOEXT) ? moduliQ.size() - 1 : moduliQ.size();
                bool isNoiseFloodingMultiparty = (multipartyMode == NOISE_FLOODING_MULTIPARTY);
                if (isNoiseFloodingMultiparty)
                    numPrimesEst += NoiseFlooding::NUM_MODULI_MULTIPARTY;
                auto hybridKSInfo = CryptoParametersRNS::EstimateLogP(
                        numPartQ, std::log2(moduliQ[0].ConvertToDouble()), dcrtBitsEst,
                        (scalTech == FLEXIBLEAUTOEXT) ? std::log2(moduliQ[moduliQ.size() - 1].ConvertToDouble()) : 0,
                        numPrimesEst, auxBits, scalTech, true, isNoiseFloodingMultiparty);
                newQBound += std::get<0>(hybridKSInfo);
                sizePEstimate = std::get<1>(hybridKSInfo);
            }
        } while (qBound < newQBound);

        cyclOrder = 2 * n;
        modulusOrder = getCyclicOrder(n, ptm, scalTech);

        for (size_t i = 0; i < vecSize; i++) {
            rootsQ[i] = RootOfUnity<NativeInteger>(cyclOrder, moduliQ[i]);
        }
    } else {
        // FIXEDMANUAL mode
        cyclOrder = 2 * n;
        // For ModulusSwitching to work we need the moduli to be also congruent to 1 modulo ptm
        PlaintextModulus plaintextModulus = ptm;
        uint64_t pow2ptm = 1;  // The largest power of 2 dividing ptm (check whether it
                               // is larger than cyclOrder or not)
        while (plaintextModulus % 2 == 0) {
            plaintextModulus >>= 1;
            pow2ptm <<= 1;
        }

        if (pow2ptm < cyclOrder)
            pow2ptm = cyclOrder;

        if (plaintextModulus > std::numeric_limits<uint64_t>::max() / pow2ptm)
            OPENFHE_THROW("The plaintext modulus is too large for FIXEDMANUAL: lcm(2n, t) does not fit in 64 bits");
        modulusOrder = pow2ptm * plaintextModulus;

        // A prime that is 1 modulo modulusOrder must be larger than modulusOrder.
        const uint32_t minModSize = (numPrimes > 1 && dcrtBits < firstModSize) ? dcrtBits : firstModSize;
        if (GetMSB64(modulusOrder) > minModSize)
            OPENFHE_THROW("The plaintext modulus is too large for FIXEDMANUAL: no modulus of " +
                          std::to_string(minModSize) +
                          " bits is 1 modulo lcm(2n, t) = " + std::to_string(modulusOrder));

        // Conservative limit of the plaintext modulus: a CRT modulus of the largest size must be above
        // 2*t*V - t, where V is the bound of the fresh encryption noise (freshEncryptionNoise in
        // computeNoiseEstimates()). The automatic scaling techniques select the first modulus by the same rule.
        // It is not a necessary condition: Decrypt switches a ciphertext with several CRT moduli down to the
        // first one, which leaves less noise than V. The limit is not applied to firstModSize.
        const double Berr =
                cryptoParamsBGVRNS->GetDistributionParameter() * std::sqrt(cryptoParamsBGVRNS->GetAssuranceMeasure());
        const uint32_t thresholdParties = cryptoParamsBGVRNS->GetThresholdNumOfParties();
        const double Bkey = (cryptoParamsBGVRNS->GetSecretKeyDist() == GAUSSIAN) ? std::sqrt(thresholdParties) * Berr :
                                                                                   thresholdParties;
        const double freshEncryptionNoise = Berr * (1. + 4. * std::sqrt(n) * Bkey);
        const double freshModLowerBound = (2.0 * freshEncryptionNoise - 1.0) * ptm;
        if (freshModLowerBound >= std::ldexp(1.0, DCRT_MODULUS::MAX_SIZE))
            OPENFHE_THROW("Plaintext modulus t = " + std::to_string(ptm) +
                          " exceeds the conservative fresh-ciphertext noise bound for ring dimension " +
                          std::to_string(n) + " and the current noise parameters: satisfying the bound needs a " +
                          std::to_string(static_cast<uint32_t>(std::floor(std::log2(freshModLowerBound))) + 1) +
                          "-bit CRT modulus, and the largest supported size is " +
                          std::to_string(DCRT_MODULUS::MAX_SIZE) + " bits");

        // Get the largest prime with size less or equal to firstModSize bits. Only about 2^size / modulusOrder
        // candidates are 1 modulo modulusOrder, so the search fails when the plaintext modulus leaves too few.
        try {
            moduliQ[0] = LastPrime<NativeInteger>(firstModSize, modulusOrder);

            if (numPrimes > 1) {
                NativeInteger q =
                        (firstModSize != dcrtBits) ? LastPrime<NativeInteger>(dcrtBits, modulusOrder) : moduliQ[0];

                moduliQ[1] = PreviousPrime<NativeInteger>(q, modulusOrder);
                for (size_t i = 2; i < numPrimes; i++)
                    moduliQ[i] = PreviousPrime<NativeInteger>(moduliQ[i - 1], modulusOrder);
            }
        } catch (const OpenFHEException&) {
            // a requested size above the maximum is reported by the prime search itself
            if (firstModSize > DCRT_MODULUS::MAX_SIZE || dcrtBits > DCRT_MODULUS::MAX_SIZE)
                throw;
            OPENFHE_THROW(
                    "The plaintext modulus is too large: there are not enough primes congruent to 1 modulo "
                    "lcm(2n, t) = " +
                    std::to_string(modulusOrder) + " for " + std::to_string(numPrimes) + " CRT moduli of " +
                    std::to_string(firstModSize) + " (first) and " + std::to_string(dcrtBits) +
                    " bits; decrease the plaintext modulus, the ring dimension or the number of moduli.");
        }

        for (size_t i = 0; i < numPrimes; i++)
            rootsQ[i] = RootOfUnity<NativeInteger>(cyclOrder, moduliQ[i]);
    }
    if (multipartyMode == NOISE_FLOODING_MULTIPARTY) {
        NativeInteger extraModulus = LastPrime<NativeInteger>(NoiseFlooding::MULTIPARTY_MOD_SIZE, modulusOrder);
        std::vector<NativeInteger> extraModuli(NoiseFlooding::NUM_MODULI_MULTIPARTY);
        std::vector<NativeInteger> extraRoots(NoiseFlooding::NUM_MODULI_MULTIPARTY);

        for (size_t i = 0; i < NoiseFlooding::NUM_MODULI_MULTIPARTY; i++) {
            while (std::find(moduliQ.begin(), moduliQ.end(), extraModulus) != moduliQ.end() ||
                   std::find(extraModuli.begin(), extraModuli.end(), extraModulus) != extraModuli.end()) {
                extraModulus = PreviousPrime<NativeInteger>(extraModulus, modulusOrder);
            }
            extraModuli[i] = extraModulus;
            extraRoots[i] = RootOfUnity<NativeInteger>(cyclOrder, extraModulus);
        }
        moduliQ.reserve(moduliQ.size() + extraModuli.size());
        rootsQ.reserve(rootsQ.size() + extraRoots.size());
        // We insert the extraModuli after the first modulus to improve security in multiparty decryption.
        moduliQ.insert(moduliQ.begin() + 1, std::make_move_iterator(extraModuli.begin()),
                       std::make_move_iterator(extraModuli.end()));
        rootsQ.insert(rootsQ.begin() + 1, std::make_move_iterator(extraRoots.begin()),
                      std::make_move_iterator(extraRoots.end()));
    }
    auto paramsDCRT = std::make_shared<ILDCRTParams<BigInteger>>(cyclOrder, moduliQ, rootsQ);

    ChineseRemainderTransformFTT<NativeVector>().PreCompute(rootsQ, cyclOrder, moduliQ);

    cryptoParamsBGVRNS->SetElementParams(paramsDCRT);

    const EncodingParams encodingParams = cryptoParamsBGVRNS->GetEncodingParams();
    if (encodingParams->GetBatchSize() > n)
        OPENFHE_THROW("The batch size cannot be larger than the ring dimension.");

    if (encodingParams->GetBatchSize() & (encodingParams->GetBatchSize() - 1))
        OPENFHE_THROW("The batch size can only be set to zero (for full packing) or a power of two.");

    // if no batch size was specified compute a default value
    if (encodingParams->GetBatchSize() == 0) {
        // Check whether ptm and cyclOrder are coprime
        uint64_t a, b, gcd;
        if (cyclOrder > ptm) {
            a = cyclOrder;
            b = ptm;
        } else {
            b = cyclOrder;
            a = ptm;
        }

        gcd = b;
        while (b != 0) {
            gcd = b;
            b = a % b;
            a = gcd;
        }

        // if ptm and CyclOrder are not coprime we set batchSize = n by default (for full packing)
        uint32_t batchSize;
        if (gcd != 1) {
            batchSize = n;
        } else {
            // set batchsize to the actual batchsize i.e. n/d where d is the
            // order of ptm mod CyclOrder
            a = static_cast<uint64_t>(ptm) % cyclOrder;
            b = 1;
            while (a != 1) {
                a = (a * (ptm % cyclOrder)) % cyclOrder;
                b++;
            }

            if (n % b != 0)
                OPENFHE_THROW("BGVrns.ParamsGen: something went wrong when computing the batchSize");

            batchSize = n / b;
        }

        EncodingParams encodingParamsNew(
                std::make_shared<EncodingParamsImpl>(encodingParams->GetPlaintextModulus(), batchSize));
        cryptoParamsBGVRNS->SetEncodingParams(encodingParamsNew);
    }
    cryptoParamsBGVRNS->SetSizePEstimate(sizePEstimate);
    cryptoParamsBGVRNS->PrecomputeCRTTables(ksTech, scalTech, encTech, multTech, numPartQ, auxBits, 0);

    // Validate the ring dimension found using estimated logQ(P) against actual logQ(P)
    SecurityLevel stdLevel = cryptoParamsBGVRNS->GetStdLevel();
    if (stdLevel != HEStd_NotSet) {
        uint32_t logActualQ = 0;
        if (ksTech == HYBRID) {
            logActualQ = cryptoParamsBGVRNS->GetParamsQP()->GetModulus().GetMSB();
        } else {
            logActualQ = cryptoParamsBGVRNS->GetElementParams()->GetModulus().GetMSB();
        }

        DistributionType distType =
                StdLatticeParm::GetDistributionType(cryptoParamsBGVRNS->GetSecretKeyDist(), stdLevel);
        uint32_t nActual = StdLatticeParm::FindRingDim(distType, stdLevel, logActualQ);

        if (n < nActual) {
            std::string errMsg("The ring dimension found using estimated logQ(P) [");
            errMsg += std::to_string(n) + "] does not meet security requirements. ";
            errMsg += "Report this problem to OpenFHE developers and set the ring dimension manually to ";
            errMsg += std::to_string(nActual) + ".";

            OPENFHE_THROW(errMsg);
        }
    }

    return true;
}

}  // namespace lbcrypto
