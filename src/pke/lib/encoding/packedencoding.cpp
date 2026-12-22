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
  Represents and defines plaintext encodings in OpenFHE with bit packing capabilities
 */

#include "encoding/packedencoding.h"

#include <cmath>
#include <cstdint>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "math/math-hal.h"
#include "utils/utilities.h"

namespace lbcrypto {

namespace {

// Absolute value in unsigned arithmetic; llabs() is undefined for INT64_MIN
uint64_t AbsValue(int64_t value) {
    return (value < 0) ? uint64_t(0) - static_cast<uint64_t>(value) : static_cast<uint64_t>(value);
}

// For m not a power of two, Bluestein's transform needs the square of the root to have order m
bool IsRootForOrder(const NativeInteger& root, uint32_t m, const NativeInteger& modulus) {
    const NativeInteger w = IsPowerOfTwo(m) ? root.Mod(modulus) : root.ModExp(NativeInteger(2), modulus);
    if (w.ModExp(NativeInteger(m), modulus) != NativeInteger(1))
        return false;

    std::set<NativeInteger> primeFactors;
    PrimeFactorize<NativeInteger>(NativeInteger(m), primeFactors);
    for (const auto& factor : primeFactors) {
        if (w.ModExp(NativeInteger(m).DividedBy(factor), modulus) == NativeInteger(1))
            return false;
    }
    return true;
}

}  // namespace

bool PackedEncoding::Encode() {
    if (this->m_isEncoded)
        return true;
    auto mod = this->m_encodingParams->GetPlaintextModulus();

    if ((this->m_typeFlag == IsNativePoly) || (this->m_typeFlag == IsDCRTPoly)) {
        NativeVector tempVector = NativeVector(this->GetElementRingDimension(), mod);

        NativeInteger originalSF = m_scalingFactorInt;
        for (size_t j = 1; j < m_noiseScaleDeg; j++) {
            m_scalingFactorInt = m_scalingFactorInt.ModMul(originalSF, mod);
        }

        for (size_t i = 0; i < m_value.size(); i++) {
            const uint64_t absValue = AbsValue(m_value[i]);
            if (absValue >= mod) {
                OPENFHE_THROW("Cannot encode integer " + std::to_string(m_value[i]) + " at position " +
                              std::to_string(i) + " that is > plaintext modulus " + std::to_string(mod));
            }

            if (m_value[i] < 0) {
                // It is more efficient to encode negative numbers using the ciphertext
                // modulus no noise growth occurs
                tempVector[i] = NativeInteger(mod) - NativeInteger(absValue);
            } else {
                tempVector[i] = NativeInteger(m_value[i]);
            }
        }

        // no need to do extra multiplications for many scenarios when the scaling factor is 1, e.g., in BFV
        if (m_scalingFactorInt != 1) {
            tempVector.ModMulEq(m_scalingFactorInt);
        }

        if (this->m_typeFlag == IsNativePoly) {
            const NativeInteger& q = this->m_encodedNativeVector.GetModulus();
            if (q < NativeInteger(mod)) {
                OPENFHE_THROW(
                        "the plaintext modulus size is larger than the size of "
                        "NativePoly modulus; increase the NativePoly modulus.");
            }

            // Calls the inverse NTT mod plaintext modulus
            this->PackNativeVector(this->m_encodingParams->GetPlaintextModulus(),
                                   this->m_encodedNativeVector.GetCyclotomicOrder(), &tempVector);
            tempVector.SetModulus(q);
            this->m_encodedNativeVector.SetValues(std::move(tempVector), Format::COEFFICIENT);
        } else {
            const NativeInteger& q = this->m_encodedVectorDCRT.GetParams()->GetParams()[0]->GetModulus();
            if (q < NativeInteger(mod)) {
                OPENFHE_THROW(
                        "the plaintext modulus size is larger than the size of "
                        "CRT moduli; either decrease the plaintext modulus or "
                        "increase the CRT moduli.");
            }

            // Calls the inverse NTT mod plaintext modulus
            this->PackNativeVector(this->m_encodingParams->GetPlaintextModulus(),
                                   this->m_encodedVectorDCRT.GetCyclotomicOrder(), &tempVector);
            // Switches from plaintext modulus to the modulus of the first RNS limb
            tempVector.SetModulus(q);
            NativePoly firstElement = this->GetElement<DCRTPoly>().GetElementAtIndex(0);
            firstElement.SetValues(std::move(tempVector), Format::COEFFICIENT);

            const std::shared_ptr<ILDCRTParams<BigInteger>> params = this->m_encodedVectorDCRT.GetParams();
            const std::vector<std::shared_ptr<ILNativeParams>>& nativeParams = params->GetParams();

            // Sets the values for all other RNS limbs
            for (size_t j = 1; j < nativeParams.size(); j++) {
                const NativeInteger& qj = nativeParams[j]->GetModulus();
                NativeVector values(firstElement.GetValues());
                values.SetModulus(qj);
                if (qj < NativeInteger(mod)) {
                    for (uint32_t i = 0; i < values.GetLength(); ++i)
                        values[i].ModEq(qj);
                }
                NativePoly tempPoly(nativeParams[j], Format::COEFFICIENT);
                tempPoly.SetValues(std::move(values), Format::COEFFICIENT);
                this->m_encodedVectorDCRT.SetElementAtIndex(j, std::move(tempPoly));
            }
            // Setting the first limb at the end make sure firstElement is available during the main loop
            this->m_encodedVectorDCRT.SetElementAtIndex(0, std::move(firstElement));
            this->m_encodedVectorDCRT.SetFormat(Format::EVALUATION);
            this->m_towersFromFirst = true;
        }
    } else {
        BigVector temp(this->GetElementRingDimension(), BigInteger(this->GetElementModulus()));

        BigInteger q = this->GetElementModulus();

        for (size_t i = 0; i < m_value.size(); ++i) {
            BigInteger entry;

            const uint64_t absValue = AbsValue(m_value[i]);
            if (absValue >= mod)
                OPENFHE_THROW("Cannot encode integer " + std::to_string(m_value[i]) + " at position " +
                              std::to_string(i) + " that is > plaintext modulus " + std::to_string(mod));

            if (m_value[i] < 0) {
                // It is more efficient to encode negative numbers using the ciphertext
                // modulus no noise growth occurs
                entry = BigInteger(mod) - BigInteger(absValue);
            } else {
                entry = BigInteger(m_value[i]);
            }

            temp[i] = entry;
        }
        for (size_t j = m_value.size(); j < this->GetElementRingDimension(); ++j)
            temp[j] = BigInteger(0);

        // the input plaintext data is in the evaluation format
        this->GetElement<Poly>().SetValues(std::move(temp), Format::EVALUATION);

        // ilVector coefficients are packed and resulting ilVector is in COEFFICIENT
        // form.
        this->Pack(&this->GetElement<Poly>(), this->m_encodingParams->GetPlaintextModulus());
    }

    this->m_isEncoded = true;
    return true;
}

bool PackedEncoding::Decode() {
    auto ptm = this->m_encodingParams->GetPlaintextModulus();

    if ((this->m_typeFlag == IsNativePoly) || (this->m_typeFlag == IsDCRTPoly)) {
        NativeInteger scfInv = m_scalingFactorInt.ModInverse(ptm);
        if (this->m_typeFlag == IsNativePoly) {
            this->Unpack(&this->GetElement<NativePoly>(), ptm);
            NativePoly firstElement = m_encodedNativeVector;
            firstElement = firstElement.Times(scfInv);
            firstElement = firstElement.Mod(ptm);
            FillVec(firstElement, ptm, this->m_value);
            // clears the values containing information about the noise
            this->GetElement<NativePoly>().SetValuesToZero();
        } else {
            NativePoly firstElement = this->GetElement<DCRTPoly>().GetElementAtIndex(0);
            this->Unpack(&firstElement, ptm);
            firstElement = firstElement.Times(scfInv);
            firstElement = firstElement.Mod(ptm);
            FillVec(firstElement, ptm, this->m_value);
            // clears the values containing information about the noise
            this->GetElement<DCRTPoly>().SetValuesToZero();
        }
    } else {
        this->Unpack(&this->GetElement<Poly>(), ptm);
        FillVec(this->m_encodedVector, ptm, this->m_value);
        // clears the values containing information about the noise
        this->GetElement<Poly>().SetValuesToZero();
    }

    return true;
}

void PackedEncoding::SetParams(uint32_t m, EncodingParams params) {
    NativeInteger modulusNI(params->GetPlaintextModulus());  // native int modulus

    auto current = params->GetPackedEncodingPrecomp();
    if (current && current->m == m && current->modulus == modulusNI &&
        current->root == params->GetPlaintextRootOfUnity() && current->bigModulus == params->GetPlaintextBigModulus() &&
        current->bigRoot == params->GetPlaintextBigRootOfUnity() &&
        current->generator == params->GetPlaintextGenerator())
        return;

    // the values are left over from another order or modulus
    if (params->GetPlaintextRootOfUnity() != 0 && !IsRootForOrder(params->GetPlaintextRootOfUnity(), m, modulusNI)) {
        params->SetPlaintextRootOfUnity(0);
        params->SetPlaintextBigModulus(0);
        params->SetPlaintextBigRootOfUnity(0);
        params->SetPlaintextGenerator(0);
    }

    auto precomp = std::make_shared<PackedEncodingPrecomp>();

    // initialize the CRT coefficients if not initialized
    if (IsPowerOfTwo(m)) {
        SetParams_2n(m, params, *precomp);
    } else {
        // Arbitrary: Bluestein based CRT Arb. So we need the 2mth root of unity
        if (params->GetPlaintextRootOfUnity() == 0) {
            params->SetPlaintextRootOfUnity(RootOfUnity<NativeInteger>(2 * m, modulusNI));
        }

        // Find a compatible big-modulus and root of unity for CRTArb
        if (params->GetPlaintextBigModulus() == 0) {
            uint32_t nttDim = uint32_t{1} << GetMSB(2 * m - 2);
            NativeInteger bigModulus = modulusNI;
            if ((modulusNI.ConvertToInt() - 1) % nttDim != 0) {
                uint32_t bigModulusSize = GetMSB(2 * m - 2) + 2 * modulusNI.GetMSB() + 1;
                bigModulus = LastPrime<NativeInteger>(bigModulusSize, nttDim);
            }
            params->SetPlaintextBigModulus(bigModulus);
            params->SetPlaintextBigRootOfUnity(RootOfUnity<NativeInteger>(nttDim, bigModulus));
        }

        // Find a generator for the automorphism group
        if (params->GetPlaintextGenerator() == 0) {
            NativeInteger M(m);  // Hackish typecast
            params->SetPlaintextGenerator(FindGeneratorCyclic<NativeInteger>(M).ConvertToInt());
        }
        uint32_t generator = params->GetPlaintextGenerator();

        // Create the permutations that interchange the automorphism and crt
        // ordering
        uint32_t phim = GetTotient(m);
        auto tList = GetTotientList(m);
        auto tIdx = std::vector<uint32_t>(m, -1);
        for (uint32_t i = 0; i < phim; i++) {
            tIdx[tList[i]] = i;
        }

        precomp->toCRTPerm = std::vector<uint32_t>(phim);
        precomp->fromCRTPerm = std::vector<uint32_t>(phim);

        uint32_t curr_index = 1;
        for (uint32_t i = 0; i < phim; i++) {
            precomp->toCRTPerm[tIdx[curr_index]] = i;
            precomp->fromCRTPerm[i] = tIdx[curr_index];

            curr_index = curr_index * generator % m;
        }
    }

    precomp->m = m;
    precomp->modulus = modulusNI;
    precomp->root = params->GetPlaintextRootOfUnity();
    precomp->bigModulus = params->GetPlaintextBigModulus();
    precomp->bigRoot = params->GetPlaintextBigRootOfUnity();
    precomp->generator = params->GetPlaintextGenerator();
    params->SetPackedEncodingPrecomp(std::move(precomp));
}

std::shared_ptr<const PackedEncodingPrecomp> PackedEncoding::GetPrecomp(uint32_t m,
                                                                        const PlaintextModulus& modulus) const {
    auto precomp = m_encodingParams->GetPackedEncodingPrecomp();
    if (!precomp || precomp->m != m || precomp->modulus != NativeInteger(modulus)) {
        // the root and generator in encodingParams may belong to the order and modulus of the existing block
        auto params = precomp ? std::make_shared<EncodingParamsImpl>(modulus) :
                                std::make_shared<EncodingParamsImpl>(*m_encodingParams);
        SetParams(m, params);
        precomp = params->GetPackedEncodingPrecomp();
        m_encodingParams->SetPackedEncodingPrecomp(precomp);
    }
    return precomp;
}

template <typename P>
void PackedEncoding::Pack(P* ring, const PlaintextModulus& modulus) const {
    OPENFHE_DEBUG_FLAG(false);

    uint32_t m = ring->GetCyclotomicOrder();  // cyclotomic order
    NativeInteger modulusNI(modulus);         // native int modulus

    // Do the precomputation if not initialized
    const auto precomp = GetPrecomp(m, modulus);
    const std::vector<uint32_t>& perm = precomp->toCRTPerm;

    uint32_t phim = ring->GetRingDimension();

    OPENFHE_DEBUG("Pack for order " << m << " phim " << phim << " modulus " << modulusNI);

    // copy values from ring to the vector
    NativeVector slotValues(phim, modulusNI);
    for (uint32_t i = 0; i < phim; i++) {
        slotValues[i] = (*ring)[i].ConvertToInt();
    }

    OPENFHE_DEBUG(*ring);
    OPENFHE_DEBUG(slotValues);

    // Transform Eval to Coeff
    if (IsPowerOfTwo(m)) {
        // Permute to CRT Order
        NativeVector permutedSlots(phim, modulusNI);
        for (uint32_t i = 0; i < phim; i++) {
            permutedSlots[i] = slotValues[perm[i]];
        }
        ChineseRemainderTransformFTT<NativeVector>().InverseTransformFromBitReverse(permutedSlots, precomp->root, m,
                                                                                    &slotValues);
    } else {  // Arbitrary cyclotomic
        // Permute to CRT Order
        NativeVector permutedSlots(phim, modulusNI);
        for (uint32_t i = 0; i < phim; i++) {
            permutedSlots[i] = slotValues[perm[i]];
        }

        OPENFHE_DEBUG("permutedSlots " << permutedSlots);
        OPENFHE_DEBUG("root " << precomp->root);
        OPENFHE_DEBUG("bigModulus " << precomp->bigModulus);
        OPENFHE_DEBUG("bigRoot " << precomp->bigRoot);

        slotValues = ChineseRemainderTransformArb<NativeVector>().InverseTransform(
                permutedSlots, precomp->root, precomp->bigModulus, precomp->bigRoot, m);
    }

    OPENFHE_DEBUG("slotvalues now " << slotValues);
    // copy values into the slotValuesRing
    typename P::Vector slotValuesRing(phim, ring->GetModulus());
    for (uint32_t i = 0; i < phim; i++) {
        slotValuesRing[i] = typename P::Integer(slotValues[i].ConvertToInt());
    }

    ring->SetValues(std::move(slotValuesRing), Format::COEFFICIENT);

    OPENFHE_DEBUG(*ring);
}

void PackedEncoding::PackNativeVector(const PlaintextModulus& modulus, uint32_t m, NativeVector* values) const {
    NativeVector& slotValues = *values;
    NativeInteger modulusNI(modulus);  // native int modulus
    uint32_t phim = slotValues.GetLength();

    // Do the precomputation if not initialized
    const auto precomp = GetPrecomp(m, modulus);
    const std::vector<uint32_t>& perm = precomp->toCRTPerm;

    // Transform Eval to Coeff
    if (IsPowerOfTwo(m)) {
        if (modulusNI.GetMSB() <= MAX_MODULUS_SIZE32) {
            NativeVector32 slots32(phim, NativeInteger32(static_cast<uint32_t>(modulus)));
            for (uint32_t i = 0; i < phim; i++)
                slots32[i] = NativeInteger32(slotValues[perm[i]].ConvertToInt<uint32_t>());
            ChineseRemainderTransformFTT<NativeVector32>().InverseTransformFromBitReverseInPlace(
                    NativeInteger32(precomp->root.ConvertToInt<uint32_t>()), m, &slots32);
            for (uint32_t i = 0; i < phim; i++)
                slotValues[i] = NativeInteger(slots32[i].ConvertToInt());
        } else {
            // Permute to CRT Order
            NativeVector permutedSlots(phim, modulusNI);

            for (uint32_t i = 0; i < phim; i++) {
                permutedSlots[i] = slotValues[perm[i]];
            }
            ChineseRemainderTransformFTT<NativeVector>().InverseTransformFromBitReverse(permutedSlots, precomp->root, m,
                                                                                        &slotValues);
        }
    } else {  // Arbitrary cyclotomic
        // Permute to CRT Order
        NativeVector permutedSlots(phim, modulusNI);
        for (uint32_t i = 0; i < phim; i++) {
            permutedSlots[i] = slotValues[perm[i]];
        }

        slotValues = ChineseRemainderTransformArb<NativeVector>().InverseTransform(
                permutedSlots, precomp->root, precomp->bigModulus, precomp->bigRoot, m);
    }
}

template <typename P>
void PackedEncoding::Unpack(P* ring, const PlaintextModulus& modulus) const {
    OPENFHE_DEBUG_FLAG(false);

    uint32_t m = ring->GetCyclotomicOrder();  // cyclotomic order
    NativeInteger modulusNI(modulus);         // native int modulus

    // Do the precomputation if not initialized
    const auto precomp = GetPrecomp(m, modulus);
    const std::vector<uint32_t>& perm = precomp->fromCRTPerm;

    uint32_t phim = ring->GetRingDimension();  // ring dimension

    OPENFHE_DEBUG("Unpack for order " << m << " phim " << phim << " modulus " << modulusNI);

    // copy aggregate plaintext values
    NativeVector packedVector(phim, modulusNI);
    for (uint32_t i = 0; i < phim; i++) {
        packedVector[i] = NativeInteger((*ring)[i].ConvertToInt());
    }

    OPENFHE_DEBUG(packedVector);

    // Transform Coeff to Eval
    NativeVector permutedSlots(phim, modulusNI);
    if (IsPowerOfTwo(m)) {
        ChineseRemainderTransformFTT<NativeVector>().ForwardTransformToBitReverse(packedVector, precomp->root, m,
                                                                                  &permutedSlots);
    } else {  // Arbitrary cyclotomic
        permutedSlots = ChineseRemainderTransformArb<NativeVector>().ForwardTransform(
                packedVector, precomp->root, precomp->bigModulus, precomp->bigRoot, m);
    }

    // Permute to automorphism Order
    for (uint32_t i = 0; i < phim; i++) {
        packedVector[i] = permutedSlots[perm[i]];
    }

    OPENFHE_DEBUG(packedVector);

    // copy values into the slotValuesRing
    typename P::Vector packedVectorRing(phim, ring->GetModulus());
    for (uint32_t i = 0; i < phim; i++) {
        packedVectorRing[i] = typename P::Integer(packedVector[i].ConvertToInt());
    }

    ring->SetValues(std::move(packedVectorRing), Format::COEFFICIENT);
}

void PackedEncoding::SetParams_2n(uint32_t m, EncodingParams params, PackedEncodingPrecomp& precomp) {
    NativeInteger modulusNI(params->GetPlaintextModulus());  // native int modulus

    if (!MillerRabinPrimalityTest(modulusNI)) {
        OPENFHE_THROW("The modulus value is [" + modulusNI.ToString() + "]. It must be prime.");
    }

    // Power of two: m/2-point FTT. So we need the mth root of unity
    if (params->GetPlaintextRootOfUnity() == 0) {
        params->SetPlaintextRootOfUnity(RootOfUnity<NativeInteger>(m, modulusNI));
    }

    // Create the permutations that interchange the automorphism and crt ordering
    // First we create the cyclic group generated by 5 and then adjoin the
    // co-factor by multiplying by (-1)
    uint32_t phim = (m >> 1);
    uint32_t phim_by_2 = (m >> 2);

    precomp.toCRTPerm = std::vector<uint32_t>(phim);
    precomp.fromCRTPerm = std::vector<uint32_t>(phim);

    uint32_t curr_index = 1;
    uint32_t logn = std::round(std::log2(m >> 1));
    for (uint32_t i = 0; i < phim_by_2; i++) {
        precomp.toCRTPerm[ReverseBits((curr_index - 1) / 2, logn)] = i;
        precomp.fromCRTPerm[i] = ReverseBits((curr_index - 1) / 2, logn);

        uint32_t cofactor_index = curr_index * (m - 1) % m;

        precomp.toCRTPerm[ReverseBits((cofactor_index - 1) / 2, logn)] = i + phim_by_2;
        precomp.fromCRTPerm[i + phim_by_2] = ReverseBits((cofactor_index - 1) / 2, logn);

        curr_index = curr_index * 5 % m;
    }
}
}  // namespace lbcrypto
