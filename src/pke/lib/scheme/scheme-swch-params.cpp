//==================================================================================
// BSD 2-Clause License
//
// Copyright (c) 2014-2023, NJIT, Duality Technologies Inc. and other contributors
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
#include "scheme/scheme-swch-params.h"

#include <iostream>

namespace lbcrypto {

// clang-format off
std::ostream& operator<<(std::ostream& os, const SchSwchParams& obj) {
    os  << "securityLevelCKKS: " << obj.m_securityLevelCKKS
        << "; securityLevelFHEW: " << obj.m_securityLevelFHEW
        << "; numSlotsCKKS: " << obj.m_numSlotsCKKS
        << "; numValues: " << obj.m_numValues
        << "; ctxtModSizeFHEWLargePrec: " << obj.m_ctxtModSizeFHEWLargePrec
        << "; ctxtModSizeFHEWIntermedSwch: " << obj.m_ctxtModSizeFHEWIntermedSwch
        << "; bStepLTrCKKStoFHEW: " << obj.m_bStepLTrCKKStoFHEW
        << "; bStepLTrFHEWtoCKKS: " << obj.m_bStepLTrFHEWtoCKKS
        << "; levelLTrCKKStoFHEW: " << obj.m_levelLTrCKKStoFHEW
        << "; levelLTrFHEWtoCKKS: " << obj.m_levelLTrFHEWtoCKKS
        << "; arbitraryFunctionEvaluation: " << obj.m_arbitraryFunctionEvaluation
        << "; useDynamicModeFHEW:" << obj.m_useDynamicModeFHEW
        << "; computeArgmin: " << obj.m_computeArgmin
        << "; oneHotEncoding: " << obj.m_oneHotEncoding
        << "; useAltArgmin: " << obj.m_useAltArgmin
        << "; PARAMS SET UP INTERNALLY FROM CRYPTOCONTEXT:"
        << "  initialCKKSModulus: " << obj.m_initialCKKSModulus
        << "; ringDimension: " << obj.m_ringDimension
        << "; scalingModSize: " << obj.m_scalingModSize
        << "; batchSize: " << obj.m_batchSize;

    return os;
}
// clang-format on

}  // namespace lbcrypto
