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
  Represents and defines string-encoded plaintext objects in OpenFHE
 */

#include "encoding/stringencoding.h"

#include <cstdint>
#include <string>

namespace lbcrypto {

static constexpr size_t charPtm = (1 << 8);
static constexpr uint32_t CHARMARKER = (1 << 7);

bool StringEncoding::Encode() {
    if (this->m_isEncoded)
        return true;
    auto mod = this->m_encodingParams->GetPlaintextModulus();

    if (mod != 256) {
        OPENFHE_THROW("Plaintext modulus must be " + std::to_string(charPtm) + " for string encoding");
    }

    if (this->m_typeFlag == IsNativePoly) {
        this->m_encodedNativeVector.SetValuesToZero();
        size_t i = 0;
        for (; i < m_ptx.size() && i < this->m_encodedNativeVector.GetLength(); i++) {
            this->m_encodedNativeVector[i] = static_cast<uint32_t>(m_ptx[i]);
        }
        for (; i < this->m_encodedNativeVector.GetLength(); i++) {
            this->m_encodedNativeVector[i] = CHARMARKER;
        }
    } else {
        this->m_encodedVector.SetValuesToZero();
        size_t i = 0;
        for (; i < m_ptx.size() && i < this->m_encodedVector.GetLength(); i++) {
            this->m_encodedVector[i] = static_cast<uint32_t>(m_ptx[i]);
        }
        for (; i < this->m_encodedVector.GetLength(); i++) {
            this->m_encodedVector[i] = CHARMARKER;
        }
    }

    if (this->m_typeFlag == IsDCRTPoly) {
        this->m_encodedVectorDCRT = this->m_encodedVector;
        this->m_encodedVectorDCRT.SetFormat(Format::EVALUATION);
    }

    this->m_isEncoded = true;
    return true;
}

template <typename P>
static void fillPlaintext(const P& poly, std::string& str, const PlaintextModulus& mod) {
    str.clear();
    for (size_t i = 0; i < poly.GetLength(); i++) {
        uint32_t ch = (poly[i].ConvertToInt() % mod) & 0xff;
        if (ch == CHARMARKER)
            break;
        str += static_cast<char>(ch);
    }
}

bool StringEncoding::Decode() {
    auto mod = this->m_encodingParams->GetPlaintextModulus();

    if (this->m_typeFlag == IsNativePoly) {
        fillPlaintext(this->m_encodedNativeVector, this->m_ptx, mod);
        // clears the values containing information about the noise
        this->m_encodedNativeVector.SetValuesToZero();
    } else {
        fillPlaintext(this->m_encodedVector, this->m_ptx, mod);
        // clears the values containing information about the noise
        this->m_encodedVector.SetValuesToZero();
    }

    return true;
}

} /* namespace lbcrypto */
