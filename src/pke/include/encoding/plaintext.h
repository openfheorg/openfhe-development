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
  Represents and defines plaintext objects in OpenFHE
 */

#ifndef SRC_PKE_INCLUDE_ENCODING_PLAINTEXT_H_
#define SRC_PKE_INCLUDE_ENCODING_PLAINTEXT_H_

#include <algorithm>
#include <complex>
#include <cstdint>
#include <initializer_list>
#include <limits>
#include <memory>
#include <ostream>
#include <string>
#include <utility>
#include <vector>

#include "constants.h"
#include "encoding/encodingparams.h"
#include "encoding/plaintext-fwd.h"
#include "scheme/scheme-id.h"

namespace lbcrypto {

/**
 * @class PlaintextImpl
 * @brief This class represents plaintext in the OpenFHE library.
 *
 * PlaintextImpl is primarily intended to be
 * used as a container and in conjunction with specific encodings which inherit
 * from this class which depend on the application the plaintext is used with.
 * It provides virtual methods for encoding and decoding of data.
 */
class PlaintextImpl {
  protected:
    /**
     * @brief Type of the polynomial the plaintext is encoded into.
     */
    enum PtxtPolyType { IsPoly, IsDCRTPoly, IsNativePoly };

    bool m_isEncoded{false};          ///< whether the values have been encoded into the polynomial
    bool m_towersFromFirst{false};    ///< the DCRT towers are the first tower reduced modulo each modulus, as encoded
    PtxtPolyType m_typeFlag;          ///< which of the three polynomial members is in use
    EncodingParams m_encodingParams;  ///< encoding parameters (plaintext modulus, batch size, ...)

    Poly m_encodedVector;              ///< encoded polynomial (multiprecision)
    NativePoly m_encodedNativeVector;  ///< encoded polynomial (native integers)
    DCRTPoly m_encodedVectorDCRT;      ///< encoded polynomial (RNS/CRT representation)

    PlaintextEncodings m_ptxtEncoding{INVALID_ENCODING};  ///< encoding type
    SCHEME m_schemeID{SCHEME::INVALID_SCHEME};            ///< scheme the plaintext was created for
    CKKSDataType m_ckksDataType{REAL};                    ///< CKKS data type (real or complex slots)
    double m_scalingFactor{1.0};                          ///< CKKS scaling factor
    NativeInteger m_scalingFactorInt{1};                  ///< BGV scaling factor
    size_t m_level{0};                                    ///< level (number of dropped RNS limbs) of the plaintext
    size_t m_noiseScaleDeg{1};                            ///< noise scale degree (power of the scaling factor)
    uint32_t m_slots{0};                                  ///< number of slots (CKKS)

    /**
     * Converts polynomial coefficients reduced modulo the plaintext modulus
     * to signed values centered around zero.
     *
     * @param poly polynomial with coefficients in [0, mod)
     * @param mod plaintext modulus
     * @param vec vector to store the centered values in (-mod/2, mod/2]
     */
    template <typename P>
    void FillVec(const P& poly, const PlaintextModulus& mod, std::vector<int64_t>& vec) const {
        vec.clear();
        vec.reserve(poly.GetLength());

        // unsigned arithmetic: the plaintext modulus may exceed INT64_MAX
        const uint64_t half = mod >> 1;
        for (size_t i = 0; i < poly.GetLength(); ++i) {
            uint64_t val = poly[i].template ConvertToInt<uint64_t>();
            // mod - val < mod/2, so the centered value always fits in int64_t
            vec.push_back(val > half ? -static_cast<int64_t>(mod - val) : static_cast<int64_t>(val));
        }
    }

    /**
     * @brief PrintValue() is called by operator<<
     * @param out stream to print to
     */
    virtual void PrintValue(std::ostream& out) const = 0;

    /**
     * Method to compare two plaintext to test for equivalence.
     * This method is called by operator==
     *
     * @param other - the other plaintext to compare to.
     * @return whether the two plaintext are equivalent.
     */
    virtual bool CompareTo(const PlaintextImpl& other) const = 0;

  public:
    /**
     * Constructs an empty plaintext encoded into a multiprecision polynomial (Poly) in COEFFICIENT format.
     *
     * @param vp element parameters of the polynomial
     * @param ep encoding parameters
     * @param encoding encoding type
     * @param schemeTag scheme the plaintext is created for
     */
    PlaintextImpl(const std::shared_ptr<Poly::Params>& vp, EncodingParams ep, PlaintextEncodings encoding,
                  SCHEME schemeTag = SCHEME::INVALID_SCHEME)
        : m_typeFlag(IsPoly),
          m_encodingParams(std::move(ep)),
          m_encodedVector(vp, Format::COEFFICIENT),
          m_ptxtEncoding(encoding),
          m_schemeID(schemeTag) {}

    /**
     * Constructs an empty plaintext encoded into a native polynomial (NativePoly) in COEFFICIENT format.
     *
     * @param vp element parameters of the polynomial
     * @param ep encoding parameters
     * @param encoding encoding type
     * @param schemeTag scheme the plaintext is created for
     */
    PlaintextImpl(const std::shared_ptr<NativePoly::Params>& vp, EncodingParams ep, PlaintextEncodings encoding,
                  SCHEME schemeTag = SCHEME::INVALID_SCHEME)
        : m_typeFlag(IsNativePoly),
          m_encodingParams(std::move(ep)),
          m_encodedNativeVector(vp, Format::COEFFICIENT),
          m_ptxtEncoding(encoding),
          m_schemeID(schemeTag) {}

    /**
     * Constructs an empty plaintext encoded into an RNS polynomial (DCRTPoly) in COEFFICIENT format; the
     * multiprecision polynomial is initialized as well because the coefficient-packed encoding uses it.
     *
     * @param vp element parameters of the polynomial
     * @param ep encoding parameters
     * @param encoding encoding type
     * @param schemeTag scheme the plaintext is created for
     */
    // TODO: eliminate use of encodedVector in coefpackedencoding to remove encodedVector init here
    PlaintextImpl(const std::shared_ptr<DCRTPoly::Params>& vp, EncodingParams ep, PlaintextEncodings encoding,
                  SCHEME schemeTag = SCHEME::INVALID_SCHEME)
        : m_typeFlag(IsDCRTPoly),
          m_encodingParams(std::move(ep)),
          m_encodedVector(vp, Format::COEFFICIENT),
          m_encodedVectorDCRT(vp, Format::COEFFICIENT),
          m_ptxtEncoding(encoding),
          m_schemeID(schemeTag) {}

    PlaintextImpl(const PlaintextImpl& rhs) = default;

    PlaintextImpl(PlaintextImpl&& rhs) noexcept = default;

    virtual ~PlaintextImpl() = default;

    /**
     * GetEncodingType
     * @return Encoding type used by this plaintext
     */
    PlaintextEncodings GetEncodingType() const {
        return m_ptxtEncoding;
    }

    /**
     * Get the scaling factor of the plaintext for CKKS-based plaintexts.
     * @return the scaling factor
     */
    double GetScalingFactor() const {
        return m_scalingFactor;
    }

    /**
     * Set the scaling factor of the plaintext for CKKS-based plaintexts.
     * @param sf the scaling factor
     */
    void SetScalingFactor(double sf) {
        m_scalingFactor = sf;
    }

    /**
     * Get the scaling factor of the plaintext for BGV-based plaintexts.
     * @return the integer scaling factor
     */
    NativeInteger GetScalingFactorInt() const {
        return m_scalingFactorInt;
    }

    /**
     * Set the scaling factor of the plaintext for BGV-based plaintexts.
     * @param sf the integer scaling factor
     */
    void SetScalingFactorInt(NativeInteger sf) {
        m_scalingFactorInt = sf;
    }

    /**
     * Get the scheme ID the plaintext was created for.
     * @return the scheme ID
     */
    SCHEME GetSchemeID() const {
        return m_schemeID;
    }

    /**
     * IsEncoded
     * @return true when encoding is done
     */
    bool IsEncoded() const {
        return m_isEncoded;
    }

    /**
     * GetEncodingParams
     * @return Encoding params used with this plaintext
     */
    EncodingParams GetEncodingParams() const {
        return m_encodingParams;
    }

    /**
     * GetCKKSDataType
     * @return CKKS data type with this plaintext
     */
    CKKSDataType GetCKKSDataType() const {
        return m_ckksDataType;
    }

    /**
     * SetCKKSDataType
     * @param cdt CKKS data type to be used with this plaintext
     */
    void SetCKKSDataType(CKKSDataType cdt) {
        m_ckksDataType = cdt;
    }

    /**
     * Encode the plaintext into a polynomial
     * @return true on success
     */
    virtual bool Encode() = 0;

    /**
     * @brief Decode the polynomial into the plaintext
     * @return true on success
     */
    virtual bool Decode() = 0;

    /**
     * @brief Decode the polynomial into the plaintext for CKKS, i.e., divide by the scaling factor of the
     * ciphertext the plaintext was decrypted from (only implemented by CKKSPackedEncoding).
     * @param depth noise scale degree of the decrypted ciphertext
     * @param scalingFactor scaling factor of the decrypted ciphertext
     * @param scalTech scaling technique of the scheme (selects the fixed or the level-specific scaling factor)
     * @param executionMode EXEC_NOISE_ESTIMATION to decode only the noise estimate, EXEC_EVALUATION otherwise
     * @return true on success
     */
    virtual bool Decode(size_t depth, double scalingFactor, ScalingTechnique scalTech, ExecutionMode executionMode) {
        OPENFHE_THROW("Not implemented");
    }

    /**
     * Calculate and return lower bound that can be encoded with the plaintext
     * modulus the number to encode MUST be greater than this value
     * @return floor(-p/2)
     */
    int64_t LowBound() const {
        const uint64_t ptm = GetEncodingParams()->GetPlaintextModulus();
        // ceil(p/2) is 2^63 for p = 2^64 - 1, which cannot be negated as int64_t
        const uint64_t bound = (ptm >> 1) + (ptm & 0x1);
        if (bound > static_cast<uint64_t>(std::numeric_limits<int64_t>::max()))
            return std::numeric_limits<int64_t>::min();
        return -static_cast<int64_t>(bound);
    }

    /**
     * Calculate and return upper bound that can be encoded with the plaintext
     * modulus the number to encode MUST be less than or equal to this value
     * @return floor(p/2)
     */
    int64_t HighBound() const {
        return GetEncodingParams()->GetPlaintextModulus() >> 1;
    }

    /**
     * SetFormat - allows format to be changed for PlaintextImpl evaluations
     *
     * @param fmt the format (COEFFICIENT or EVALUATION) to switch the encoded element to
     */
    void SetFormat(Format fmt) {
        if (m_typeFlag == IsPoly)
            m_encodedVector.SetFormat(fmt);
        else if (m_typeFlag == IsNativePoly)
            m_encodedNativeVector.SetFormat(fmt);
        else
            m_encodedVectorDCRT.SetFormat(fmt);
    }

    /**
     * GetElement
     * @return the Polynomial that the element was encoded into
     */
    template <typename Element>
    Element& GetElement() {
        OPENFHE_THROW("Not implemented");
    }

    /**
     * GetElement
     * @return the Polynomial that the element was encoded into
     */
    template <typename Element>
    const Element& GetElement() const {
        OPENFHE_THROW("Not implemented");
    }

    /**
     * GetCoefficientElement
     * @return a copy of the encoded polynomial in COEFFICIENT format
     */
    template <typename Element>
    Element GetCoefficientElement() const {
        Element element{GetElement<Element>()};
        element.SetFormat(Format::COEFFICIENT);
        return element;
    }

    /**
     * GetElementRingDimension
     * @return ring dimension on the underlying element
     */
    uint32_t GetElementRingDimension() const {
        return m_typeFlag == IsPoly ? m_encodedVector.GetRingDimension() :
                                      (m_typeFlag == IsNativePoly ? m_encodedNativeVector.GetRingDimension() :
                                                                    m_encodedVectorDCRT.GetRingDimension());
    }

    /**
     * GetElementModulus
     * @return modulus on the underlying element
     */
    BigInteger GetElementModulus() const {
        return m_typeFlag == IsPoly ? m_encodedVector.GetModulus() :
                                      (m_typeFlag == IsNativePoly ? BigInteger(m_encodedNativeVector.GetModulus()) :
                                                                    m_encodedVectorDCRT.GetModulus());
    }

    /**
     * Get method to return the length of plaintext
     *
     * @return the length of the plaintext in terms of the number of elements.
     */
    virtual size_t GetLength() const = 0;

    /**
     * resize the plaintext; only works for plaintexts that support a resizable
     * vector (coefpacked)
     * @param newSize the new number of elements
     */
    virtual void SetLength(size_t newSize) {
        OPENFHE_THROW("resize not supported");
    }

    /**
     * Method to get the degree of the scaling factor of a plaintext.
     *
     * @return the degree of the scaling factor of the plaintext
     */
    size_t GetNoiseScaleDeg() const {
        return m_noiseScaleDeg;
    }

    /**
     * Method to set the degree of the scaling factor of a plaintext.
     *
     * @param d the degree of the scaling factor
     */
    void SetNoiseScaleDeg(size_t d) {
        m_noiseScaleDeg = d;
    }

    /**
     * Method to get the level of a plaintext.
     *
     * @return the level of the plaintext
     */
    size_t GetLevel() const {
        return m_level;
    }

    /**
     * Method to set the level of a plaintext.
     *
     * @param l the level
     */
    void SetLevel(size_t l) {
        m_level = l;
    }

    /**
     * Method to get the number of slots of a plaintext.
     *
     * @return the number of slots of the plaintext
     */
    uint32_t GetSlots() const {
        return m_slots;
    }

    /**
     * Method to set the number of slots of a plaintext.
     *
     * @param l the number of slots
     */
    void SetSlots(uint32_t l) {
        m_slots = l;
    }

    /**
     * Get log2 of the estimated standard deviation of the approximation error (CKKS only; throws otherwise).
     *
     * @return log2 of the estimated error
     */
    virtual double GetLogError() const {
        OPENFHE_THROW("no estimate of noise available for the current scheme");
    }

    /**
     * Get log2 of the estimated precision of the decoded values (CKKS only; throws otherwise).
     *
     * @return log2 of the estimated precision
     */
    virtual double GetLogPrecision() const {
        OPENFHE_THROW("no estimate of precision available for the current scheme");
    }

    /**
     * Get the decoded string (string encoding only; throws otherwise).
     *
     * @return the string
     */
    virtual const std::string& GetStringValue() const {
        OPENFHE_THROW("not a string");
    }
    /**
     * Get the decoded integer vector (coefficient-packed encoding only; throws otherwise).
     *
     * @return the integer vector
     */
    virtual const std::vector<int64_t>& GetCoefPackedValue() const {
        OPENFHE_THROW("not a packed coefficient vector");
    }
    /**
     * Get the decoded integer vector (packed encoding only; throws otherwise).
     *
     * @return the integer vector
     */
    virtual const std::vector<int64_t>& GetPackedValue() const {
        OPENFHE_THROW("not a packed vector");
    }
    /**
     * Get the decoded complex vector (CKKS packed encoding only; throws otherwise).
     *
     * @return the complex vector
     */
    virtual const std::vector<std::complex<double>>& GetCKKSPackedValue() const {
        OPENFHE_THROW("not a packed vector of complex numbers");
    }
    /**
     * Get the real parts of the decoded complex vector (CKKS packed encoding only; throws otherwise).
     *
     * @return the real vector
     */
    virtual std::vector<double> GetRealPackedValue() const {
        OPENFHE_THROW("not a packed vector of real numbers");
    }
    /**
     * Set the string to encode (string encoding only; throws otherwise).
     */
    virtual void SetStringValue(const std::string&) {
        OPENFHE_THROW("does not support a string");
    }
    /**
     * Set the integer vector to encode (packed and coefficient-packed encodings only; throws otherwise).
     */
    virtual void SetIntVectorValue(const std::vector<int64_t>&) {
        OPENFHE_THROW("does not support an int vector");
    }

    /**
     * operator== for plaintexts.  This method makes sure the plaintexts are of
     * the same type.
     *
     * @param other - the other plaintext to compare to.
     * @return whether the two plaintext are the same.
     */
    bool operator==(const PlaintextImpl& other) const {
        return CompareTo(other);
    }

    /**
     * operator!= for plaintexts.
     *
     * @param other - the other plaintext to compare to.
     * @return whether the two plaintext differ.
     */
    bool operator!=(const PlaintextImpl& other) const {
        return !(*this == other);
    }

    /**
     * @brief operator<< for ostream integration - calls PrintValue()
     * @param out the output stream
     * @param item the plaintext to print
     * @return the output stream
     */
    friend std::ostream& operator<<(std::ostream& out, const PlaintextImpl& item) {
        item.PrintValue(out);
        return out;
    }
    /**
     * @brief operator<< for a shared pointer to a plaintext - prints the plaintext it points to
     * @param out the output stream
     * @param item the plaintext to print (must not be null)
     * @return the output stream
     */
    friend std::ostream& operator<<(std::ostream& out, const Plaintext& item) {
        if (item)
            return out << *item;  // Call the non-pointer version
        OPENFHE_THROW("Cannot de-reference nullptr for printing");
    }

    /**
     * @brief GetFormattedValues() is similar to PrintValue() and requires a precision as an argument
     * @param precision number of decimal digits of precision to print
     * @return string with all values
     */
    virtual std::string GetFormattedValues(int64_t precision) const {
        OPENFHE_THROW("not implemented");
    }
};

/**
 * Compares the plaintexts two shared pointers point to.
 *
 * @param p1 the first plaintext
 * @param p2 the second plaintext
 * @return whether the two plaintexts are the same
 */
inline bool operator==(const Plaintext& p1, const Plaintext& p2) {
    return *p1 == *p2;
}

/**
 * Compares the plaintexts two shared pointers point to.
 *
 * @param p1 the first plaintext
 * @param p2 the second plaintext
 * @return whether the two plaintexts differ
 */
inline bool operator!=(const Plaintext& p1, const Plaintext& p2) {
    return *p1 != *p2;
}

/**
 * GetElement
 * @return the Polynomial that the element was encoded into
 */
template <>
inline const Poly& PlaintextImpl::GetElement<Poly>() const {
    return m_encodedVector;
}

/**
 * GetElement
 * @return the Polynomial that the element was encoded into
 */
template <>
inline Poly& PlaintextImpl::GetElement<Poly>() {
    return m_encodedVector;
}

/**
 * GetElement
 * @return the NativePolynomial that the element was encoded into
 */
template <>
inline const NativePoly& PlaintextImpl::GetElement<NativePoly>() const {
    return m_encodedNativeVector;
}

/**
 * GetElement
 * @return the NativePolynomial that the element was encoded into
 */
template <>
inline NativePoly& PlaintextImpl::GetElement<NativePoly>() {
    return m_encodedNativeVector;
}

/**
 * GetElement
 * @return the DCRTPolynomial that the element was encoded into
 */
template <>
inline const DCRTPoly& PlaintextImpl::GetElement<DCRTPoly>() const {
    return m_encodedVectorDCRT;
}

/**
 * GetElement
 * @return the DCRTPolynomial that the element was encoded into
 */
template <>
inline DCRTPoly& PlaintextImpl::GetElement<DCRTPoly>() {
    m_towersFromFirst = false;
    return m_encodedVectorDCRT;
}

/**
 * GetCoefficientElement
 * @return a copy of the encoded DCRTPolynomial in COEFFICIENT format; when the encoding built every tower from the
 * first, only the first is transformed and the others are rebuilt from it
 */
template <>
inline DCRTPoly PlaintextImpl::GetCoefficientElement<DCRTPoly>() const {
    if (!m_towersFromFirst || m_encodedVectorDCRT.GetFormat() != Format::EVALUATION) {
        DCRTPoly element{m_encodedVectorDCRT};
        element.SetFormat(Format::COEFFICIENT);
        return element;
    }
    NativePoly first{m_encodedVectorDCRT.GetElementAtIndex(0)};
    first.SetFormat(Format::COEFFICIENT);
    const auto& towers = m_encodedVectorDCRT.GetParams()->GetParams();
    DCRTPoly element(m_encodedVectorDCRT.GetParams(), Format::COEFFICIENT);
    const auto t = this->m_encodingParams->GetPlaintextModulus();
    for (size_t i = 1; i < towers.size(); ++i) {
        const NativeInteger& qi = towers[i]->GetModulus();
        NativeVector values(first.GetValues());
        values.SetModulus(qi);
        if (qi < NativeInteger(t)) {
            for (uint32_t j = 0; j < values.GetLength(); ++j)
                values[j].ModEq(qi);
        }
        NativePoly tower(towers[i], Format::COEFFICIENT);
        tower.SetValues(std::move(values), Format::COEFFICIENT);
        element.SetElementAtIndex(i, std::move(tower));
    }
    element.SetElementAtIndex(0, std::move(first));
    return element;
}

}  // namespace lbcrypto

#endif  // SRC_PKE_INCLUDE_ENCODING_PLAINTEXT_H_
