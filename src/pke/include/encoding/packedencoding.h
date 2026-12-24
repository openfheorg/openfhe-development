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
  Represents and defines plaintext encodings in OpenFHE with packing capabilities
 */

#ifndef SRC_PKE_INCLUDE_ENCODING_PACKEDENCODING_H_
#define SRC_PKE_INCLUDE_ENCODING_PACKEDENCODING_H_

#include <cstdint>
#include <functional>
#include <initializer_list>
#include <memory>
#include <numeric>
#include <type_traits>
#include <vector>

#include "encoding/encodingparams.h"
#include "encoding/plaintext.h"
#include "utils/inttypes.h"

namespace lbcrypto {

/// Values PackedEncoding precomputes for one cyclotomic order and one set of encoding parameters
struct PackedEncodingPrecomp {
    // cyclotomic order
    uint32_t m{0};
    // plaintext modulus
    NativeInteger modulus;
    // initial root of unity for plaintext space
    NativeInteger root;
    // modulus and root of unity to be used for Arbitrary CRT
    NativeInteger bigModulus;
    NativeInteger bigRoot;
    // primitive root used in packing
    uint32_t generator{0};
    // permutations that interchange the automorphism and crt ordering
    std::vector<uint32_t> toCRTPerm;
    std::vector<uint32_t> fromCRTPerm;
};

/**
 * @class PackedEncoding
 * @brief Type used for representing IntArray types.
 * Provides conversion functions to encode and decode plaintext data as type
 * vector<int64_t>. This class uses bit packing techniques to enable efficient
 * computing on vectors of integers. It is NOT supported for DCRTPoly
 */

class PackedEncoding : public PlaintextImpl {
    std::vector<int64_t> m_value;

  public:
    // these two constructors are used inside of Decrypt
    /**
     * @brief Constructs an empty packed plaintext over the given element parameters.
     * @param vp element parameters of the polynomial (Poly, NativePoly or DCRTPoly parameters)
     * @param ep encoding parameters
     */
    template <typename T, typename std::enable_if<std::is_same<T, Poly::Params>::value ||
                                                          std::is_same<T, NativePoly::Params>::value ||
                                                          std::is_same<T, DCRTPoly::Params>::value,
                                                  bool>::type = true>
    PackedEncoding(std::shared_ptr<T> vp, EncodingParams ep) : PlaintextImpl(vp, ep, PACKED_ENCODING) {}

    /**
     * @brief Constructs a packed plaintext holding the given slot values (not encoded yet; call Encode).
     * @param vp element parameters of the polynomial (Poly, NativePoly or DCRTPoly parameters)
     * @param ep encoding parameters
     * @param coeffs the slot values
     */
    template <typename T, typename std::enable_if<std::is_same<T, Poly::Params>::value ||
                                                          std::is_same<T, NativePoly::Params>::value ||
                                                          std::is_same<T, DCRTPoly::Params>::value,
                                                  bool>::type = true>
    PackedEncoding(std::shared_ptr<T> vp, EncodingParams ep, const std::vector<int64_t>& coeffs)
        : PlaintextImpl(vp, ep, PACKED_ENCODING), m_value(coeffs) {}

    /**
     * @brief Constructs a packed plaintext holding the given slot values (not encoded yet; call Encode).
     * @param vp element parameters of the polynomial (Poly, NativePoly or DCRTPoly parameters)
     * @param ep encoding parameters
     * @param coeffs the slot values
     */
    template <typename T, typename std::enable_if<std::is_same<T, Poly::Params>::value ||
                                                          std::is_same<T, NativePoly::Params>::value ||
                                                          std::is_same<T, DCRTPoly::Params>::value,
                                                  bool>::type = true>
    PackedEncoding(std::shared_ptr<T> vp, EncodingParams ep, std::initializer_list<int64_t> coeffs)
        : PlaintextImpl(vp, ep, PACKED_ENCODING), m_value(coeffs) {}

    /**
     * @brief Constructs a container with a copy of each of the elements in rhs,
     * in the same order.
     * @param rhs - The input object to copy.
     */
    explicit PackedEncoding(const std::vector<int64_t>& rhs)
        : PlaintextImpl(std::shared_ptr<Poly::Params>(0), nullptr, PACKED_ENCODING), m_value(rhs) {}

    /**
     * @brief Constructs a container with a copy of each of the elements in arr, in
     * the same order.
     * @param arr the list to copy.
     */
    PackedEncoding(std::initializer_list<int64_t> arr)
        : PlaintextImpl(std::shared_ptr<Poly::Params>(0), nullptr, PACKED_ENCODING), m_value(arr) {}

    /**
     * @brief Default empty constructor with empty uninitialized data elements.
     */
    PackedEncoding() : PlaintextImpl(std::shared_ptr<Poly::Params>(0), nullptr, PACKED_ENCODING), m_value() {}

    /**
     * @brief Encodes the slot values into the polynomial (inverse number-theoretic transform modulo the plaintext
     * modulus, with the CRT permutation of the slots).
     * @return true on success
     */
    bool Encode() override;

    /**
     * @brief Decodes the polynomial into the slot values (number-theoretic transform modulo the plaintext
     * modulus), mapping them to the centered range [-p/2, p/2).
     * @return true on success
     */
    bool Decode() override;

    /**
     * @brief Gets the decoded (or to be encoded) slot values.
     * @return the integer vector
     */
    const std::vector<int64_t>& GetPackedValue() const override {
        return m_value;
    }

    /**
     * SetIntVectorValue
     * @param val integer vector to initialize the plaintext
     */
    void SetIntVectorValue(const std::vector<int64_t>& val) override {
        m_value = val;
    }

    /**
     * Get method to return the length of plaintext
     *
     * @return the length of the plaintext in terms of the number of elements.
     */
    size_t GetLength() const override {
        return m_value.size();
    }

    /**
     * @brief Method to set encoding params. Recomputes the roots, big modulus and generator if the root in params is
     * not valid for m and the plaintext modulus.
     * @param m the encoding cyclotomic order.
     * @param params data structure storing encoding parameters
     */
    static void SetParams(uint32_t m, EncodingParams params);

    /**
     * SetLength of the plaintext to the given size
     * @param siz the new number of elements
     */
    void SetLength(size_t siz) override {
        m_value.resize(siz);
    }

  protected:
    /**
     * @brief PrintValue() is called by operator<<
     * @param out stream to print to
     */
    void PrintValue(std::ostream& out) const override {
        out << "(";
        // for sanity's sake: get rid of all trailing zeroes and print "..." instead
        size_t i = m_value.size();
        bool allZeroes = true;
        while (i > 0) {
            --i;
            if (m_value[i] != 0) {
                allZeroes = false;
                break;
            }
        }

        if (allZeroes == false) {
            for (size_t j = 0; j <= i; ++j)
                out << m_value[j] << ", ";
        }
        out << "... )";
    }

    /**
     * Method to compare two plaintext to test for equivalence.  This method does
     * not test that the plaintext are of the same type.
     *
     * @param rhs - the other plaintext to compare to.
     * @return whether the two plaintext are equivalent.
     */
    bool CompareTo(const PlaintextImpl& rhs) const override {
        if (typeid(rhs) != typeid(PackedEncoding))
            return false;

        const auto& el = static_cast<const PackedEncoding&>(rhs);
        return m_value == el.m_value;
    }

  private:
    std::shared_ptr<const PackedEncodingPrecomp> GetPrecomp(uint32_t m, const PlaintextModulus& modulus) const;

    static void SetParams_2n(uint32_t m, EncodingParams params, PackedEncodingPrecomp& precomp);

    /**
     * @brief Packs the slot values into aggregate plaintext space.
     *
     * @param ring is the element containing slot values.
     * @param modulus is the plaintext modulus used for packing.
     */
    template <typename P>
    void Pack(P* ring, const PlaintextModulus& modulus) const;

    // Optimized version of packing designed for DCRTPoly and NativePoly
    void PackNativeVector(const PlaintextModulus& modulus, uint32_t m, NativeVector* values) const;

    /**
     * @brief Unpacks the data from aggregated plaintext to slot values.
     *
     * @param ring is the input polynomial ring in aggregate plaintext.
     * @param modulus is the plaintext modulus used in packing operation.
     */
    template <typename P>
    void Unpack(P* ring, const PlaintextModulus& modulus) const;
};

}  // namespace lbcrypto

#endif  // SRC_PKE_INCLUDE_ENCODING_PACKEDENCODING_H_
