//==================================================================================
// BSD 2-Clause License
//
// Copyright (c) 2014-2026, NJIT, Duality Technologies Inc. and other contributors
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
  This code provides basic arithmetic functionality for vectors of native integers
 */

#include "math/hal/intnat/mubintvecnat.h"

#include <algorithm>
#include <cstdint>
#include <initializer_list>
#include <string>
#include <utility>
#include <vector>

#include "math/math-hal.h"
#include "math/nbtheory-impl.h"
#include "utils/exception.h"

namespace intnat {

#if defined(__GNUC__) && !defined(__clang__) && __GNUC__ < 12
    #define OPENFHE_COMPARE_SELECT_LANES 1
#endif

template <typename T>
static inline T topBitMask(T x) {
    return static_cast<T>(0) - static_cast<T>(x >> (sizeof(T) * 8 - 1));
}

template <typename T>
static inline T condSubLane(T v, T q) {
#if defined(__clang__) && defined(__x86_64__)
    if constexpr (sizeof(T) == sizeof(uint64_t)) {
        const T t{static_cast<T>(v - q)};
        return static_cast<T>(t + (q & topBitMask(t)));
    }
#endif
    return v >= q ? static_cast<T>(v - q) : v;
}

#if defined(__GNUC__) && !defined(__clang__)
    #define OPENFHE_BARRETT_MAC_CHUNK 128
#endif

template <typename T>
static inline T modAddLane(T a, T b, T m) {
#if defined(OPENFHE_COMPARE_SELECT_LANES) || defined(__clang__)
    T t = a + b;
    return t >= m ? t - m : t;
#else
    T t = a + b - m;
    return t + (m & topBitMask(t));
#endif
}

template <typename T>
static inline T modSubLane(T a, T b, T m) {
#ifdef OPENFHE_COMPARE_SELECT_LANES
    T t = a - b;
    return a < b ? t + m : t;
#else
    T t = a - b;
    return t + (m & topBitMask(t));
#endif
}

template <typename T>
static inline T centeredCorrectionLane(T v, T halfQ, T diff) {
#ifdef OPENFHE_COMPARE_SELECT_LANES
    return v > halfQ ? diff : static_cast<T>(0);
#else
    return diff & topBitMask(halfQ - v);
#endif
}

template <class IntegerType>
void NativeVectorT<IntegerType>::GeneralShrinkLoop(IntegerType* dst, const IntegerType* src, size_t size, BasicInt ov,
                                                   BasicInt nv) {
    using DInt = typename IntegerType::DNativeInt;
    const BasicInt halfQ{ov >> 1};
    const BasicInt diffR{static_cast<BasicInt>((ov - nv) % nv)};
    if constexpr (sizeof(DInt) > sizeof(BasicInt)) {
        // e >= 1 is what bounds the quotient estimate to a single correction below
        const int64_t e{static_cast<int64_t>(lbcrypto::GetMSB(nv)) - 2};
        if (e >= 1) {
            // mu = floor(2^(W+e) / nv) fits a word because nv >= 2^(e+1), which is also
            // DivD's hi < divisor precondition; the estimate never exceeds the true
            // quotient and falls short of it by at most one
            const BasicInt mu{IntegerType::DivD(BasicInt(1) << e, 0, nv)};
            for (size_t i = 0; i < size; ++i) {
                const BasicInt v{src[i].m_value};
                BasicInt av{v};
                // kept as a branch, not folded into the reduction: callers are uniform in
                // which way it goes (a near-equal shrink skips every element, a deep one
                // reduces every element), so it predicts and the near-equal case pays nothing
                if (av >= nv) {
                    av -= static_cast<BasicInt>(IntegerType::MultDHi(v, mu) >> e) * nv;
                    if (av >= nv)
                        av -= nv;
                }
                dst[i].m_value = modSubLane(av, centeredCorrectionLane(v, halfQ, diffR), nv);
            }
            return;
        }
    }
    for (size_t i = 0; i < size; ++i) {
        const BasicInt v{src[i].m_value};
        BasicInt av{v};
        if (av >= nv)
            av %= nv;
        dst[i].m_value = modSubLane(av, centeredCorrectionLane(v, halfQ, diffR), nv);
    }
}

template <class IntegerType>
NativeVectorT<IntegerType>::NativeVectorT(uint32_t length, const IntegerType& modulus,
                                          std::initializer_list<std::string> rhs) noexcept
    : m_modulus{modulus}, m_data(length, 0) {
    const uint32_t vlen = (rhs.size() < m_data.size()) ? rhs.size() : m_data.size();
    for (uint32_t i = 0; i < vlen; ++i)
        m_data[i] = *(rhs.begin() + i) % m_modulus;
}

template <class IntegerType>
NativeVectorT<IntegerType>::NativeVectorT(uint32_t length, const IntegerType& modulus,
                                          std::initializer_list<uint64_t> rhs) noexcept
    : m_modulus{modulus}, m_data(length, 0) {
    const uint32_t vlen = (rhs.size() < m_data.size()) ? rhs.size() : m_data.size();
    for (uint32_t i = 0; i < vlen; ++i)
        m_data[i].m_value = BasicInt(*(rhs.begin() + i)) % m_modulus.m_value;
}

template <class IntegerType>
NativeVectorT<IntegerType>& NativeVectorT<IntegerType>::operator=(std::initializer_list<std::string> rhs) noexcept {
    const size_t vlen = rhs.size();
    if (m_data.size() < vlen)
        m_data.resize(vlen);
    for (size_t i = 0; i < m_data.size(); ++i) {
        if (i < vlen) {
            m_data[i] = *(rhs.begin() + i);
            if (m_modulus.m_value != 0)
                m_data[i].m_value = m_data[i].m_value % m_modulus.m_value;
        } else {
            m_data[i].m_value = 0;
        }
    }
    return *this;
}

template <class IntegerType>
NativeVectorT<IntegerType>& NativeVectorT<IntegerType>::operator=(std::initializer_list<uint64_t> rhs) noexcept {
    const size_t vlen = rhs.size();
    if (m_data.size() < vlen)
        m_data.resize(vlen);
    for (size_t i = 0; i < m_data.size(); ++i) {
        if (i < vlen) {
            m_data[i].m_value = BasicInt(*(rhs.begin() + i));
            if (m_modulus.m_value != 0)
                m_data[i].m_value = m_data[i].m_value % m_modulus.m_value;
        } else {
            m_data[i].m_value = 0;
        }
    }
    return *this;
}

/**Switches the integers in the vector to values corresponding to the new
 * modulus.
 * Algorithm: Integer i, Old Modulus om, New Modulus nm,
 * delta = abs(om-nm):
 *  Case 1: om < nm
 *    if i > om/2
 *      i' = i + delta
 *  Case 2: om > nm
 *    i > om/2 i' = i-delta
 */
template <class IntegerType>
NativeVectorT<IntegerType>::NativeVectorT(const NativeVectorT& v, const IntegerType& modulus) noexcept
    : m_data(v.m_data.size()) {
    // same three branches as SwitchModulus below, reading from v instead of in place
    this->SetModulus(modulus);
    const auto ov{v.m_modulus.m_value};
    const auto nv{modulus.m_value};
    const auto halfQ{ov >> 1};
    const size_t size{m_data.size()};
    if (nv > ov) {
        const auto diff{nv - ov};
        for (size_t i = 0; i < size; ++i) {
            const auto x{v.m_data[i].m_value};
            m_data[i].m_value = x + centeredCorrectionLane(x, halfQ, diff);
        }
    } else if (nv > halfQ) {
        const auto diff{ov - nv};
        for (size_t i = 0; i < size; ++i) {
            const auto x{v.m_data[i].m_value};
            m_data[i].m_value = x - centeredCorrectionLane(x, halfQ, diff);
        }
    } else {
        GeneralShrinkLoop(m_data.data(), v.m_data.data(), size, ov, nv);
    }
}

template <class IntegerType>
void NativeVectorT<IntegerType>::SwitchModulus(const IntegerType& modulus) {
    const auto ov{m_modulus.m_value};
    const auto nv{modulus.m_value};
    const auto halfQ{ov >> 1};
    const size_t size{m_data.size()};
    if (nv > ov) {
        const auto diff{nv - ov};
        for (size_t i = 0; i < size; ++i)
            m_data[i].m_value += centeredCorrectionLane(m_data[i].m_value, halfQ, diff);
    } else if (nv > halfQ) {
        // new modulus within 2x of the old one: a single conditional subtract fully
        // reduces every value (v <= halfQ < nv, and v > halfQ maps into [0, nv))
        const auto diff{ov - nv};
        for (size_t i = 0; i < size; ++i)
            m_data[i].m_value -= centeredCorrectionLane(m_data[i].m_value, halfQ, diff);
    } else {
        GeneralShrinkLoop(m_data.data(), m_data.data(), size, ov, nv);
    }
    this->SetModulus(modulus);
}

template <class IntegerType>
void NativeVectorT<IntegerType>::LazySwitchModulus(const IntegerType& modulus) {
    for (auto& v : m_data)
        v.ModEq(modulus);
    this->SetModulus(modulus);
}

template <class IntegerType>
NativeVectorT<IntegerType>& NativeVectorT<IntegerType>::MultAccEqNoCheck(const NativeVectorT& V, const IntegerType& I) {
    auto iv{I};
    auto mv{m_modulus};
    if (iv.m_value >= mv.m_value)
        iv.ModEq(mv);
    auto iinv{iv.PrepModMulConst(mv)};
    // ModMulFastConst followed by ModAddFastEq, flattened so the constants stay in registers and
    // both corrections are selects; V may hold unreduced values, as ModMulFastConst allows
    using NInt = decltype(mv.m_value);
    const NInt m{mv.m_value};
    const NInt bv{iv.m_value};
    const NInt bp{iinv.m_value};
    IntegerType* acc{m_data.data()};
    const IntegerType* vd{V.m_data.data()};
    const size_t size{m_data.size()};
    for (size_t i = 0; i < size; ++i) {
        const NInt x{vd[i].m_value};
        const NInt q{static_cast<NInt>(IntegerType::MultDHi(x, bp) + 1)};
        const NInt y{static_cast<NInt>(x * bv - q * m)};
        const NInt r{static_cast<NInt>(y + (m & topBitMask(y)))};
        acc[i].m_value = condSubLane(static_cast<NInt>(acc[i].m_value + r), m);
    }
    return *this;
}

template <class IntegerType>
NativeVectorT<IntegerType> NativeVectorT<IntegerType>::Mod(const IntegerType& modulus) const {
    auto ans(*this);
    ans.ModEq(modulus);
    return ans;
}

template <class IntegerType>
NativeVectorT<IntegerType>& NativeVectorT<IntegerType>::ModEq(const IntegerType& modulus) {
    if (modulus.m_value == 2)
        return this->NativeVectorT::ModByTwoEq();
    const auto ov{m_modulus.m_value};
    const auto nv{modulus.m_value};
    const auto halfQ{ov >> 1};
    const size_t size{m_data.size()};
    if (nv > ov) {
        const auto diff{nv - ov};
        for (size_t i = 0; i < size; ++i)
            m_data[i].m_value += centeredCorrectionLane(m_data[i].m_value, halfQ, diff);
    } else if (nv > halfQ) {
        // new modulus within 2x of the old one: every value is below ov by the class
        // invariant, so a single conditional subtract fully reduces it
        const auto diff{ov - nv};
        for (size_t i = 0; i < size; ++i)
            m_data[i].m_value -= centeredCorrectionLane(m_data[i].m_value, halfQ, diff);
    } else {
        GeneralShrinkLoop(m_data.data(), m_data.data(), size, ov, nv);
    }
    return *this;
}

template <class IntegerType>
NativeVectorT<IntegerType>& NativeVectorT<IntegerType>::ModReduceEq() {
    const auto mv{m_modulus.m_value};
    const size_t size{m_data.size()};
    using DInt = typename IntegerType::DNativeInt;
    if constexpr (sizeof(DInt) > sizeof(BasicInt)) {
        const int64_t e{static_cast<int64_t>(lbcrypto::GetMSB(mv)) - 2};
        if (e >= 1) {
            const BasicInt mu{IntegerType::DivD(BasicInt(1) << e, 0, mv)};
            for (size_t i = 0; i < size; ++i) {
                const BasicInt v{m_data[i].m_value};
                if (v < mv)
                    continue;
                BasicInt av{v - static_cast<BasicInt>(IntegerType::MultDHi(v, mu) >> e) * mv};
                m_data[i].m_value = (av >= mv) ? av - mv : av;
            }
            return *this;
        }
    }
    for (size_t i = 0; i < size; ++i) {
        if (m_data[i].m_value >= mv)
            m_data[i].m_value %= mv;
    }
    return *this;
}

template <class IntegerType>
NativeVectorT<IntegerType> NativeVectorT<IntegerType>::ModAdd(const IntegerType& b) const {
    auto mv{m_modulus.m_value};
    auto bv{b};
    if (bv.m_value >= mv)
        bv.ModEq(m_modulus);
    const size_t size{m_data.size()};
    NativeVectorT ans(size, m_modulus, lbcrypto::UninitializedTag{});
    for (size_t i = 0; i < size; ++i)
        ans.m_data[i].m_value = modAddLane(m_data[i].m_value, bv.m_value, mv);
    return ans;
}

template <class IntegerType>
NativeVectorT<IntegerType>& NativeVectorT<IntegerType>::ModAddEq(const IntegerType& b) {
    auto mv{m_modulus.m_value};
    auto bv{b};
    if (bv.m_value >= mv)
        bv.ModEq(m_modulus);
    const size_t size{m_data.size()};
    for (size_t i = 0; i < size; ++i)
        m_data[i].m_value = modAddLane(m_data[i].m_value, bv.m_value, mv);
    return *this;
}

template <class IntegerType>
NativeVectorT<IntegerType> NativeVectorT<IntegerType>::ModAddAtIndex(size_t i, const IntegerType& b) const {
    auto ans(*this);
    ans.at(i).ModAddEq(b, m_modulus);
    return ans;
}

template <class IntegerType>
NativeVectorT<IntegerType>& NativeVectorT<IntegerType>::ModAddAtIndexEq(size_t i, const IntegerType& b) {
    this->NativeVectorT::at(i).ModAddEq(b, m_modulus);
    return *this;
}

template <class IntegerType>
NativeVectorT<IntegerType> NativeVectorT<IntegerType>::ModAdd(const NativeVectorT& b) const {
    if (m_data.size() != b.m_data.size() || m_modulus != b.m_modulus)
        OPENFHE_THROW("Called on NativeVectorT's with different parameters.");
#if defined(__clang__)
    // clang fuses the copy into the op loop; the single-pass form pays the result's
    // zero-init as a separate pass and loses 4-6% (gcc does not fuse and wins single-pass)
    auto ans(*this);
    ans.ModAddEq(b);
    return ans;
#else
    const auto mv{m_modulus.m_value};
    const size_t size{m_data.size()};
    NativeVectorT ans(size, m_modulus, lbcrypto::UninitializedTag{});
    for (size_t i = 0; i < size; ++i)
        ans.m_data[i].m_value = modAddLane(m_data[i].m_value, b.m_data[i].m_value, mv);
    return ans;
#endif
}

template <class IntegerType>
NativeVectorT<IntegerType>& NativeVectorT<IntegerType>::ModAddEq(const NativeVectorT& b) {
    if (m_data.size() != b.m_data.size() || m_modulus != b.m_modulus)
        OPENFHE_THROW("Called on NativeVectorT's with different parameters.");
    const auto mv{m_modulus.m_value};
    const size_t size{m_data.size()};
    for (size_t i = 0; i < size; ++i)
        m_data[i].m_value = modAddLane(m_data[i].m_value, b.m_data[i].m_value, mv);
    return *this;
}

template <class IntegerType>
NativeVectorT<IntegerType> NativeVectorT<IntegerType>::ModSub(const IntegerType& b) const {
    auto mv{m_modulus.m_value};
    auto bv{b};
    if (bv.m_value >= mv)
        bv.ModEq(m_modulus);
    const size_t size{m_data.size()};
    NativeVectorT ans(size, m_modulus, lbcrypto::UninitializedTag{});
    for (size_t i = 0; i < size; ++i)
        ans.m_data[i].m_value = modSubLane(m_data[i].m_value, bv.m_value, mv);
    return ans;
}

template <class IntegerType>
NativeVectorT<IntegerType>& NativeVectorT<IntegerType>::ModSubEq(const IntegerType& b) {
    auto mv{m_modulus.m_value};
    auto bv{b};
    if (bv.m_value >= mv)
        bv.ModEq(m_modulus);
    const size_t size{m_data.size()};
    for (size_t i = 0; i < size; ++i)
        m_data[i].m_value = modSubLane(m_data[i].m_value, bv.m_value, mv);
    return *this;
}

template <class IntegerType>
NativeVectorT<IntegerType> NativeVectorT<IntegerType>::ModSub(const NativeVectorT& b) const {
    if (m_data.size() != b.m_data.size() || m_modulus != b.m_modulus)
        OPENFHE_THROW("Called on NativeVectorT's with different parameters.");
#if defined(__clang__)
    auto ans(*this);
    ans.ModSubEq(b);
    return ans;
#else
    const auto mv{m_modulus.m_value};
    const size_t size{m_data.size()};
    NativeVectorT ans(size, m_modulus, lbcrypto::UninitializedTag{});
    for (size_t i = 0; i < size; ++i)
        ans.m_data[i].m_value = modSubLane(m_data[i].m_value, b.m_data[i].m_value, mv);
    return ans;
#endif
}

template <class IntegerType>
NativeVectorT<IntegerType>& NativeVectorT<IntegerType>::ModSubEq(const NativeVectorT& b) {
    if (m_data.size() != b.m_data.size() || m_modulus != b.m_modulus)
        OPENFHE_THROW("Called on NativeVectorT's with different parameters.");
    const auto mv{m_modulus.m_value};
    const size_t size{m_data.size()};
    for (size_t i = 0; i < size; ++i)
        m_data[i].m_value = modSubLane(m_data[i].m_value, b.m_data[i].m_value, mv);
    return *this;
}

template <class IntegerType>
NativeVectorT<IntegerType> NativeVectorT<IntegerType>::ModMul(const IntegerType& b) const {
    auto mv{m_modulus};
    auto bv{b};
    if (bv.m_value >= mv.m_value)
        bv.ModEq(mv);
    auto bconst{bv.PrepModMulConst(mv)};
#if defined(__clang__)
    auto ans(*this);
    for (size_t i = 0; i < ans.m_data.size(); ++i)
        ans.m_data[i].ModMulFastConstEq(bv, mv, bconst);
    return ans;
#else
    const size_t size{m_data.size()};
    NativeVectorT ans(size, m_modulus, lbcrypto::UninitializedTag{});
    for (size_t i = 0; i < size; ++i)
        ans.m_data[i] = m_data[i].ModMulFastConst(bv, mv, bconst);
    return ans;
#endif
}

template <class IntegerType>
NativeVectorT<IntegerType>& NativeVectorT<IntegerType>::ModMulEq(const IntegerType& b) {
    auto mv{m_modulus};
    auto bv{b};
    if (bv.m_value >= mv.m_value)
        bv.ModEq(mv);
    auto bconst{bv.PrepModMulConst(mv)};
    for (size_t i = 0; i < m_data.size(); ++i)
        m_data[i].ModMulFastConstEq(bv, mv, bconst);
    return *this;
}

template <class IntegerType>
NativeVectorT<IntegerType> NativeVectorT<IntegerType>::ModMul(const NativeVectorT& b) const {
    if (m_data.size() != b.m_data.size() || m_modulus != b.m_modulus)
        OPENFHE_THROW("Called on NativeVectorT's with different parameters.");
    const size_t size{m_data.size()};
    NativeVectorT ans(size, m_modulus, lbcrypto::UninitializedTag{});
    BarrettModMulLoop(ans.m_data.data(), m_data.data(), b.m_data.data(), size, m_modulus);
    return ans;
}

template <class IntegerType>
NativeVectorT<IntegerType>& NativeVectorT<IntegerType>::ModMulEq(const NativeVectorT& b) {
    if (m_data.size() != b.m_data.size() || m_modulus != b.m_modulus)
        OPENFHE_THROW("Called on NativeVectorT's with different parameters.");
    BarrettModMulLoop(m_data.data(), b.m_data.data(), m_data.size(), m_modulus);
    return *this;
}

template <class IntegerType>
NativeVectorT<IntegerType> NativeVectorT<IntegerType>::ModByTwo() const {
    auto halfQ{m_modulus.m_value >> 1};
    const size_t size{m_data.size()};
    NativeVectorT ans(size, m_modulus, lbcrypto::UninitializedTag{});
    for (size_t i = 0; i < size; ++i)
        ans.m_data[i].m_value = 0x1 & (m_data[i].m_value ^ (m_data[i].m_value > halfQ));
    return ans;
}

template <class IntegerType>
NativeVectorT<IntegerType>& NativeVectorT<IntegerType>::ModByTwoEq() {
    auto halfQ{m_modulus.m_value >> 1};
    for (size_t i = 0; i < m_data.size(); ++i)
        m_data[i].m_value = 0x1 & (m_data[i].m_value ^ (m_data[i].m_value > halfQ));
    return *this;
}

template <class IntegerType>
NativeVectorT<IntegerType> NativeVectorT<IntegerType>::ModExp(const IntegerType& b) const {
    auto mv{m_modulus};
    auto bv{b};
    auto ans(*this);
    for (size_t i = 0; i < ans.m_data.size(); ++i)
        ans[i] = ans[i].ModExp(bv, mv);
    return ans;
}

template <class IntegerType>
NativeVectorT<IntegerType>& NativeVectorT<IntegerType>::ModExpEq(const IntegerType& b) {
    auto mv{m_modulus};
    auto bv{b};
    for (size_t i = 0; i < m_data.size(); ++i)
        m_data[i] = m_data[i].ModExp(bv, mv);
    return *this;
}

template <class IntegerType>
NativeVectorT<IntegerType> NativeVectorT<IntegerType>::MultWithOutMod(const NativeVectorT& b) const {
    if (m_data.size() != b.m_data.size() || m_modulus != b.m_modulus)
        OPENFHE_THROW("Called on NativeVectorT's with different parameters.");
    const size_t size{m_data.size()};
    NativeVectorT ans(size, m_modulus, lbcrypto::UninitializedTag{});
    for (size_t i = 0; i < size; ++i)
        ans.m_data[i].m_value = m_data[i].m_value * b.m_data[i].m_value;
    return ans;
}

template <class IntegerType>
NativeVectorT<IntegerType> NativeVectorT<IntegerType>::MultiplyAndRound(const IntegerType& p,
                                                                        const IntegerType& q) const {
    auto ans(*this);
    ans.MultiplyAndRoundEq(p, q);
    return ans;
}

template <class IntegerType>
NativeVectorT<IntegerType>& NativeVectorT<IntegerType>::MultiplyAndRoundEq(const IntegerType& p, const IntegerType& q) {
    auto halfQ{m_modulus.m_value >> 1};
    auto mv{m_modulus};
    if (p < q && ((q.m_value | mv.m_value) >> (IntegerType::MaxBits() - 1)) == 0) {
        const BasicInt pv{p.m_value};
        const BasicInt qv{q.m_value};
        const BasicInt pInv{p.PrepModMulConst(q).m_value};
        const BasicInt up{qv - (qv >> 1)};
        const BasicInt mvv{mv.m_value};
        const BasicInt mvp1{mvv + 1};
        const size_t size{m_data.size()};
        for (size_t i = 0; i < size; ++i) {
            const BasicInt x{m_data[i].m_value};
            const BasicInt neg{topBitMask(static_cast<BasicInt>(halfQ - x))};
            const BasicInt y{(x ^ neg) + (neg & mvp1)};
            BasicInt a{IntegerType::MultDHi(y, pInv)};
            BasicInt r{y * pv - a * qv};
            const BasicInt c{topBitMask(static_cast<BasicInt>(r - qv))};
            a += 1 + c;
            r -= qv & ~c;
            a += 1 + topBitMask(static_cast<BasicInt>(r - up));
            // -a for a negative input, and the modulus is added only to a negative value: unlike mv - a, this maps
            // a rounded magnitude of 0 to 0 and not to the modulus
            const BasicInt s{(a ^ neg) - neg};
            m_data[i].m_value = s + (mvv & topBitMask(s));
        }
        return *this;
    }
    for (size_t i = 0; i < m_data.size(); ++i) {
        if (m_data[i].m_value > halfQ) {
            // reduce before negating: for p > q the rounded magnitude can exceed the modulus
            auto r{(mv - m_data[i]).MultiplyAndRound(p, q).Mod(mv)};
            m_data[i] = (r.m_value == 0) ? r : mv - r;
        } else {
            m_data[i] = m_data[i].MultiplyAndRound(p, q).Mod(mv);
        }
    }
    return *this;
}

template <class IntegerType>
NativeVectorT<IntegerType> NativeVectorT<IntegerType>::DivideAndRound(const IntegerType& q) const {
    auto halfQ{m_modulus.m_value >> 1};
    auto mv{m_modulus};
    auto ans(*this);
    for (size_t i = 0; i < ans.m_data.size(); ++i) {
        if (ans[i].m_value > halfQ) {
            auto&& tmp{mv - ans[i]};
            ans[i] = mv - tmp.DivideAndRound(q);
        } else {
            ans[i] = ans[i].DivideAndRound(q);
        }
    }
    return ans;
}

template <class IntegerType>
NativeVectorT<IntegerType>& NativeVectorT<IntegerType>::DivideAndRoundEq(const IntegerType& q) {
    auto halfQ{m_modulus.m_value >> 1};
    auto mv{m_modulus};
    for (size_t i = 0; i < m_data.size(); ++i) {
        if (m_data[i].m_value > halfQ) {
            auto&& tmp{mv - m_data[i]};
            m_data[i] = mv - tmp.DivideAndRound(q);
        } else {
            m_data[i] = m_data[i].DivideAndRound(q);
        }
    }
    return *this;
}

template <class IntegerType>
std::vector<NativeVectorT<IntegerType>> NativeVectorT<IntegerType>::BaseDecompose(uint32_t digitLen) const {
    const BasicInt q = m_modulus.m_value;
    const uint32_t nW = (m_modulus.GetMSB() + digitLen - 1) / digitLen;
    const auto mask = static_cast<BasicInt>((uint64_t{1} << digitLen) - 1);
    const uint32_t n = m_data.size();
    std::vector<NativeVectorT> result;
    result.reserve(nW);

    if (nW * digitLen + 1 > IntegerType::MaxBits() || q <= 1) {
        // not enough headroom for the bias: plain unsigned digit windows
        for (uint32_t w = 0; w < nW; ++w) {
            NativeVectorT d(n, m_modulus);
            const uint32_t shift = w * digitLen;
            for (uint32_t i = 0; i < n; ++i)
                d[i].m_value = (m_data[i].m_value >> shift) & mask;
            result.push_back(std::move(d));
        }
        return result;
    }

    // bias by H (gHalf in every digit position) once; every balanced digit is then an
    // independent window: digit_w = (((x~ + H) >> w*digitLen) & mask) - h, x~ centered.
    const BasicInt h = BasicInt{1} << (digitLen - 1);
    const BasicInt qHalf = q >> 1;
    BasicInt H{0};
    for (uint32_t i = 0; i < nW; ++i)
        H += h << (i * digitLen);
    std::vector<BasicInt> biased(n);
    for (uint32_t i = 0; i < n; ++i) {
        // borrow of (qHalf - x) is 1 exactly when x > qHalf, i.e. x is negative centered
        const BasicInt borrow = (qHalf - m_data[i].m_value) >> (IntegerType::MaxBits() - 1);
        biased[i] = m_data[i].m_value + H - (q & (0 - borrow));
    }

    for (uint32_t w = 0; w < nW; ++w) {
        NativeVectorT d(n, m_modulus);
        const uint32_t shift = w * digitLen;
        if (w + 1 < nW) {
            for (uint32_t i = 0; i < n; ++i) {
                const BasicInt v = (biased[i] >> shift) & mask;
                const BasicInt addq = q & ((v >> (digitLen - 1)) - 1);  // q exactly when v < h
                d[i].m_value = v - h + addq;
            }
        } else {  // the top window is unmasked so it absorbs the remaining quotient (v < 3h)
            for (uint32_t i = 0; i < n; ++i) {
                const BasicInt v = biased[i] >> shift;
                BasicInt s = v >> (digitLen - 1);  // in {0, 1, 2}
                s = (s | (s >> 1)) & 0x1;
                const BasicInt addq = q & (s - 1);
                d[i].m_value = v - h + addq;
            }
        }
        result.push_back(std::move(d));
    }
    return result;
}

template <class IntegerType>
NativeVectorT<IntegerType> NativeVectorT<IntegerType>::GetDigitAtIndexForBase(uint32_t index, uint32_t base) const {
    auto digitLen = lbcrypto::GetMSB(base - 1);  // == ceil(log2(base))
    uint32_t shift{(index - 1) * digitLen};
    if (shift >= IntegerType::MaxBits())
        return NativeVectorT(m_data.size(), m_modulus);
    const auto mask = static_cast<BasicInt>((uint64_t{1} << digitLen) - 1);
    const size_t size{m_data.size()};
    NativeVectorT ans(size, m_modulus, lbcrypto::UninitializedTag{});
    for (size_t i = 0; i < size; ++i)
        ans.m_data[i].m_value = (m_data[i].m_value >> shift) & mask;
    return ans;
}

template <class IntegerType>
void NativeVectorT<IntegerType>::BarrettModMulLoop(IntegerType* a, const IntegerType* b, size_t size,
                                                   const IntegerType& modulus) {
    using NInt = decltype(modulus.m_value);
    using DInt = typename IntegerType::DNativeInt;
    if constexpr (sizeof(NInt) == sizeof(uint64_t)) {
        BarrettPortableLoop<false>(a, a, b, size, modulus);
    } else if constexpr (sizeof(DInt) > sizeof(NInt)) {
        const NInt mv{modulus.m_value};
        const int64_t n{static_cast<int64_t>(modulus.GetMSB()) - 2};
        const NInt mu{modulus.ComputeMu().m_value};
        for (size_t i = 0; i < size; ++i) {
#if defined(__clang__) && defined(__x86_64__) && defined(__AVX2__)
            DInt prod{static_cast<DInt>(a[i].m_value) * b[i].m_value};
            NInt qhat{static_cast<NInt>((static_cast<DInt>(static_cast<NInt>(prod >> n)) * mu) >> (n + 7))};
            NInt r{static_cast<NInt>(prod) - qhat * mv};
#else
            typename IntegerType::typeD prod;
            IntegerType::MultD(a[i].m_value, b[i].m_value, prod);
            NInt r{prod.lo};
            IntegerType::MultD(IntegerType::RShiftD(prod, n), mu, prod);
            r -= IntegerType::RShiftD(prod, n + 7) * mv;
#endif
            if (r >= mv)
                r -= mv;
            a[i].m_value = r;
        }
    } else {
        const auto mu{modulus.ComputeMu()};
        for (size_t i = 0; i < size; ++i)
            a[i].ModMulFastEq(b[i], modulus, mu);
    }
}

template <class IntegerType>
void NativeVectorT<IntegerType>::BarrettModMulLoop(IntegerType* dst, const IntegerType* a, const IntegerType* b,
                                                   size_t size, const IntegerType& modulus) {
    using NInt = decltype(modulus.m_value);
    using DInt = typename IntegerType::DNativeInt;
    if constexpr (sizeof(NInt) == sizeof(uint64_t)) {
        BarrettPortableLoop<false>(dst, a, b, size, modulus);
    } else if constexpr (sizeof(DInt) > sizeof(NInt)) {
        const NInt mv{modulus.m_value};
        const int64_t n{static_cast<int64_t>(modulus.GetMSB()) - 2};
        const NInt mu{modulus.ComputeMu().m_value};
        for (size_t i = 0; i < size; ++i) {
#if defined(__clang__) && defined(__x86_64__) && defined(__AVX2__)
            DInt prod{static_cast<DInt>(a[i].m_value) * b[i].m_value};
            NInt qhat{static_cast<NInt>((static_cast<DInt>(static_cast<NInt>(prod >> n)) * mu) >> (n + 7))};
            NInt r{static_cast<NInt>(prod) - qhat * mv};
#else
            typename IntegerType::typeD prod;
            IntegerType::MultD(a[i].m_value, b[i].m_value, prod);
            NInt r{prod.lo};
            IntegerType::MultD(IntegerType::RShiftD(prod, n), mu, prod);
            r -= IntegerType::RShiftD(prod, n + 7) * mv;
#endif
            if (r >= mv)
                r -= mv;
            dst[i].m_value = r;
        }
    } else {
        const auto mu{modulus.ComputeMu()};
        for (size_t i = 0; i < size; ++i)
            dst[i] = a[i].ModMulFast(b[i], modulus, mu);
    }
}

template <class IntegerType>
void NativeVectorT<IntegerType>::BarrettMultAccLoop(IntegerType* acc, const IntegerType* a, const IntegerType* b,
                                                    size_t size, const IntegerType& modulus) {
    using NInt = decltype(modulus.m_value);
    using DInt = typename IntegerType::DNativeInt;
    if constexpr (sizeof(NInt) == sizeof(uint64_t)) {
        BarrettPortableLoop<true>(acc, a, b, size, modulus);
    } else if constexpr (sizeof(DInt) > sizeof(NInt)) {
        const NInt mv{modulus.m_value};
        const int64_t n{static_cast<int64_t>(modulus.GetMSB()) - 2};
        const NInt mu{modulus.ComputeMu().m_value};
        for (size_t i = 0; i < size; ++i) {
#if defined(__clang__) && defined(__x86_64__) && defined(__AVX2__)
            DInt prod{static_cast<DInt>(a[i].m_value) * b[i].m_value};
            NInt qhat{static_cast<NInt>((static_cast<DInt>(static_cast<NInt>(prod >> n)) * mu) >> (n + 7))};
            NInt r{static_cast<NInt>(prod) - qhat * mv};
#else
            typename IntegerType::typeD prod;
            IntegerType::MultD(a[i].m_value, b[i].m_value, prod);
            NInt r{prod.lo};
            IntegerType::MultD(IntegerType::RShiftD(prod, n), mu, prod);
            r -= IntegerType::RShiftD(prod, n + 7) * mv;
#endif
            r = condSubLane(r, mv);
            acc[i].m_value = condSubLane(static_cast<NInt>(acc[i].m_value + r), mv);
        }
    } else {
        const auto mu{modulus.ComputeMu()};
        for (size_t i = 0; i < size; ++i)
            acc[i].ModAddFastEq(a[i].ModMulFast(b[i], modulus, mu), modulus);
    }
}

template <class IntegerType>
template <bool kAccumulate>
void NativeVectorT<IntegerType>::BarrettPortableLoop(IntegerType* dst, const IntegerType* a, const IntegerType* b,
                                                     size_t size, const IntegerType& modulus) {
    constexpr int64_t W{IntegerType::MaxBits()};
    const BasicInt mv{modulus.m_value};
    const int64_t n{static_cast<int64_t>(modulus.GetMSB()) - 2};
    const BasicInt mu{modulus.ComputeMu().m_value};
    const int64_t hiShift{n + 7 > W ? n + 7 - W : 0};
    const BasicInt muHi{static_cast<BasicInt>(mu << (W - 7 - n + hiShift))};
    if (hiShift == 0)
        BarrettLanes<0, kAccumulate>(dst, a, b, size, mv, n, muHi, hiShift);
    else if (hiShift == 1)
        BarrettLanes<1, kAccumulate>(dst, a, b, size, mv, n, muHi, hiShift);
    else
        BarrettLanes<-1, kAccumulate>(dst, a, b, size, mv, n, muHi, hiShift);
}

template <class IntegerType>
template <int kHiShift, bool kAccumulate>
void NativeVectorT<IntegerType>::BarrettLanes(IntegerType* dst, const IntegerType* a, const IntegerType* b, size_t size,
                                              BasicInt mv, int64_t n, BasicInt muHi, int64_t hiShift) {
#ifdef OPENFHE_BARRETT_MAC_CHUNK
    if constexpr (kAccumulate) {
        IntegerType prod[OPENFHE_BARRETT_MAC_CHUNK];
        for (size_t base = 0; base < size; base += OPENFHE_BARRETT_MAC_CHUNK) {
            const size_t len{std::min<size_t>(OPENFHE_BARRETT_MAC_CHUNK, size - base)};
            BarrettLanes<kHiShift, false>(prod, a + base, b + base, len, mv, n, muHi, hiShift);
            IntegerType* acc{dst + base};
            for (size_t i = 0; i < len; ++i)
                acc[i].m_value = modAddLane(acc[i].m_value, prod[i].m_value, mv);
        }
        return;
    }
#endif
#if defined(__clang__)
    #pragma clang loop vectorize(disable)
#endif
    for (size_t i = 0; i < size; ++i) {
        typename IntegerType::typeD prod;
        IntegerType::MultD(a[i].m_value, b[i].m_value, prod);
        BasicInt q{IntegerType::MultDHi(IntegerType::RShiftD(prod, n), muHi)};
        if constexpr (kHiShift > 0)
            q >>= kHiShift;
        else if constexpr (kHiShift < 0)
            q >>= hiShift;
        const BasicInt r{condSubLane(static_cast<BasicInt>(prod.lo - q * mv), mv)};
        if constexpr (kAccumulate)
            dst[i].m_value = condSubLane(static_cast<BasicInt>(dst[i].m_value + r), mv);
        else
            dst[i].m_value = r;
    }
}

template <class IntegerType>
NativeVectorT<IntegerType>& NativeVectorT<IntegerType>::ModMulNoCheckEq(const NativeVectorT& b) {
    BarrettModMulLoop(m_data.data(), b.m_data.data(), m_data.size(), m_modulus);
    return *this;
}

template <class IntegerType>
NativeVectorT<IntegerType>& NativeVectorT<IntegerType>::MultAccEqNoCheck(const NativeVectorT& a,
                                                                         const NativeVectorT& b) {
    BarrettMultAccLoop(m_data.data(), a.m_data.data(), b.m_data.data(), m_data.size(), m_modulus);
    return *this;
}

template class NativeVectorT<NativeInteger>;
#if NATIVEINT != 32
template class NativeVectorT<NativeInteger32>;
#endif

}  // namespace intnat
