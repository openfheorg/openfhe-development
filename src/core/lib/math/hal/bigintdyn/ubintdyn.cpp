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

/*
  This file contains the main class for unsigned big integers: ubint. Big integers are represented as arrays of
  machine native unsigned integers. The native integer type is supplied as a template parameter.
  Currently implementation based on uint32_t and uint64_t is supported. a native double the base integer size is also needed.
 */

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <memory>
#include <utility>

#include "config_core.h"
#ifdef WITH_BE4

    #include <iostream>
    #include <limits>
    #include <string>
    #include <vector>

    #include "math/math-hal.h"
    #include "utils/exception.h"
    #include "utils/inttypes.h"
    #include "utils/serializable.h"

namespace bigintdyn {

namespace {

template <typename limb_t>
using DoubleLimb = typename DataTypes<limb_t>::DoubleType;

// work space for the limb kernels: on the stack unless the operands are large
template <typename limb_t>
class LimbScratch {
  public:
    explicit LimbScratch(size_t size) {
        if (size > STACK_LIMBS) {
            m_heap.reset(new limb_t[size]);
            m_data = m_heap.get();
        }
    }

    limb_t* data() noexcept {
        return m_data;
    }

  private:
    static constexpr size_t STACK_LIMBS{128};
    limb_t m_stack[STACK_LIMBS];
    std::unique_ptr<limb_t[]> m_heap;
    limb_t* m_data{m_stack};
};

// The kernels below work on little-endian limb arrays. An array that holds a value has no leading
// zero limbs, except for the value zero, which is one zero limb.

template <typename limb_t>
size_t TrimLimbs(const limb_t* a, size_t n) noexcept {
    while (n > 1 && a[n - 1] == 0)
        --n;
    return n;
}

template <typename limb_t>
int CompareLimbs(const limb_t* a, size_t an, const limb_t* b, size_t bn) noexcept {
    if (an != bn)
        return an < bn ? -1 : 1;
    for (size_t i = an; i-- > 0;) {
        if (a[i] != b[i])
            return a[i] < b[i] ? -1 : 1;
    }
    return 0;
}

// r = a + b for an >= bn; r has an limbs and the carry is returned. r may be a or b.
template <typename limb_t>
limb_t AddLimbs(limb_t* r, const limb_t* a, size_t an, const limb_t* b, size_t bn) noexcept {
    constexpr uint32_t limbBits{sizeof(limb_t) * 8};
    using Dlimb_t = DoubleLimb<limb_t>;
    Dlimb_t ofl{0};
    size_t i{0};
    for (; i < bn; ++i, ofl >>= limbBits)
        r[i] = static_cast<limb_t>(ofl += static_cast<Dlimb_t>(a[i]) + b[i]);
    for (; i < an; ++i, ofl >>= limbBits)
        r[i] = static_cast<limb_t>(ofl += a[i]);
    return static_cast<limb_t>(ofl);
}

// r = a - b for a >= b; r has an limbs. r may be a or b.
template <typename limb_t>
void SubLimbs(limb_t* r, const limb_t* a, size_t an, const limb_t* b, size_t bn) noexcept {
    constexpr uint32_t limbBits{sizeof(limb_t) * 8};
    using Dlimb_t = DoubleLimb<limb_t>;
    Dlimb_t borrow{0};
    size_t i{0};
    for (; i < bn; ++i) {
        const Dlimb_t d{static_cast<Dlimb_t>(a[i]) - b[i] - borrow};
        r[i] = static_cast<limb_t>(d);
        borrow = (d >> limbBits) & 0x1;
    }
    for (; i < an; ++i) {
        const Dlimb_t d{static_cast<Dlimb_t>(a[i]) - borrow};
        r[i] = static_cast<limb_t>(d);
        borrow = (d >> limbBits) & 0x1;
    }
}

// r = a * b; r has an + bn limbs and is neither a nor b
template <typename limb_t>
void MulLimbs(limb_t* r, const limb_t* a, size_t an, const limb_t* b, size_t bn) noexcept {
    constexpr uint32_t limbBits{sizeof(limb_t) * 8};
    using Dlimb_t = DoubleLimb<limb_t>;
    Dlimb_t ofl{0};
    const Dlimb_t b0{b[0]};
    for (size_t j = 0; j < an; ++j, ofl >>= limbBits)
        r[j] = static_cast<limb_t>(ofl += b0 * a[j]);
    r[an] = static_cast<limb_t>(ofl);
    for (size_t i = 1; i < bn; ++i) {
        const Dlimb_t bi{b[i]};
        limb_t* ri{r + i};
        ofl = 0;
        for (size_t j = 0; j < an; ++j, ofl >>= limbBits)
            ri[j] = static_cast<limb_t>(ofl += bi * a[j] + ri[j]);
        ri[an] = static_cast<limb_t>(ofl);
    }
}

// Division of two limbs by one with a precomputed reciprocal: Moller and Granlund, "Improved
// division by invariant integers" (IEEE Transactions on Computers, 2011), Algorithm 4. B is the limb base.

// floor((B^2 - 1) / d) - B for a d with its high-order bit set
template <typename limb_t>
limb_t Reciprocal(limb_t d) noexcept {
    constexpr uint32_t limbBits{sizeof(limb_t) * 8};
    using Dlimb_t = DoubleLimb<limb_t>;
    const limb_t dinv{static_cast<limb_t>(~d)};
    return static_cast<limb_t>(((static_cast<Dlimb_t>(dinv) << limbBits) | static_cast<limb_t>(-1)) / d);
}

// quotient of (u1 * B + u0) / d for u1 < d, a d with its high-order bit set and v = Reciprocal(d);
// the remainder goes to r
template <typename limb_t>
limb_t Div2By1(limb_t u1, limb_t u0, limb_t d, limb_t v, limb_t& r) noexcept {
    constexpr uint32_t limbBits{sizeof(limb_t) * 8};
    using Dlimb_t = DoubleLimb<limb_t>;
    const Dlimb_t q{static_cast<Dlimb_t>(v) * u1 + ((static_cast<Dlimb_t>(u1) << limbBits) | u0)};
    limb_t q1{static_cast<limb_t>((q >> limbBits) + 1)};
    limb_t rem{static_cast<limb_t>(u0 - q1 * d)};
    // this correction is as likely as not: applied with a mask instead of a branch
    const limb_t mask{static_cast<limb_t>(-static_cast<limb_t>(rem > static_cast<limb_t>(q)))};
    q1 = static_cast<limb_t>(q1 + mask);
    rem = static_cast<limb_t>(rem + (mask & d));
    if (rem >= d) {
        ++q1;
        rem = static_cast<limb_t>(rem - d);
    }
    r = rem;
    return q1;
}

// q = u / v for a nonzero one-limb v, and u mod v is returned; q has m limbs and may be u
template <typename limb_t>
limb_t DivRemByLimb(limb_t* q, const limb_t* u, size_t m, limb_t v) noexcept {
    constexpr uint32_t limbBits{sizeof(limb_t) * 8};
    const uint32_t shift{limbBits - lbcrypto::GetMSB(v)};
    const limb_t d{static_cast<limb_t>(v << shift)};
    const limb_t dinv{Reciprocal(d)};
    limb_t r{0};
    if (shift == 0) {
        for (size_t i = m; i-- > 0;)
            q[i] = Div2By1(r, u[i], d, dinv, r);
        return r;
    }
    const uint32_t rshift{limbBits - shift};
    r = static_cast<limb_t>(u[m - 1] >> rshift);
    for (size_t i = m; i-- > 1;)
        q[i] = Div2By1(r, static_cast<limb_t>((u[i] << shift) | (u[i - 1] >> rshift)), d, dinv, r);
    q[0] = Div2By1(r, static_cast<limb_t>(u[0] << shift), d, dinv, r);
    return static_cast<limb_t>(r >> shift);
}

template <typename limb_t>
limb_t RemByLimb(const limb_t* u, size_t m, limb_t v) noexcept {
    constexpr uint32_t limbBits{sizeof(limb_t) * 8};
    const uint32_t shift{limbBits - lbcrypto::GetMSB(v)};
    const limb_t d{static_cast<limb_t>(v << shift)};
    const limb_t dinv{Reciprocal(d)};
    limb_t r{0};
    if (shift == 0) {
        for (size_t i = m; i-- > 0;)
            Div2By1(r, u[i], d, dinv, r);
        return r;
    }
    const uint32_t rshift{limbBits - shift};
    r = static_cast<limb_t>(u[m - 1] >> rshift);
    for (size_t i = m; i-- > 1;)
        Div2By1(r, static_cast<limb_t>((u[i] << shift) | (u[i - 1] >> rshift)), d, dinv, r);
    Div2By1(r, static_cast<limb_t>(u[0] << shift), d, dinv, r);
    return static_cast<limb_t>(r >> shift);
}

// r = x >> shift for an n-limb x and a shift below the limb width; r may be x
template <typename limb_t>
void RShiftLimbs(limb_t* r, const limb_t* x, size_t n, uint32_t shift) noexcept {
    constexpr uint32_t limbBits{sizeof(limb_t) * 8};
    if (shift == 0) {
        std::copy(x, x + n, r);
        return;
    }
    using Dlimb_t = DoubleLimb<limb_t>;
    const uint32_t lshift{limbBits - shift};
    Dlimb_t ofl{static_cast<limb_t>(x[0] >> shift)};
    for (size_t i = 1; i < n; ++i, ofl >>= limbBits)
        r[i - 1] = static_cast<limb_t>(ofl |= static_cast<Dlimb_t>(x[i]) << lshift);
    r[n - 1] = static_cast<limb_t>(ofl);
}

// r = x << shift for an n-limb x and a shift below the limb width; the bits shifted out of x[n-1]
// are returned. r may be x.
template <typename limb_t>
limb_t LShiftLimbs(limb_t* r, const limb_t* x, size_t n, uint32_t shift) noexcept {
    constexpr uint32_t limbBits{sizeof(limb_t) * 8};
    using Dlimb_t = DoubleLimb<limb_t>;
    Dlimb_t ofl{0};
    for (size_t i = 0; i < n; ++i, ofl >>= limbBits)
        r[i] = static_cast<limb_t>(ofl |= static_cast<Dlimb_t>(x[i]) << shift);
    return static_cast<limb_t>(ofl);
}

/* Knuth's Algorithm D for an m-limb dividend u and an n-limb divisor v, with m >= n >= 2 and a
 nonzero v[n-1]. The divisor is shifted left until its high-order bit is set and the dividend
 is shifted by the same amount; that shift is returned. The m - n + 1 quotient limbs go to q
 unless q is null (leading zero limbs are possible). The remainder, still shifted, is left in
 un[0..n-1]. un has m + 1 limbs and vn has n limbs; neither overlaps u, v or q.
 The shifted divisor is kept negated, as B^n minus its value (B is the limb base), so that each
 step multiplies and adds: x - q * v = x + q * (B^n - v) - q * B^n. */
template <typename limb_t>
uint32_t DivRemKnuth(limb_t* q, limb_t* un, limb_t* vn, const limb_t* u, size_t m, const limb_t* v, size_t n) noexcept {
    constexpr uint32_t limbBits{sizeof(limb_t) * 8};
    using Dlimb_t = DoubleLimb<limb_t>;
    const uint32_t shift{limbBits - lbcrypto::GetMSB(v[n - 1])};
    if (shift == 0) {
        std::copy(v, v + n, vn);
        std::copy(u, u + m, un);
        un[m] = 0;
    } else {
        const uint32_t rshift{limbBits - shift};
        for (size_t i = n - 1; i > 0; --i)
            vn[i] = static_cast<limb_t>((v[i] << shift) | (v[i - 1] >> rshift));
        vn[0] = static_cast<limb_t>(v[0] << shift);
        un[m] = static_cast<limb_t>(u[m - 1] >> rshift);
        for (size_t i = m - 1; i > 0; --i)
            un[i] = static_cast<limb_t>((u[i] << shift) | (u[i - 1] >> rshift));
        un[0] = static_cast<limb_t>(u[0] << shift);
    }

    const limb_t vh{vn[n - 1]};
    const limb_t vhinv{Reciprocal(vh)};
    const Dlimb_t vl{vn[n - 2]};
    limb_t carry{1};
    for (size_t i = 0; i < n; ++i) {
        vn[i] = static_cast<limb_t>(~vn[i] + carry);
        carry &= static_cast<limb_t>(vn[i] == 0);
    }

    for (size_t j = m - n + 1; j-- > 0;) {
        limb_t* uj{un + j};
        // the quotient limb is estimated from the two high-order limbs; uj[n] <= vh, and for
        // uj[n] == vh the estimate is B - 1
        Dlimb_t qhat{static_cast<limb_t>(-1)};
        Dlimb_t rhat{static_cast<Dlimb_t>(uj[n - 1]) + vh};
        if (uj[n] < vh) {
            limb_t r;
            qhat = Div2By1(uj[n], uj[n - 1], vh, vhinv, r);
            rhat = r;
        }
        while (!(rhat >> limbBits) && (qhat * vl > ((rhat << limbBits) | uj[n - 2]))) {
            --qhat;
            rhat += vh;
        }

        limb_t qj{static_cast<limb_t>(qhat)};
        Dlimb_t ofl{0};
        for (size_t i = 0; i < n; ++i, ofl >>= limbBits)
            uj[i] = static_cast<limb_t>(ofl += static_cast<Dlimb_t>(qj) * vn[i] + uj[i]);
        // the estimate was one too large if the difference is negative: uj[n] + ofl - qj < 0
        if (static_cast<Dlimb_t>(uj[n]) + ofl < qj) {
            --qj;
            SubLimbs(uj, uj, n, vn, n);
        }
        if (q)
            q[j] = qj;
    }
    return shift;
}

// quotient q and remainder r of u / v for a nonzero v. q and r may be null; r may be u or v, q may not.
// The results can have leading zero limbs.
template <typename limb_t>
void DivRem(std::vector<limb_t>* q, std::vector<limb_t>* r, const std::vector<limb_t>& u,
            const std::vector<limb_t>& v) {
    const size_t m{u.size()};
    const size_t n{v.size()};
    if (m < n) {
        if (q)
            q->assign(1, 0);
        if (r && r != &u)
            *r = u;
        return;
    }
    if (m == 1) {
        const limb_t u0{u[0]};
        const limb_t v0{v[0]};
        if (q) {
            q->resize(1);
            (*q)[0] = u0 / v0;
        }
        if (r) {
            r->resize(1);
            (*r)[0] = u0 % v0;
        }
        return;
    }
    if (n == 1) {
        limb_t rem;
        if (q) {
            q->resize(m);
            rem = DivRemByLimb(q->data(), u.data(), m, v[0]);
        } else {
            rem = RemByLimb(u.data(), m, v[0]);
        }
        if (r)
            r->assign(1, rem);
        return;
    }
    LimbScratch<limb_t> work(m + 1 + n);
    limb_t* un{work.data()};
    if (q)
        q->resize(m - n + 1);
    const uint32_t shift{DivRemKnuth(q ? q->data() : nullptr, un, un + m + 1, u.data(), m, v.data(), n)};
    if (r) {
        r->resize(n);
        RShiftLimbs(r->data(), un, n, shift);
    }
}

// r = a * b mod modulus; r may be a or b
template <typename limb_t>
void ModMulLimbs(std::vector<limb_t>& r, const std::vector<limb_t>& a, const std::vector<limb_t>& b,
                 const std::vector<limb_t>& modulus) {
    if (modulus.size() == 1 && modulus[0] == 0)
        OPENFHE_THROW("Mod() using zero modulus");
    const size_t an{a.size()};
    const size_t bn{b.size()};
    const size_t n{modulus.size()};
    const size_t m{an + bn};
    LimbScratch<limb_t> work(2 * m + 1 + n);
    limb_t* prod{work.data()};
    if (an >= bn)
        MulLimbs(prod, a.data(), an, b.data(), bn);
    else
        MulLimbs(prod, b.data(), bn, a.data(), an);
    const size_t pn{TrimLimbs(prod, m)};
    if (CompareLimbs(prod, pn, modulus.data(), n) < 0) {
        r.assign(prod, prod + pn);
    } else if (n == 1) {
        r.assign(1, RemByLimb(prod, pn, modulus[0]));
    } else {
        limb_t* un{prod + m};
        const uint32_t shift{DivRemKnuth<limb_t>(nullptr, un, un + pn + 1, prod, pn, modulus.data(), n)};
        r.resize(n);
        RShiftLimbs(r.data(), un, n, shift);
    }
}

}  // namespace

template <typename limb_t>
ubint<limb_t> ubint<limb_t>::Add(const ubint& b) const {
    static constexpr uint32_t mask{m_limbBitLength - 1};
    const bool swap{m_value.size() < b.m_value.size()};
    const ubint& A{swap ? b : *this};
    const ubint& B{swap ? *this : b};
    const size_t sizeA{A.m_value.size()};
    // the sum fits in sizeA limbs unless the larger operand fills its high-order limb
    if (std::max(A.m_MSB, B.m_MSB) & mask) {
        ubint ans(A);
        AddLimbs(ans.m_value.data(), ans.m_value.data(), sizeA, B.m_value.data(), B.m_value.size());
        ans.SetMSB();
        return ans;
    }
    std::vector<limb_t> r(sizeA + 1);
    r[sizeA] = AddLimbs(r.data(), A.m_value.data(), sizeA, B.m_value.data(), B.m_value.size());
    return ubint(std::move(r));
}

template <typename limb_t>
ubint<limb_t>& ubint<limb_t>::AddEq(const ubint& b) {
    const size_t sizeA{m_value.size()};
    const size_t sizeB{b.m_value.size()};
    limb_t carry;
    if (sizeA >= sizeB) {
        carry = AddLimbs(m_value.data(), m_value.data(), sizeA, b.m_value.data(), sizeB);
    } else {
        m_value.reserve(sizeB);
        m_value.resize(sizeB);
        carry = AddLimbs(m_value.data(), b.m_value.data(), sizeB, m_value.data(), sizeA);
    }
    if (carry) {
        m_value.reserve(m_value.size() + 1);
        m_value.push_back(carry);
    }
    SetMSB();
    return *this;
}

// returns 0 if b is not below *this, as there is no support for negative numbers
template <typename limb_t>
ubint<limb_t> ubint<limb_t>::Sub(const ubint& b) const {
    if (*this <= b)
        return ubint();
    if (m_value.size() == 1)
        return ubint(static_cast<limb_t>(m_value[0] - b.m_value[0]));
    ubint ans(*this);
    SubLimbs(ans.m_value.data(), ans.m_value.data(), ans.m_value.size(), b.m_value.data(), b.m_value.size());
    ans.NormalizeLimbs();
    return ans;
}

template <typename limb_t>
ubint<limb_t>& ubint<limb_t>::SubEq(const ubint& b) {
    if (*this <= b) {
        m_MSB = 0;
        m_value.resize(1);
        m_value[0] = 0;
        return *this;
    }
    if (m_value.size() == 1) {
        m_value[0] -= b.m_value[0];
        m_MSB = lbcrypto::GetMSB(m_value[0]);
        return *this;
    }
    SubLimbs(m_value.data(), m_value.data(), m_value.size(), b.m_value.data(), b.m_value.size());
    NormalizeLimbs();
    return *this;
}

template <typename limb_t>
ubint<limb_t> ubint<limb_t>::Mul(const ubint& b) const {
    if (m_MSB == 0 || b.m_MSB == 0)
        return ubint();
    if (b.m_MSB == 1)
        return *this;
    if (m_MSB == 1)
        return b;

    const bool swap{m_value.size() < b.m_value.size()};
    const auto& A{swap ? b.m_value : m_value};
    const auto& B{swap ? m_value : b.m_value};
    std::vector<limb_t> r(A.size() + B.size());
    MulLimbs(r.data(), A.data(), A.size(), B.data(), B.size());
    return ubint(std::move(r));
}

template <typename limb_t>
ubint<limb_t> ubint<limb_t>::DividedBy(const ubint& b) const {
    if (b.m_MSB == 0)
        OPENFHE_THROW("Divisor is zero");
    if (b.m_MSB > m_MSB)
        return ubint();
    if (b.m_MSB == m_MSB)
        return (*this < b) ? ubint() : ubint(1);
    if (m_value.size() == 1)
        return ubint(static_cast<limb_t>(m_value[0] / b.m_value[0]));
    std::vector<limb_t> q;
    DivRem<limb_t>(&q, nullptr, m_value, b.m_value);
    return ubint(std::move(q));
}

template <typename limb_t>
ubint<limb_t>& ubint<limb_t>::DividedByEq(const ubint& b) {
    if (b.m_MSB == 0)
        OPENFHE_THROW("Divisor is zero");
    if (b.m_MSB > m_MSB) {
        m_MSB = 0;
        m_value.resize(1);
        m_value[0] = 0;
        return *this;
    }
    if (b.m_MSB == m_MSB) {
        const limb_t quotient = !(*this < b);
        m_MSB = quotient;
        m_value.resize(1);
        m_value[0] = quotient;
        return *this;
    }
    if (m_value.size() == 1) {
        m_value[0] /= b.m_value[0];
        m_MSB = lbcrypto::GetMSB(m_value[0]);
        return *this;
    }
    std::vector<limb_t> q;
    DivRem<limb_t>(&q, nullptr, m_value, b.m_value);
    m_value = std::move(q);
    NormalizeLimbs();
    return *this;
}

template <typename limb_t>
ubint<limb_t> ubint<limb_t>::Exp(uint32_t p) const {
    if (p == 0)
        return ubint(1);
    if (p == 1)
        return *this;
    ubint tmp{ubint<limb_t>::Exp(p >> 1)};
    tmp = tmp.Mul(tmp);
    if (p & 0x1)
        return tmp.Mul(*this);
    return tmp;
}

template <typename limb_t>
ubint<limb_t> ubint<limb_t>::MultiplyAndRound(const ubint& p, const ubint& q) const {
    if (q.m_MSB == 0)
        OPENFHE_THROW("MultiplyAndRound() Divisor is zero");
    return ubint<limb_t>::Mul(p).DivideAndRound(q);
}

template <typename limb_t>
ubint<limb_t> ubint<limb_t>::DivideAndRound(const ubint& q) const {
    if (q.m_MSB == 0)
        OPENFHE_THROW("DivideAndRound() Divisor is zero");
    ubint halfQ(q >> 1);
    if (*this <= halfQ)
        return ubint();
    if ((m_MSB == halfQ.m_MSB) || ((m_MSB == q.m_MSB) && (m_value.back() < q.m_value.back())))
        return ubint(1);
    ubint ans, rv;
    DivRem<limb_t>(&ans.m_value, &rv.m_value, m_value, q.m_value);
    ans.NormalizeLimbs();
    rv.NormalizeLimbs();
    if (rv > halfQ)
        ans.AddEq(ubint(1));
    return ans;
}

template <typename limb_t>
ubint<limb_t> ubint<limb_t>::Mod(const ubint& modulus) const {
    if (modulus.m_MSB == 0)
        OPENFHE_THROW("Mod() using zero modulus");
    if (*this < modulus)
        return *this;
    if (modulus.m_MSB == 2 && modulus.m_value[0] == 2)
        return ubint(m_value[0] & 0x1);
    if (m_value.size() == 1)
        return ubint(static_cast<limb_t>(m_value[0] % modulus.m_value[0]));
    std::vector<limb_t> r;
    DivRem<limb_t>(nullptr, &r, m_value, modulus.m_value);
    return ubint(std::move(r));
}

template <typename limb_t>
ubint<limb_t>& ubint<limb_t>::ModEq(const ubint& modulus) {
    if (modulus.m_MSB == 0)
        OPENFHE_THROW("Mod() using zero modulus");
    if (*this < modulus)
        return *this;
    if (modulus.m_MSB == 2 && modulus.m_value[0] == 2) {
        m_value.resize(1);
        m_value[0] &= 0x1;
        m_MSB = m_value[0];
        return *this;
    }
    if (m_value.size() == 1) {
        m_value[0] %= modulus.m_value[0];
        m_MSB = lbcrypto::GetMSB(m_value[0]);
        return *this;
    }
    if (m_value.capacity() > 2 * modulus.m_value.size()) {
        std::vector<limb_t> r;
        DivRem<limb_t>(nullptr, &r, m_value, modulus.m_value);
        m_value = std::move(r);
    } else {
        DivRem<limb_t>(nullptr, &m_value, m_value, modulus.m_value);
    }
    NormalizeLimbs();
    return *this;
}

template <typename limb_t>
ubint<limb_t> ubint<limb_t>::ModAdd(const ubint& b, const ubint& modulus) const {
    ubint ans(*this);
    ans.ModAddEq(b, modulus);
    return ans;
}

template <typename limb_t>
ubint<limb_t>& ubint<limb_t>::ModAddEq(const ubint& b, const ubint& modulus) {
    if (this == &modulus)
        return *this = b.Mod(modulus);
    if (*this >= modulus)
        ubint<limb_t>::ModEq(modulus);
    if (b >= modulus)
        ubint<limb_t>::AddEq(b.Mod(modulus));
    else
        ubint<limb_t>::AddEq(b);
    if (*this >= modulus)
        return ubint<limb_t>::SubEq(modulus);
    return *this;
}

template <typename limb_t>
ubint<limb_t> ubint<limb_t>::ModAddFast(const ubint& b, const ubint& modulus) const {
    ubint ans(*this);
    ans.ModAddFastEq(b, modulus);
    return ans;
}

template <typename limb_t>
ubint<limb_t>& ubint<limb_t>::ModAddFastEq(const ubint& b, const ubint& modulus) {
    ubint<limb_t>::AddEq(b);
    if (*this >= modulus)
        return ubint<limb_t>::SubEq(modulus);
    return *this;
}

template <typename limb_t>
ubint<limb_t> ubint<limb_t>::ModSub(const ubint& b, const ubint& modulus) const {
    ubint ans(*this);
    ans.ModSubEq(b, modulus);
    return ans;
}

template <typename limb_t>
ubint<limb_t>& ubint<limb_t>::ModSubEq(const ubint& b, const ubint& modulus) {
    if (this == &modulus)
        return *this = ubint().ModSub(b, modulus);
    if (*this >= modulus)
        ubint<limb_t>::ModEq(modulus);
    if (b >= modulus)
        return ubint<limb_t>::ModSubFastEq(b.Mod(modulus), modulus);
    return ubint<limb_t>::ModSubFastEq(b, modulus);
}

template <typename limb_t>
ubint<limb_t> ubint<limb_t>::ModSubFast(const ubint& b, const ubint& modulus) const {
    ubint ans(*this);
    ans.ModSubFastEq(b, modulus);
    return ans;
}

template <typename limb_t>
ubint<limb_t>& ubint<limb_t>::ModSubFastEq(const ubint& b, const ubint& modulus) {
    if (*this < b)
        ubint<limb_t>::AddEq(modulus);
    return ubint<limb_t>::SubEq(b);
}

template <typename limb_t>
ubint<limb_t> ubint<limb_t>::ModMulFast(const ubint& b, const ubint& modulus) const {
    if (m_MSB == 0 || b.m_MSB == 0)
        return ubint();
    if (b.m_MSB == 1)
        return *this;
    if (m_MSB == 1)
        return b;
    std::vector<limb_t> r;
    ModMulLimbs(r, m_value, b.m_value, modulus.m_value);
    return ubint(std::move(r));
}

template <typename limb_t>
ubint<limb_t>& ubint<limb_t>::ModMulFastEq(const ubint& b, const ubint& modulus) {
    if (m_MSB == 0 || b.m_MSB == 1)
        return *this;
    if (b.m_MSB == 0 || m_MSB == 1)
        return *this = b;
    ModMulLimbs(m_value, m_value, b.m_value, modulus.m_value);
    NormalizeLimbs();
    return *this;
}

template <typename limb_t>
ubint<limb_t> ubint<limb_t>::ModMulFast(const ubint& b, const ubint& modulus, const ubint& mu) const {
    std::vector<limb_t> r;
    ModMulLimbs(r, m_value, b.m_value, modulus.m_value);
    return ubint(std::move(r));
}

template <typename limb_t>
ubint<limb_t>& ubint<limb_t>::ModMulFastEq(const ubint& b, const ubint& modulus, const ubint& mu) {
    ModMulLimbs(m_value, m_value, b.m_value, modulus.m_value);
    NormalizeLimbs();
    return *this;
}

// Extended Euclid algorithm used to find the multiplicative inverse
template <typename limb_t>
ubint<limb_t> ubint<limb_t>::ModInverse(const ubint& modulus) const {
    ubint second(*this);
    if (second >= modulus)
        second.ModEq(modulus);
    if (second.m_MSB == 0)
        OPENFHE_THROW("Zero has no inverse");
    if (second.m_MSB == 1)
        return second;

    // NORTH ALGORITHM
    ubint first(modulus);
    std::vector<ubint> quotient;
    quotient.reserve(8);  // TODO
    while (true) {
        ubint q;
        DivRem<limb_t>(&q.m_value, &first.m_value, first.m_value, second.m_value);
        q.NormalizeLimbs();
        first.NormalizeLimbs();
        quotient.emplace_back(std::move(q));
        if (first.m_MSB == 0) {
            std::string msg = ubint<limb_t>::ToString() + " does not have a ModInverse using " + modulus.ToString();
            OPENFHE_THROW(msg);
        }
        if (first.m_MSB == 1)
            break;
        std::swap(first, second);
    }

    // SOUTH ALGORITHM
    first = ubint();
    second = ubint(1);
    for (auto it = quotient.rbegin(); it != quotient.rend(); ++it) {
        ubint mod_back(it->Mul(second));
        mod_back.AddEq(first);
        first = std::move(second);
        second = std::move(mod_back);
    }
    if (quotient.size() & 0x1)
        return modulus - second;
    return second;
}

// Modular Exponentiation using Square and Multiply Algorithm
// reference:http://guan.cse.nsysu.edu.tw/note/expn.pdf
template <typename limb_t>
ubint<limb_t> ubint<limb_t>::ModExp(const ubint& b, const ubint& modulus) const {
    static constexpr uint32_t mask{m_limbBitLength - 1};
    ubint t(this->Mod(modulus));
    if (modulus.m_MSB == 1)
        return ubint();
    ubint r(1);
    for (uint32_t i = 0; i < b.m_MSB; ++i) {
        if (i > 0)
            t.ModMulFastEq(t, modulus);
        if ((b.m_value[i >> m_log2LimbBitLength] >> (i & mask)) & 0x1)
            r.ModMulFastEq(t, modulus);
    }
    return r;
}

template <typename limb_t>
ubint<limb_t> ubint<limb_t>::LShift(uint16_t shift) const {
    static constexpr uint16_t mask{m_limbBitLength - 1};
    if (m_MSB == 0)
        return ubint();
    const uint32_t lshift{static_cast<uint32_t>(shift & mask)};
    const size_t size{m_value.size()};
    const size_t newSize{MSBToLimbs(m_MSB + shift)};
    if (newSize == size) {
        ubint ans(*this);
        if (lshift) {
            LShiftLimbs(ans.m_value.data(), ans.m_value.data(), size, lshift);
            ans.m_MSB += shift;
        }
        return ans;
    }
    const size_t shiftByLimb{static_cast<size_t>(shift) >> m_log2LimbBitLength};
    std::vector<limb_t> r(newSize);
    limb_t* out{r.data() + shiftByLimb};
    if (lshift) {
        const limb_t top{LShiftLimbs(out, m_value.data(), size, lshift)};
        if (size + shiftByLimb < newSize)
            out[size] = top;
    } else {
        std::copy(m_value.begin(), m_value.end(), out);
    }
    return ubint(std::move(r));
}

template <typename limb_t>
ubint<limb_t>& ubint<limb_t>::LShiftEq(uint16_t shift) {
    static constexpr uint16_t mask{m_limbBitLength - 1};
    if (m_MSB == 0 || shift == 0)
        return *this;
    const size_t shiftByLimb{static_cast<size_t>(shift) >> m_log2LimbBitLength};
    const uint32_t lshift{static_cast<uint32_t>(shift & mask)};
    if (shiftByLimb)
        m_value.reserve(MSBToLimbs(m_MSB + shift));
    if (lshift) {
        const limb_t top{LShiftLimbs(m_value.data(), m_value.data(), m_value.size(), lshift)};
        if (top)
            m_value.push_back(top);
    }
    if (shiftByLimb) {
        const size_t size{m_value.size()};
        m_value.resize(size + shiftByLimb);
        std::copy_backward(m_value.begin(), m_value.begin() + size, m_value.end());
        std::fill_n(m_value.begin(), shiftByLimb, static_cast<limb_t>(0));
    }
    m_MSB += shift;
    return *this;
}

template <typename limb_t>
ubint<limb_t> ubint<limb_t>::RShift(uint16_t shift) const {
    static constexpr uint16_t mask{m_limbBitLength - 1};
    if (m_MSB <= shift)
        return ubint();
    const size_t shiftByLimb{static_cast<size_t>(shift) >> m_log2LimbBitLength};
    if (shiftByLimb == 0) {
        ubint ans(*this);
        if (shift) {
            RShiftLimbs(ans.m_value.data(), ans.m_value.data(), ans.m_value.size(), shift);
            ans.m_MSB -= shift;
            ans.m_value.resize(MSBToLimbs(ans.m_MSB));
        }
        return ans;
    }
    const size_t size{m_value.size() - shiftByLimb};
    std::vector<limb_t> r(size);
    RShiftLimbs(r.data(), m_value.data() + shiftByLimb, size, shift & mask);
    return ubint(std::move(r));
}

template <typename limb_t>
ubint<limb_t>& ubint<limb_t>::RShiftEq(uint16_t shift) {
    static constexpr uint16_t mask{m_limbBitLength - 1};
    if (m_MSB <= shift) {
        m_MSB = 0;
        m_value.resize(1);
        m_value[0] = 0;
        return *this;
    }
    if (shift == 0)
        return *this;
    const size_t shiftByLimb{static_cast<size_t>(shift) >> m_log2LimbBitLength};
    RShiftLimbs(m_value.data(), m_value.data() + shiftByLimb, m_value.size() - shiftByLimb, shift & mask);
    m_MSB -= shift;
    m_value.resize(MSBToLimbs(m_MSB));
    return *this;
}

// Converts the ubint to float using the std library functions.
template <typename limb_t>
float ubint<limb_t>::ConvertToFloat() const {
    float ans{-1.0f};
    try {
        ans = std::stof(ubint<limb_t>::ToString());
    } catch (const std::exception& e) {
        OPENFHE_THROW("ConvertToFloat() parse error converting to float");
    }
    return ans;
}

template <typename limb_t>
double ubint<limb_t>::ConvertToDouble() const {
    static constexpr uint32_t mask{m_limbBitLength - 1};
    if (m_MSB <= 64)
        return static_cast<double>(ConvertToInt<uint64_t>());
    if (m_MSB > static_cast<uint32_t>(std::numeric_limits<double>::max_exponent))
        return std::numeric_limits<double>::infinity();
    const uint32_t shift{m_MSB - 63};
    const uint32_t r{shift & mask};
    uint32_t i{shift >> m_log2LimbBitLength};
    uint64_t sticky{(m_value[i] & ((limb_t{1} << r) - 1)) != 0};
    for (uint32_t j = 0; j < i; ++j)
        sticky |= (m_value[j] != 0);
    uint64_t top{static_cast<uint64_t>(m_value[i] >> r)};
    for (uint32_t bits = m_limbBitLength - r; bits < 63; bits += m_limbBitLength)
        top |= static_cast<uint64_t>(m_value[++i]) << bits;
    const uint64_t pattern{static_cast<uint64_t>(std::numeric_limits<double>::max_exponent - 1 + shift)
                           << (std::numeric_limits<double>::digits - 1)};
    double twoToShift;
    std::memcpy(&twoToShift, &pattern, sizeof(twoToShift));
    return static_cast<double>(static_cast<int64_t>(top | sticky)) * twoToShift;
}

// TODO
// Splits binary string to equi sized chunks then populates internal array values
template <typename limb_t>
ubint<limb_t> ubint<limb_t>::FromBinaryString(const std::string& vin) {
    std::string v = vin;
    // v.erase(0, v.find_first_not_of(' '));
    v.erase(0, v.find_first_not_of('0'));
    if (v.size() == 0)
        return ubint();
    ubint value;
    value.m_value.clear();
    uint32_t len = v.length();
    uint32_t cntr = MSBToLimbs(len);
    std::string val;
    Dlimb_t partial_value = 0;
    for (uint32_t i = 0; i < cntr; i++) {
        if (len > ((i + 1) * m_limbBitLength)) {
            val = v.substr((len - (i + 1) * m_limbBitLength), m_limbBitLength);
        } else {
            val = v.substr(0, len % m_limbBitLength);
        }
        for (uint32_t j = 0; j < val.length(); j++) {
            partial_value += std::stoi(val.substr(j, 1));
            partial_value <<= 1;
        }
        partial_value >>= 1;
        value.m_value.push_back((limb_t)partial_value);
        partial_value = 0;
    }
    value.SetMSB();
    return value;
}

template <typename limb_t>
uint32_t ubint<limb_t>::GetDigitAtIndexForBase(uint32_t index, uint32_t base) const {
    static constexpr uint32_t mask{m_limbBitLength - 1};
    const uint32_t digitLen{lbcrypto::GetMSB(base - 1)};
    const uint64_t pos{static_cast<uint64_t>(index - 1) * digitLen};
    if (pos >= m_MSB)
        return 0;
    const size_t limb{static_cast<size_t>(pos >> m_log2LimbBitLength)};
    Dlimb_t window{m_value[limb]};
    if (limb + 1 < m_value.size())
        window |= static_cast<Dlimb_t>(m_value[limb + 1]) << m_limbBitLength;
    return static_cast<uint32_t>((window >> (pos & mask)) & ((static_cast<Dlimb_t>(1) << digitLen) - 1));
}

template <typename limb_t>
const std::string ubint<limb_t>::ToString() const {
    static constexpr uint32_t digits{std::numeric_limits<limb_t>::digits10};
    limb_t chunk{1};
    for (uint32_t i = 0; i < digits; ++i)
        chunk *= 10;

    std::vector<limb_t> v(m_value);
    size_t size{v.size()};
    std::string val;
    val.reserve((m_MSB >> 1) + 1);
    bool more{true};
    while (more) {
        limb_t rem{DivRemByLimb(v.data(), v.data(), size, chunk)};
        size = TrimLimbs(v.data(), size);
        more = v[size - 1] != 0;
        for (uint32_t i = 0; i < digits && (more || rem != 0 || i == 0); ++i, rem /= 10)
            val.push_back(static_cast<char>('0' + rem % 10));
    }
    return std::string(val.rbegin(), val.rend());
}

// Initializes the vector of limbs from the string equivalent of ubint
template <typename limb_t>
void ubint<limb_t>::SetValue(const std::string& vin) {
    static constexpr uint32_t digits{std::numeric_limits<limb_t>::digits10};
    const size_t start{std::min(vin.find_first_not_of('0'), vin.size())};
    const size_t len{vin.size() - start};

    m_value.clear();
    // a decimal digit is less than 3.33 bits
    m_value.reserve(MSBToLimbs(static_cast<uint32_t>((len * 10 + 2) / 3)));
    m_value.push_back(0);
    for (size_t i = start; i < vin.size();) {
        const size_t take{std::min<size_t>(digits, vin.size() - i)};
        limb_t chunk{0};
        limb_t scale{1};
        for (size_t k = 0; k < take; ++k, ++i) {
            chunk = static_cast<limb_t>(chunk * 10 + static_cast<limb_t>(vin[i] - '0'));
            scale *= 10;
        }
        Dlimb_t ofl{chunk};
        for (auto& limb : m_value) {
            ofl += static_cast<Dlimb_t>(limb) * scale;
            limb = static_cast<limb_t>(ofl);
            ofl >>= m_limbBitLength;
        }
        if (ofl)
            m_value.push_back(static_cast<limb_t>(ofl));
    }
    NormalizeLimbs();
}

template <typename limb_t>
uint8_t ubint<limb_t>::GetBitAtIndex(uint32_t index) const {
    constexpr uint32_t mask{m_limbBitLength - 1};
    if (index > m_MSB)
        return 0;
    size_t idx{MSBToLimbs(index) - 1};
    index &= mask;
    return static_cast<uint8_t>((m_value[idx] >> (index ? index - 1 : mask)) & 0x1);
}

template class bigintdyn::ubint<expdtype>;

    #if 0
// to stream internal representation
template std::ostream& operator<<<expdtype>(std::ostream& os, const std::vector<expdtype>& v);
    #endif

}  // namespace bigintdyn
#endif
