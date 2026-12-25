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
  This code provides number theory utilities that are not templated by Integer or Vector
 */

#define _USE_MATH_DEFINES

#include <cmath>
#include <cstdint>
#include <set>
#include <vector>

#include "config_core.h"
#include "math/distributiongenerator.h"
#include "math/math-hal.h"
#include "math/nbtheory.h"
#include "utils/debug.h"
#include "utils/utilities.h"

namespace lbcrypto {

#ifdef WITH_NTL
// native NTL version
NTL::myZZ RNG(const NTL::myZZ& modulus) {
    return RandomBnd(modulus);
}

// define an NTL native implementation
NTL::myZZ GreatestCommonDivisor(const NTL::myZZ& a, const NTL::myZZ& b) {
    return GCD(a, b);
}

// NTL native version
bool MillerRabinPrimalityTest(const NTL::myZZ& p, const uint32_t niter) {
    if (p < NTL::myZZ(2) || ((p != NTL::myZZ(2)) && (p.Mod(NTL::myZZ(2)) == NTL::myZZ(0))))
        return false;
    if (p == NTL::myZZ(2) || p == NTL::myZZ(3) || p == NTL::myZZ(5))
        return true;
    return static_cast<bool>(ProbPrime(p, niter));  // TODO: check to see if niter >maxint
}
#endif

/*
        Finds multiplicative inverse using the Extended Euclid Algorithms
*/
uint32_t ModInverse(uint32_t a, uint32_t b) {
    // uint32_t b0 = b;
    uint32_t t, q;
    uint32_t x0 = 0, x1 = 1;
    if (b == 1)
        return 1;
    while (a > 1) {
        q = a / b;
        t = b, b = a % b, a = t;
        t = x0, x0 = x1 - q * x0, x1 = t;
    }
    // if (x1 < 0) x1 += b0;
    // TODO: x1 is never < 0

    return x1;
}

uint64_t GetTotient(const uint64_t n) {
    std::set<NativeInteger> factors;
    NativeInteger enn(n);
    PrimeFactorize(enn, factors);

    NativeInteger primeProd(1);
    NativeInteger numerator(1);
    for (auto& r : factors) {
        numerator = numerator * (r - 1);
        primeProd = primeProd * r;
    }

    primeProd = (enn / primeProd) * numerator;
    return primeProd.ConvertToInt();
}

std::vector<int> GetCyclotomicPolynomialRecursive(uint32_t m) {
    auto IsPrime = [](uint32_t val) {
        if (val % 2 == 0)
            return false;
        for (uint32_t i = 3; i < val; i += 2) {
            if (val % i == 0)
                return false;
        }
        return true;
    };

    auto GetDivisibleNumbers = [](uint32_t val) {
        std::vector<uint32_t> div;
        div.reserve(val / 2);
        for (uint32_t i = 1; i < val; i++) {
            if (val % i == 0)
                div.push_back(i);
        }
        return div;
    };

    auto PolyMult = [](const std::vector<int>& a, const std::vector<int>& b) {
        uint32_t degreeA(a.size());
        uint32_t degreeB(b.size());
        uint32_t degreeResultant(degreeA + degreeB - 1);
        std::vector<int> product(degreeResultant, 0);
        for (uint32_t i = 0; i < degreeA; ++i) {
            for (uint32_t j = 0; j < degreeB; ++j)
                product[i + j] += a[i] * b[j];
        }
        return product;
    };

    auto PolyQuotient = [](const std::vector<int>& dividend, const std::vector<int>& divisor) {
        uint32_t divisorLength(divisor.size());
        uint32_t dividendLength(dividend.size());
        uint32_t runs(dividendLength - divisorLength + 1);
        std::vector<int> quotient(runs + 1);
        std::vector<int> runningDividend(dividend);
        for (uint32_t i = 0; i < runs; ++i) {
            // get the highest degree coeff
            int divConst = runningDividend[dividendLength - 1];
            uint32_t divisorPtr = divisorLength - 1;
            for (uint32_t j = 0; j < dividendLength - i - 1; ++j) {
                auto& rdtmp1 = runningDividend[dividendLength - 1 - j];
                rdtmp1 = runningDividend[dividendLength - 2 - j];
                if (divisorPtr > j)
                    rdtmp1 -= (divisor[divisorPtr - 1 - j] * divConst);
            }
            quotient[i + 1] = runningDividend[dividendLength - 1];
        }
        // under the assumption that both dividend and divisor are monic
        quotient[0] = 1;
        quotient.pop_back();
        return quotient;
    };

    if (m == 1)
        return std::vector<int>{-1, 1};
    if (m == 2)
        return std::vector<int>{1, 1};
    if (IsPrime(m))
        return std::vector<int>(m, 1);

    auto divisibleNumbers = GetDivisibleNumbers(m);

    std::vector<int> product{1};

    for (uint32_t i = 0; i < divisibleNumbers.size(); i++) {
        auto P = GetCyclotomicPolynomialRecursive(divisibleNumbers[i]);
        product = PolyMult(product, P);
    }

    // make big poly = x^m - 1
    std::vector<int> bigPoly(m + 1, 0);
    bigPoly[0] = -1;
    bigPoly[m] = 1;
    return PolyQuotient(bigPoly, product);
}

// 5 has order m/4 modulo a power of two m, so 5^i = 5^(i mod m/4) for every (negative or out-of-range) i;
// m divides 2^32, so the wrapping products are reduced once at the end
static uint32_t PowerOfFiveMod2n(int32_t i, uint32_t m) {
    uint32_t g = 5;
    uint32_t r = 1;
    for (uint32_t e = static_cast<uint32_t>(i) & ((m >> 2) - 1); e != 0; e >>= 1) {
        if (e & 1)
            r *= g;
        g *= g;
    }
    return r & (m - 1);
}

uint32_t FindAutomorphismIndex2n(int32_t i, uint32_t m) {
    if (i == 0) {
        return 1;
    }
    if (!IsPowerOfTwo(m))
        OPENFHE_THROW("m should be a power of two.");

    const uint32_t g = PowerOfFiveMod2n(i, m);
    return (std::abs(static_cast<int64_t>(i)) < (m >> 2)) ? g : m - g;
}

uint32_t FindAutomorphismIndexCyclic(int32_t i, uint32_t m, uint32_t g) {
    if (i == 0) {
        return 1;
    }

    int32_t n = GetTotient(m);
    int32_t i_signed = i % n;
    if (i_signed <= 0) {
        i_signed += n;
    }

    uint32_t i_unsigned = (uint32_t)i_signed;
    uint32_t k = g;
    for (size_t ii = 2; ii < i_unsigned; ii++) {
        k = (k * g) % m;
    }
    return k;
}

uint32_t FindAutomorphismIndex2nComplex(int32_t i, uint32_t m) {
    if (i == 0) {
        return 1;
    } else if (i == (static_cast<int32_t>(m) - 1)) {  // could be true if (i > 0)
        return static_cast<uint32_t>(i);
    }
    if (!IsPowerOfTwo(m))
        OPENFHE_THROW("m should be a power of two.");

    return PowerOfFiveMod2n(i, m);
}

void PrecomputeAutoMap(uint32_t n, uint32_t k, std::vector<uint32_t>* precomp) {
    uint32_t m = n << 1;  // cyclOrder
    uint32_t logm = std::round(std::log2(m));
    uint32_t logn = std::round(std::log2(n));
    for (uint32_t j = 0; j < n; j++) {
        uint32_t jTmp = ((j << 1) + 1);
        uint32_t idx = ((jTmp * k) - (((jTmp * k) >> logm) << logm)) >> 1;
        uint32_t jrev = ReverseBits(j, logn);
        uint32_t idxrev = ReverseBits(idx, logn);
        (*precomp)[jrev] = idxrev;
    }
}

}  // namespace lbcrypto
