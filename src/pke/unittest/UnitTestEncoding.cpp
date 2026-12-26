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
  This code exercises the encoding libraries of the OpenFHE lattice encryption library.
*/

#include <cmath>
#include <cstdint>
#include <iostream>
#include <limits>
#include <memory>
#include <sstream>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#include "cereal/archives/portable_binary.hpp"
#include "encoding/encodings.h"
#include "gtest/gtest.h"
#include "lattice/lat-hal.h"
#include "math/math-hal.h"
#include "utils/utilities.h"

using namespace lbcrypto;

class UTGENERAL_ENCODING : public ::testing::Test {
  protected:
    virtual void SetUp() {
        OpenFHEParallelControls.UnitTestStart();
    }

    virtual void TearDown() {
        OpenFHEParallelControls.UnitTestStop();
    }
};

TEST_F(UTGENERAL_ENCODING, nothrow_move) {
    EXPECT_TRUE(std::is_nothrow_move_constructible_v<CoefPackedEncoding>);
    EXPECT_TRUE(std::is_nothrow_move_constructible_v<PackedEncoding>);
    EXPECT_TRUE(std::is_nothrow_move_constructible_v<StringEncoding>);
    EXPECT_TRUE(std::is_nothrow_move_constructible_v<CKKSPackedEncoding>);
}

TEST_F(UTGENERAL_ENCODING, coef_packed_encoding) {
    std::vector<int64_t> value = {32, 17, 8, -12, -32, 22, -101, 6};
    uint32_t m = 16;

    auto lp = std::make_shared<ILParamsImpl<BigInteger>>(m);
    EncodingParams ep(std::make_shared<EncodingParamsImpl>(256));

    CoefPackedEncoding se(lp, ep, value);
    se.Encode();
    se.Decode();
    se.SetLength(value.size());
    EXPECT_EQ(se.GetCoefPackedValue(), value) << "COEF_PACKED_ENCODING";
}

// decoding must center values correctly when the plaintext modulus exceeds INT64_MAX (issue #1451)
TEST_F(UTGENERAL_ENCODING, coef_packed_decoding_large_ptm) {
    uint32_t m = 16;
    PlaintextModulus t = 18446744073709551557ULL;  // 2^64 - 59
    uint64_t half = t >> 1;
    BigInteger q("1267650600228229401496703205653");

    auto lp = std::make_shared<ILParamsImpl<BigInteger>>(m, q, BigInteger(1));
    EncodingParams ep(std::make_shared<EncodingParamsImpl>(t));

    CoefPackedEncoding se(lp, ep);
    auto& poly = se.GetElement<Poly>();
    poly.SetValuesToZero();
    poly[1] = BigInteger(1);
    poly[2] = BigInteger(t - 1);
    poly[3] = BigInteger(half);
    poly[4] = BigInteger(half + 1);
    poly[5] = q - BigInteger(5);

    std::vector<int64_t> expected = {0, 1, -1, static_cast<int64_t>(half), -static_cast<int64_t>(half), -5, 0, 0};
    se.Decode();
    EXPECT_EQ(se.GetCoefPackedValue(), expected) << "COEF_PACKED_ENCODING";
}

// the bounds must not overflow for the largest plaintext moduli: ceil(t/2) is 2^63 for t = 2^64 - 1
TEST_F(UTGENERAL_ENCODING, encoding_bounds_large_ptm) {
    const uint32_t m = 16;
    auto lp = std::make_shared<ILParamsImpl<BigInteger>>(m);

    EncodingParams epMax(std::make_shared<EncodingParamsImpl>(std::numeric_limits<uint64_t>::max()));
    CoefPackedEncoding seMax(lp, epMax);
    EXPECT_EQ(seMax.LowBound(), std::numeric_limits<int64_t>::min());
    EXPECT_EQ(seMax.HighBound(), std::numeric_limits<int64_t>::max());

    // 2^64 - 59
    EncodingParams ep(std::make_shared<EncodingParamsImpl>(18446744073709551557ULL));
    CoefPackedEncoding se(lp, ep);
    EXPECT_EQ(se.LowBound(), -9223372036854775779LL);
    EXPECT_EQ(se.HighBound(), 9223372036854775778LL);
}

TEST_F(UTGENERAL_ENCODING, packed_int_ptxt_encoding) {
    uint32_t m = 22;
    PlaintextModulus p = 89;
    BigInteger modulusQ("955263939794561");
    BigInteger squareRootOfRoot("941018665059848");
    BigInteger bigmodulus("80899135611688102162227204937217");
    BigInteger bigroot("77936753846653065954043047918387");

    auto cycloPoly = GetCyclotomicPolynomial<BigVector>(m, modulusQ);
    ChineseRemainderTransformArb<BigVector>().SetCylotomicPolynomial(cycloPoly, modulusQ);

    auto lp = std::make_shared<ILParams>(m, modulusQ, squareRootOfRoot, bigmodulus, bigroot);
    EncodingParams ep(std::make_shared<EncodingParamsImpl>(p, 8));

    PackedEncoding::SetParams(m, ep);

    std::vector<int64_t> vectorOfInts1 = {1, 2, 3, 4, 5, 6, 7, 8, 0, 0};
    PackedEncoding se(lp, ep, vectorOfInts1);
    se.Encode();
    se.Decode();
    EXPECT_EQ(se.GetPackedValue(), vectorOfInts1) << "packed int";
}

// INT64_MIN has no absolute value in int64_t. Packed encoding accepts the values whose absolute value is below
// the plaintext modulus, so INT64_MIN must be rejected here, as for every plaintext modulus up to 2^63. For a
// larger one it is accepted and decodes to the centered value it is congruent to.
TEST_F(UTGENERAL_ENCODING, packed_int_ptxt_encoding_int64_min) {
    uint32_t m = 22;
    PlaintextModulus p = 89;
    BigInteger modulusQ("955263939794561");
    BigInteger squareRootOfRoot("941018665059848");
    BigInteger bigmodulus("80899135611688102162227204937217");
    BigInteger bigroot("77936753846653065954043047918387");

    auto cycloPoly = GetCyclotomicPolynomial<BigVector>(m, modulusQ);
    ChineseRemainderTransformArb<BigVector>().SetCylotomicPolynomial(cycloPoly, modulusQ);

    auto lp = std::make_shared<ILParams>(m, modulusQ, squareRootOfRoot, bigmodulus, bigroot);
    EncodingParams ep(std::make_shared<EncodingParamsImpl>(p, 8));

    PackedEncoding::SetParams(m, ep);

    std::vector<int64_t> vectorOfInts = {1, std::numeric_limits<int64_t>::min(), 3};
    PackedEncoding se(lp, ep, vectorOfInts);
    EXPECT_THROW(se.Encode(), OpenFHEException);
}

TEST_F(UTGENERAL_ENCODING, packed_int_ptxt_encoding_negative) {
    uint32_t m = 22;
    PlaintextModulus p = 89;
    BigInteger modulusQ("955263939794561");
    BigInteger squareRootOfRoot("941018665059848");
    BigInteger bigmodulus("80899135611688102162227204937217");
    BigInteger bigroot("77936753846653065954043047918387");

    auto cycloPoly = GetCyclotomicPolynomial<BigVector>(m, modulusQ);
    ChineseRemainderTransformArb<BigVector>().SetCylotomicPolynomial(cycloPoly, modulusQ);

    auto lp = std::make_shared<ILParams>(m, modulusQ, squareRootOfRoot, bigmodulus, bigroot);
    EncodingParams ep(std::make_shared<EncodingParamsImpl>(p, 8));

    PackedEncoding::SetParams(m, ep);

    std::vector<int64_t> vectorOfInts1 = {1, 2, -3, 4, 5, -6, 7, 8, 0, 0};
    PackedEncoding se(lp, ep, vectorOfInts1);
    se.Encode();
    se.Decode();
    EXPECT_EQ(se.GetPackedValue(), vectorOfInts1) << "packed int";
}

TEST_F(UTGENERAL_ENCODING, packed_int_ptxt_encoding_DCRTPoly_prime_cyclotomics) {
    uint32_t init_size = 3;
    uint32_t dcrtBits = 24;
    // Bluestein needs bigModulus > m * q^2 (about 2^58.8 for 24-bit towers at m = 1811)
    uint32_t dcrtBitsBig = 60;

    uint32_t m = 1811;

    PlaintextModulus p = 2 * m + 1;
    BigInteger modulusP(p);

    uint32_t mArb = 2 * m;
    uint32_t mNTT = std::pow(2, std::ceil(std::log2(2 * m - 1)));

    // populate the towers for the small modulus

    std::vector<NativeInteger> init_moduli(init_size);
    std::vector<NativeInteger> init_rootsOfUnity(init_size);

    init_moduli[0] = LastPrime<NativeInteger>(dcrtBits, mArb);
    init_rootsOfUnity[0] = RootOfUnity(mArb, init_moduli[0]);

    for (uint32_t i = 1; i < init_size; ++i) {
        init_moduli[i] = PreviousPrime(init_moduli[i - 1], mArb);
        init_rootsOfUnity[i] = RootOfUnity(mArb, init_moduli[i]);
    }

    // populate the towers for the big modulus

    std::vector<NativeInteger> init_moduli_NTT(init_size);
    std::vector<NativeInteger> init_rootsOfUnity_NTT(init_size);

    init_moduli_NTT[0] = LastPrime<NativeInteger>(dcrtBitsBig, mNTT);
    init_rootsOfUnity_NTT[0] = RootOfUnity(mNTT, init_moduli_NTT[0]);

    for (uint32_t i = 1; i < init_size; ++i) {
        init_moduli_NTT[i] = PreviousPrime(init_moduli_NTT[i - 1], mNTT);
        init_rootsOfUnity_NTT[i] = RootOfUnity(mNTT, init_moduli_NTT[i]);
    }

    auto paramsDCRT = std::make_shared<ILDCRTParams<BigInteger>>(m, init_moduli, init_rootsOfUnity, init_moduli_NTT,
                                                                 init_rootsOfUnity_NTT);

    EncodingParams ep(std::make_shared<EncodingParamsImpl>(p));

    PackedEncoding::SetParams(m, ep);

    std::vector<int64_t> vectorOfInts1 = {1, 2, 3, 4, 5, 6, 7, 8, 0, 0};
    PackedEncoding se(paramsDCRT, ep, vectorOfInts1);

    se.Encode();
    se.GetElement<DCRTPoly>().SetFormat(Format::COEFFICIENT);

    se.GetElement<DCRTPoly>().SwitchFormat();
    se.GetElement<DCRTPoly>().SwitchFormat();

    se.Decode();

    se.SetLength(vectorOfInts1.size());

    EXPECT_EQ(se.GetPackedValue(), vectorOfInts1) << "packed int - prime cyclotomics";
}

TEST_F(UTGENERAL_ENCODING, packed_int_ptxt_encoding_DCRTPoly_prime_cyclotomics_negative) {
    uint32_t init_size = 3;
    uint32_t dcrtBits = 24;
    // Bluestein needs bigModulus > m * q^2 (about 2^58.8 for 24-bit towers at m = 1811)
    uint32_t dcrtBitsBig = 60;

    uint32_t m = 1811;

    PlaintextModulus p = 2 * m + 1;
    BigInteger modulusP(p);

    uint32_t mArb = 2 * m;
    uint32_t mNTT = std::pow(2, std::ceil(std::log2(2 * m - 1)));

    // populate the towers for the small modulus
    std::vector<NativeInteger> init_moduli(init_size);
    std::vector<NativeInteger> init_rootsOfUnity(init_size);

    init_moduli[0] = LastPrime<NativeInteger>(dcrtBits, mArb);
    init_rootsOfUnity[0] = RootOfUnity(mArb, init_moduli[0]);

    for (uint32_t i = 1; i < init_size; ++i) {
        init_moduli[i] = PreviousPrime(init_moduli[i - 1], mArb);
        init_rootsOfUnity[i] = RootOfUnity(mArb, init_moduli[i]);
    }

    // populate the towers for the big modulus

    std::vector<NativeInteger> init_moduli_NTT(init_size);
    std::vector<NativeInteger> init_rootsOfUnity_NTT(init_size);

    init_moduli_NTT[0] = LastPrime<NativeInteger>(dcrtBitsBig, mNTT);
    init_rootsOfUnity_NTT[0] = RootOfUnity(mNTT, init_moduli_NTT[0]);

    for (uint32_t i = 1; i < init_size; ++i) {
        init_moduli_NTT[i] = PreviousPrime(init_moduli_NTT[i - 1], mNTT);
        init_rootsOfUnity_NTT[i] = RootOfUnity(mNTT, init_moduli_NTT[i]);
    }

    auto paramsDCRT = std::make_shared<ILDCRTParams<BigInteger>>(m, init_moduli, init_rootsOfUnity, init_moduli_NTT,
                                                                 init_rootsOfUnity_NTT);

    EncodingParams ep(std::make_shared<EncodingParamsImpl>(p));

    PackedEncoding::SetParams(m, ep);

    std::vector<int64_t> vectorOfInts1 = {1, 2, -3, 4, 5, 6, -7, 8, 0, 0};
    PackedEncoding se(paramsDCRT, ep, vectorOfInts1);

    se.Encode();
    se.GetElement<DCRTPoly>().SetFormat(Format::COEFFICIENT);

    se.GetElement<DCRTPoly>().SwitchFormat();
    se.GetElement<DCRTPoly>().SwitchFormat();

    se.Decode();

    se.SetLength(vectorOfInts1.size());

    EXPECT_EQ(se.GetPackedValue(), vectorOfInts1) << "packed int - prime cyclotomics";
}

namespace {

std::shared_ptr<ILNativeParams> MakeArbNativeParams(uint32_t m) {
    const NativeInteger q = LastPrime<NativeInteger>(50, 2 * m);
    return std::make_shared<ILNativeParams>(m, q, RootOfUnity<NativeInteger>(2 * m, q));
}

// multiplies without an NTT, which would use the cached tables under test
bool CheckSlotwiseProduct(uint32_t m, const EncodingParams& ep) {
    const uint32_t n = m / 2;
    const uint64_t t = ep->GetPlaintextModulus();
    const auto params = std::make_shared<ILNativeParams>(m, LastPrime<NativeInteger>(50, m));

    std::vector<int64_t> a(n), b(n), expected(n);
    for (uint32_t i = 0; i < n; ++i) {
        a[i] = i + 1;
        b[i] = 2 * i + 3;
        expected[i] = a[i] * b[i];
    }
    PackedEncoding pa(params, ep, a);
    PackedEncoding pb(params, ep, b);
    pa.Encode();
    pb.Encode();

    const auto& x = pa.GetElement<NativePoly>();
    const auto& y = pb.GetElement<NativePoly>();
    std::vector<uint64_t> product(n, 0);
    for (uint32_t i = 0; i < n; ++i) {
        for (uint32_t j = 0; j < n; ++j) {
            const uint64_t term = x[i].ConvertToInt<uint64_t>() * y[j].ConvertToInt<uint64_t>() % t;
            const uint32_t k = (i + j) % n;
            product[k] = (product[k] + (i + j < n ? term : t - term)) % t;
        }
    }
    NativeVector values(n, params->GetModulus());
    for (uint32_t i = 0; i < n; ++i)
        values[i] = NativeInteger(product[i]);

    PackedEncoding result(params, ep);
    result.GetElement<NativePoly>().SetValues(std::move(values), Format::COEFFICIENT);
    result.Decode();
    return result.GetPackedValue() == expected;
}

}  // namespace

// m = 46 has several generators below its totient, unlike m = 22
TEST_F(UTGENERAL_ENCODING, packed_encoding_same_slot_order_for_equal_params) {
    const uint32_t m = 46;
    const PlaintextModulus p = 277;
    const auto params = MakeArbNativeParams(m);

    std::vector<int64_t> vectorOfInts(GetTotient(m));
    for (size_t i = 0; i < vectorOfInts.size(); ++i)
        vectorOfInts[i] = i + 1;

    for (uint32_t rep = 0; rep < 20; ++rep) {
        EncodingParams ep1(std::make_shared<EncodingParamsImpl>(p));
        EncodingParams ep2(std::make_shared<EncodingParamsImpl>(p));

        PackedEncoding encoded(params, ep1, vectorOfInts);
        encoded.Encode();
        PackedEncoding decoded(params, ep2);
        decoded.GetElement<NativePoly>() = encoded.GetElement<NativePoly>();
        decoded.Decode();
        ASSERT_EQ(decoded.GetPackedValue(), vectorOfInts) << "repetition " << rep;
    }
}

TEST_F(UTGENERAL_ENCODING, packed_encoding_same_slot_order_for_threads) {
    const uint32_t m = 46;
    const PlaintextModulus p = 277;
    const uint32_t numThreads = 8;
    const auto params = MakeArbNativeParams(m);

    std::vector<int64_t> vectorOfInts(GetTotient(m));
    for (size_t i = 0; i < vectorOfInts.size(); ++i)
        vectorOfInts[i] = i + 1;

    for (uint32_t rep = 0; rep < 20; ++rep) {
        EncodingParams ep(std::make_shared<EncodingParamsImpl>(p));
        std::vector<std::shared_ptr<PackedEncoding>> encodings;
        for (uint32_t i = 0; i < numThreads; ++i)
            encodings.push_back(std::make_shared<PackedEncoding>(params, ep, vectorOfInts));

        std::vector<std::thread> threads;
        for (auto& encoding : encodings)
            threads.emplace_back([encoding] { encoding->Encode(); });
        for (auto& thread : threads)
            thread.join();

        for (auto& encoding : encodings) {
            encoding->Decode();
            ASSERT_EQ(encoding->GetPackedValue(), vectorOfInts) << "repetition " << rep;
        }
    }
}

// NTT tables are cached by modulus and ring dimension, so each case needs its own plaintext modulus
TEST_F(UTGENERAL_ENCODING, packed_encoding_params_used_at_two_orders) {
    EncodingParams ep(std::make_shared<EncodingParamsImpl>(7681));
    PackedEncoding::SetParams(16, ep);
    EXPECT_TRUE(CheckSlotwiseProduct(16, ep));
    EXPECT_TRUE(CheckSlotwiseProduct(32, ep));
    EXPECT_TRUE(CheckSlotwiseProduct(32, std::make_shared<EncodingParamsImpl>(7681))) << "new parameters";
    EXPECT_TRUE(CheckSlotwiseProduct(16, ep)) << "first order again";

    EncodingParams original(std::make_shared<EncodingParamsImpl>(12289));
    PackedEncoding::SetParams(16, original);
    EXPECT_TRUE(CheckSlotwiseProduct(32, std::make_shared<EncodingParamsImpl>(*original))) << "copied parameters";

    EncodingParams source(std::make_shared<EncodingParamsImpl>(40961));
    PackedEncoding::SetParams(16, source);
    EncodingParams assigned(std::make_shared<EncodingParamsImpl>());
    *assigned = *source;
    EXPECT_TRUE(CheckSlotwiseProduct(32, assigned)) << "assigned parameters";
}

TEST_F(UTGENERAL_ENCODING, packed_encoding_set_params_at_two_orders) {
    EncodingParams up(std::make_shared<EncodingParamsImpl>(13313));
    PackedEncoding::SetParams(16, up);
    PackedEncoding::SetParams(32, up);
    EXPECT_TRUE(CheckSlotwiseProduct(32, up));
    EXPECT_TRUE(CheckSlotwiseProduct(32, std::make_shared<EncodingParamsImpl>(13313))) << "new parameters";
    EXPECT_TRUE(CheckSlotwiseProduct(16, up)) << "first order again";

    EncodingParams down(std::make_shared<EncodingParamsImpl>(15361));
    PackedEncoding::SetParams(32, down);
    PackedEncoding::SetParams(16, down);
    EXPECT_TRUE(CheckSlotwiseProduct(16, down));

    // encoding at order 32 leaves the root for order 16 in the parameters
    EncodingParams encoded(std::make_shared<EncodingParamsImpl>(18433));
    PackedEncoding::SetParams(16, encoded);
    EXPECT_TRUE(CheckSlotwiseProduct(32, encoded));
    PackedEncoding::SetParams(64, encoded);
    EXPECT_TRUE(CheckSlotwiseProduct(64, encoded));

    EncodingParams newModulus(std::make_shared<EncodingParamsImpl>(13313));
    PackedEncoding::SetParams(16, newModulus);
    newModulus->SetPlaintextModulus(19457);
    PackedEncoding::SetParams(16, newModulus);
    EXPECT_TRUE(CheckSlotwiseProduct(16, newModulus));
}

// the generator 3 for m = 14 is not coprime to m = 18
TEST_F(UTGENERAL_ENCODING, packed_encoding_set_params_at_two_arbitrary_orders) {
    const PlaintextModulus p = 757;
    for (const auto& [first, second] : std::vector<std::pair<uint32_t, uint32_t>>{{14, 18}, {18, 14}}) {
        EncodingParams reused(std::make_shared<EncodingParamsImpl>(p));
        PackedEncoding::SetParams(first, reused);
        PackedEncoding::SetParams(second, reused);

        EncodingParams fresh(std::make_shared<EncodingParamsImpl>(p));
        PackedEncoding::SetParams(second, fresh);
        EXPECT_EQ(*reused, *fresh) << first << " then " << second;
    }
}

TEST_F(UTGENERAL_ENCODING, packed_encoding_set_params_keeps_supplied_values) {
    // not the values that would be computed
    const NativeInteger p(277);
    const NativeInteger root = RootOfUnity<NativeInteger>(92, p).ModExp(NativeInteger(3), p);
    EncodingParams ep(std::make_shared<EncodingParamsImpl>(277, 0, 7));
    ep->SetPlaintextRootOfUnity(root);
    PackedEncoding::SetParams(46, ep);
    EXPECT_EQ(ep->GetPlaintextRootOfUnity(), root);
    EXPECT_EQ(ep->GetPlaintextGenerator(), 7U);

    // for odd m a root of order m is also valid
    const NativeInteger oddRoot = RootOfUnity<NativeInteger>(23, p);
    EncodingParams odd(std::make_shared<EncodingParamsImpl>(277));
    odd->SetPlaintextRootOfUnity(oddRoot);
    PackedEncoding::SetParams(23, odd);
    EXPECT_EQ(odd->GetPlaintextRootOfUnity(), oddRoot);

    const NativeInteger p2n(12289);
    const NativeInteger root2n = RootOfUnity<NativeInteger>(16, p2n).ModExp(NativeInteger(3), p2n);
    EncodingParams ep2n(std::make_shared<EncodingParamsImpl>(12289));
    ep2n->SetPlaintextRootOfUnity(root2n);
    PackedEncoding::SetParams(16, ep2n);
    EXPECT_EQ(ep2n->GetPlaintextRootOfUnity(), root2n);
}

TEST_F(UTGENERAL_ENCODING, packed_encoding_precomp_after_assignment_and_load) {
    const uint32_t m = 46;
    const PlaintextModulus p = 277;

    EncodingParams ep(std::make_shared<EncodingParamsImpl>(p));
    PackedEncoding::SetParams(m, ep);
    ASSERT_NE(ep->GetPackedEncodingPrecomp(), nullptr);

    EncodingParams assigned(std::make_shared<EncodingParamsImpl>(*ep));
    EXPECT_EQ(assigned->GetPackedEncodingPrecomp(), ep->GetPackedEncodingPrecomp());
    *assigned = EncodingParamsImpl(p);
    EXPECT_EQ(assigned->GetPackedEncodingPrecomp(), nullptr);

    std::stringstream stream;
    {
        cereal::PortableBinaryOutputArchive archive(stream);
        archive(EncodingParamsImpl(p, 0, 7));
    }
    cereal::PortableBinaryInputArchive archive(stream);
    archive(*ep);
    EXPECT_EQ(ep->GetPlaintextGenerator(), 7U);
    EXPECT_EQ(ep->GetPackedEncodingPrecomp(), nullptr);
}

#if NATIVEINT == 128
// Packed encoding must not narrow a modulus of the element to 64 bits.
TEST_F(UTGENERAL_ENCODING, packed_int_ptxt_encoding_DCRTPoly_modulus_above_64_bits) {
    const uint32_t m = 16;
    const PlaintextModulus p = 65537;

    std::vector<NativeInteger> moduli(2);
    std::vector<NativeInteger> rootsOfUnity(2);
    moduli[0] = LastPrime<NativeInteger>(66, m);
    rootsOfUnity[0] = RootOfUnity(m, moduli[0]);
    moduli[1] = PreviousPrime(moduli[0], m);
    rootsOfUnity[1] = RootOfUnity(m, moduli[1]);
    ASSERT_GT(moduli[0].GetMSB(), 64u);
    ASSERT_GT(moduli[1].GetMSB(), 64u);

    auto paramsDCRT = std::make_shared<ILDCRTParams<BigInteger>>(m, moduli, rootsOfUnity);
    EncodingParams ep(std::make_shared<EncodingParamsImpl>(p));
    PackedEncoding::SetParams(m, ep);

    const std::vector<int64_t> vectorOfInts = {1, 2, -3, 4, 5, 6, -7, 8};
    PackedEncoding se(paramsDCRT, ep, vectorOfInts);

    ASSERT_NO_THROW(se.Encode());
    se.GetElement<DCRTPoly>().SetFormat(Format::COEFFICIENT);
    se.Decode();

    EXPECT_EQ(se.GetPackedValue(), vectorOfInts) << "packed int - DCRTPoly with moduli above 64 bits";
}

TEST_F(UTGENERAL_ENCODING, packed_int_ptxt_encoding_NativePoly_modulus_above_64_bits) {
    const uint32_t m = 16;
    const PlaintextModulus p = 65537;

    const NativeInteger modulus = LastPrime<NativeInteger>(66, m);
    ASSERT_GT(modulus.GetMSB(), 64u);

    auto paramsNative = std::make_shared<ILNativeParams>(m, modulus, RootOfUnity(m, modulus));
    EncodingParams ep(std::make_shared<EncodingParamsImpl>(p));
    PackedEncoding::SetParams(m, ep);

    const std::vector<int64_t> vectorOfInts = {1, 2, -3, 4, 5, 6, -7, 8};
    PackedEncoding se(paramsNative, ep, vectorOfInts);

    ASSERT_NO_THROW(se.Encode());
    se.Decode();

    EXPECT_EQ(se.GetPackedValue(), vectorOfInts) << "packed int - NativePoly with a modulus above 64 bits";
}

// decoding must center values correctly when the plaintext modulus exceeds INT64_MAX (issue #1451);
// the transform modulo such a plaintext modulus needs 128-bit native integers
TEST_F(UTGENERAL_ENCODING, packed_decoding_large_ptm) {
    const uint32_t m = 16;
    // the largest 64-bit prime that is 1 modulo m
    const PlaintextModulus t = LastPrime<NativeInteger>(64, m).ConvertToInt<uint64_t>();
    ASSERT_EQ(t >> 63, 1u);
    const int64_t half = static_cast<int64_t>(t >> 1);
    const std::vector<int64_t> vectorOfInts = {0, 1, -1, half, -half, 5, -7, half - 1};

    std::vector<NativeInteger> moduli(2);
    std::vector<NativeInteger> rootsOfUnity(2);
    moduli[0] = LastPrime<NativeInteger>(66, m);
    rootsOfUnity[0] = RootOfUnity(m, moduli[0]);
    moduli[1] = PreviousPrime(moduli[0], m);
    rootsOfUnity[1] = RootOfUnity(m, moduli[1]);

    EncodingParams ep(std::make_shared<EncodingParamsImpl>(t));
    PackedEncoding::SetParams(m, ep);

    auto paramsNative = std::make_shared<ILNativeParams>(m, moduli[0], rootsOfUnity[0]);
    PackedEncoding seNative(paramsNative, ep, vectorOfInts);
    seNative.Encode();
    seNative.Decode();
    EXPECT_EQ(seNative.GetPackedValue(), vectorOfInts) << "packed int - NativePoly";

    auto paramsDCRT = std::make_shared<ILDCRTParams<BigInteger>>(m, moduli, rootsOfUnity);
    PackedEncoding seDCRT(paramsDCRT, ep, vectorOfInts);
    seDCRT.Encode();
    seDCRT.GetElement<DCRTPoly>().SetFormat(Format::COEFFICIENT);
    seDCRT.Decode();
    EXPECT_EQ(seDCRT.GetPackedValue(), vectorOfInts) << "packed int - DCRTPoly";

    auto paramsPoly =
            std::make_shared<ILParams>(m, BigInteger(moduli[0].ToString()), BigInteger(rootsOfUnity[0].ToString()));
    PackedEncoding sePoly(paramsPoly, ep, vectorOfInts);
    sePoly.Encode();
    sePoly.Decode();
    EXPECT_EQ(sePoly.GetPackedValue(), vectorOfInts) << "packed int - Poly";
}
#endif  // NATIVEINT == 128

TEST_F(UTGENERAL_ENCODING, string_encoding) {
    std::string value = "Hello, world!";
    uint32_t m = 64;

    auto lp = std::make_shared<ILParamsImpl<BigInteger>>(m);
    EncodingParams ep(std::make_shared<EncodingParamsImpl>(256));

    StringEncoding se(lp, ep, value);
    se.Encode();
    se.Decode();
    EXPECT_EQ(se.GetStringValue(), value) << "string encode/decode";

    // truncate!
    auto lp2 = std::make_shared<ILParamsImpl<BigInteger>>(4);
    StringEncoding se2(lp2, ep, value);
    se2.Encode();
    se2.Decode();
    EXPECT_EQ(se2.GetStringValue(), value.substr(0, lp2->GetRingDimension())) << "string truncate encode/decode";
}
