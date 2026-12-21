//==================================================================================
// BSD 2-Clause License
//
// Copyright (c) 2014-2024, NJIT, Duality Technologies Inc. and other contributors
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

#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <random>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "binfhecontext.h"
#include "gtest/gtest.h"
#include "lwe-pke.h"

using namespace lbcrypto;

TEST(UNITTestFHEWExtended, EvalBinGate2) {
    auto cc = BinFHEContext();
    cc.GenerateBinFHEContext(TOY, GINX);

    auto sk = cc.KeyGen();
    cc.BTKeyGen(sk, PUB_ENCRYPT);

    auto pk = cc.GetPublicKey();
    auto Q = cc.GetParams()->GetLWEParams()->GetQ();

    auto ct_small = cc.Encrypt(pk, 1, SMALL_DIM, 4);
    EXPECT_NE(Q, ct_small->GetModulus());

    auto ct_large = cc.Encrypt(pk, 1, LARGE_DIM, 4);
    EXPECT_EQ(Q, ct_large->GetModulus());

    auto ct11 = cc.EvalBinGate(OR, ct_small, ct_large, true);
    EXPECT_EQ(Q, ct11->GetModulus());

    auto ct12 = cc.EvalBinGate(AND, ct_large, ct_small, true);
    EXPECT_EQ(Q, ct12->GetModulus());

    auto ct2 = cc.EvalBinGate(NAND, ct11, ct12, false);
    EXPECT_NE(Q, ct2->GetModulus());
    EXPECT_EQ(4, ct2->GetptModulus());

    LWEPlaintext result;
    cc.Decrypt(sk, ct2, &result);
    EXPECT_EQ(0, result);
}

TEST(UNITTestFHEWExtended, EvalBinGate3) {
    auto cc = BinFHEContext();
    cc.GenerateBinFHEContext(TOY, GINX);

    auto sk = cc.KeyGen();
    cc.BTKeyGen(sk, PUB_ENCRYPT);

    auto pk = cc.GetPublicKey();
    auto Q = cc.GetParams()->GetLWEParams()->GetQ();

    auto ct_small = cc.Encrypt(pk, 1, SMALL_DIM, 6);
    EXPECT_NE(Q, ct_small->GetModulus());

    auto ct_large = cc.Encrypt(pk, 1, LARGE_DIM, 6);
    EXPECT_EQ(Q, ct_large->GetModulus());

    std::vector<LWECiphertext> v{ct_small, ct_large, cc.Encrypt(pk, 0, SMALL_DIM, 6)};

    auto ct11 = cc.EvalBinGate(OR3, v, true);
    EXPECT_EQ(Q, ct11->GetModulus());
    EXPECT_EQ(6, ct11->GetptModulus());

    auto ct12 = cc.EvalBinGate(AND3, v, true);
    EXPECT_EQ(Q, ct12->GetModulus());
    EXPECT_EQ(6, ct12->GetptModulus());

    auto ct2 = cc.EvalBinGate(NAND, ct11, ct12, false);
    EXPECT_NE(Q, ct2->GetModulus());
    EXPECT_EQ(4, ct2->GetptModulus());

    LWEPlaintext result;
    cc.Decrypt(sk, ct2, &result);
    EXPECT_EQ(1, result);
}

TEST(UNITTestFHEWExtended, EvalBinGate4) {
    auto cc = BinFHEContext();
    cc.GenerateBinFHEContext(TOY, GINX);

    auto sk = cc.KeyGen();
    cc.BTKeyGen(sk, PUB_ENCRYPT);

    auto pk = cc.GetPublicKey();
    auto Q = cc.GetParams()->GetLWEParams()->GetQ();

    auto ct_small = cc.Encrypt(pk, 1, SMALL_DIM, 8);
    EXPECT_NE(Q, ct_small->GetModulus());

    auto ct_large = cc.Encrypt(pk, 1, LARGE_DIM, 8);
    EXPECT_EQ(Q, ct_large->GetModulus());

    std::vector<LWECiphertext> v{ct_small, ct_large, cc.Encrypt(pk, 0, SMALL_DIM, 8), cc.Encrypt(pk, 1, LARGE_DIM, 8)};

    auto ct11 = cc.EvalBinGate(OR4, v, true);
    EXPECT_EQ(Q, ct11->GetModulus());
    EXPECT_EQ(8, ct11->GetptModulus());

    auto ct12 = cc.EvalBinGate(AND4, v, true);
    EXPECT_EQ(Q, ct12->GetModulus());
    EXPECT_EQ(8, ct12->GetptModulus());

    auto ct2 = cc.EvalBinGate(NAND, ct11, ct12, false);
    EXPECT_NE(Q, ct2->GetModulus());
    EXPECT_EQ(4, ct2->GetptModulus());

    LWEPlaintext result;
    cc.Decrypt(sk, ct2, &result);
    EXPECT_EQ(1, result);
}

TEST(UNITTestFHEWExtended, BootStrap) {
    auto cc = BinFHEContext();
    cc.GenerateBinFHEContext(TOY, GINX);

    auto sk = cc.KeyGen();
    cc.BTKeyGen(sk, PUB_ENCRYPT);

    auto pk = cc.GetPublicKey();
    auto Q = cc.GetParams()->GetLWEParams()->GetQ();

    auto ct1 = cc.Bootstrap(cc.Encrypt(pk, 1, SMALL_DIM, 4), true);
    EXPECT_EQ(Q, ct1->GetModulus());

    auto ct0 = cc.Bootstrap(cc.Encrypt(pk, 0, LARGE_DIM, 4), true);
    EXPECT_EQ(Q, ct0->GetModulus());
}

// BTKeyGen caches the bootstrapping key per gadget base, but its validity also depends on the
// secret key. A second BTKeyGen with a different key must regenerate, not return the first key.
TEST(UNITTestFHEWExtended, BTKeyGenRegeneratesForNewSecretKey) {
    auto cc = BinFHEContext();
    cc.GenerateBinFHEContext(STD128, GINX);

    for (uint32_t round = 0; round < 2; ++round) {
        auto sk = cc.KeyGen();
        cc.BTKeyGen(sk);
        for (uint32_t i = 0; i < 4; ++i) {
            uint32_t b0 = i & 0x1, b1 = (i >> 1) & 0x1;
            auto ct = cc.EvalBinGate(NAND, cc.Encrypt(sk, b0), cc.Encrypt(sk, b1));
            LWEPlaintext result;
            cc.Decrypt(sk, ct, &result);
            EXPECT_EQ(static_cast<LWEPlaintext>(1 - (b0 & b1)), result)
                    << "NAND(" << b0 << "," << b1 << ") wrong for secret key " << (round + 1);
        }
    }
}

// The same, with the time-optimization path, which keeps one key per gadget base.
// Excluded at NATIVE_SIZE=32 as in UnitTestFunc.cpp: the large-precision constructor sets
// qKS = 1 << 35, which truncates to zero in a 32-bit NativeInteger.
#if NATIVEINT != 32
TEST(UNITTestFHEWExtended, BTKeyGenRegeneratesForNewSecretKeyTimeOptimization) {
    auto cc = BinFHEContext();
    cc.GenerateBinFHEContext(TOY, false, 11, 0, GINX, true);

    for (uint32_t round = 0; round < 2; ++round) {
        auto sk = cc.KeyGen();
        cc.BTKeyGen(sk);
        for (uint32_t i = 0; i < 4; ++i) {
            uint32_t b0 = i & 0x1, b1 = (i >> 1) & 0x1;
            auto ct = cc.EvalBinGate(NAND, cc.Encrypt(sk, b0), cc.Encrypt(sk, b1));
            LWEPlaintext result;
            cc.Decrypt(sk, ct, &result);
            EXPECT_EQ(static_cast<LWEPlaintext>(1 - (b0 & b1)), result)
                    << "NAND(" << b0 << "," << b1 << ") wrong for secret key " << (round + 1);
        }
    }
}
#endif

TEST(UNITTestFHEWExtended, ParamSetNamesRoundTrip) {
    for (int i = 0; i <= static_cast<int>(TOY_MULTI_BASE); ++i) {
        auto set = static_cast<BINFHE_PARAMSET>(i);
        std::ostringstream os;
        os << set;
        EXPECT_NE("UNKNOWN", os.str()) << i;
        EXPECT_EQ(set, convertToBINFHE_PARAMSET(os.str())) << os.str();
    }
    EXPECT_THROW(convertToBINFHE_PARAMSET("STD128_NONE"), OpenFHEException);
}

// suffixed sets are bound to their method; unsuffixed sets are tuned for GINX but accept every method
TEST(UNITTestFHEWExtended, MethodParamSetCompatibility) {
    for (auto m : {GINX, AP, LMKCDEY}) {
        for (auto s : {TOY, TOY_MULTI_BASE, MEDIUM, STD128, STD256Q_4, LPF_STD192_3, SIGNED_MOD_TEST})
            EXPECT_NO_THROW(isMethodCompatible(m, s)) << m << " " << s;
        if (m != LMKCDEY) {
            EXPECT_THROW(isMethodCompatible(m, STD128_LMKCDEY), OpenFHEException) << m;
        }
        if (m != AP) {
            EXPECT_THROW(isMethodCompatible(m, STD128_AP), OpenFHEException) << m;
        }
    }
    EXPECT_NO_THROW(isMethodCompatible(LMKCDEY, STD128_LMKCDEY));
    EXPECT_NO_THROW(isMethodCompatible(AP, STD128_AP));
    EXPECT_THROW(isMethodCompatible(INVALID_METHOD, TOY), OpenFHEException);
}

// DM's refresh key holds, at the top digit position of the base-R decomposition of q, only the
// values a coefficient below q can reach; the slots above that extent stay empty
TEST(UNITTestFHEWExtended, RefreshKeyTopPositionCompact) {
    BinFHEContextParams params{27, 1024, 64, 1024, 0, 25, 512, 128, 9, UNIFORM_TERNARY, 3.19, {}};
    auto cc = BinFHEContext();
    cc.GenerateBinFHEContext(params, AP);
    auto&& rgsw = cc.GetParams()->GetRingGSWParams();
    ASSERT_EQ(2u, rgsw->GetDigitsR().size());
    EXPECT_EQ(128u, rgsw->GetDigitExtentR(0));
    EXPECT_EQ(8u, rgsw->GetDigitExtentR(1)) << "q = 1024 in base 128 reaches 8 values at the top position";

    auto sk = cc.KeyGen();
    cc.BTKeyGen(sk, SYM_ENCRYPT, /*internal32=*/false);
    const auto& key = cc.GetRefreshKey()->GetElements();
    ASSERT_EQ(params.latticeParam, key.size());
    ASSERT_EQ(128u, key[0].size());
    ASSERT_EQ(2u, key[0][1].size());
    EXPECT_EQ(nullptr, key[0][0][0]);
    EXPECT_NE(nullptr, key[0][127][0]);
    EXPECT_NE(nullptr, key[0][7][1]);
    EXPECT_EQ(nullptr, key[0][8][1]) << "rows above the top extent must not be generated";

    for (uint32_t i = 0; i < 4; ++i) {
        uint32_t b0 = i & 0x1, b1 = (i >> 1) & 0x1;
        LWEPlaintext result;
        cc.Decrypt(sk, cc.EvalBinGate(NAND, cc.Encrypt(sk, b0), cc.Encrypt(sk, b1)), &result);
        EXPECT_EQ(static_cast<LWEPlaintext>(1 - (b0 & b1)), result) << "NAND(" << b0 << "," << b1 << ")";
    }
}

// TOY, with keyDist and the LWE modulus q left free
static BinFHEContextParams ToyParams(SecretKeyDist keyDist, uint32_t q = 512) {
    return BinFHEContextParams{27, 1024, 64, q, 0, 25, 512, 23, 9, keyDist, 3.19, {}};
}

TEST(UNITTestFHEWExtended, GinxRejectsGaussianSecretKeyDist) {
    auto params = ToyParams(GAUSSIAN);
    auto cc = BinFHEContext();
    EXPECT_THROW(cc.GenerateBinFHEContext(params, GINX), OpenFHEException);
    EXPECT_NO_THROW(cc.GenerateBinFHEContext(params, AP));
    EXPECT_NO_THROW(cc.GenerateBinFHEContext(params, LMKCDEY));
}

TEST(UNITTestFHEWExtended, ManualContextPropagatesSecretKeyDist) {
    auto Q = LastPrime<NativeInteger>(27, 1024);
    auto cc = BinFHEContext();
    cc.GenerateBinFHEContext(64, 512, 512, Q, 3.19, 25, 512, 23, GAUSSIAN, LMKCDEY, 9);
    EXPECT_EQ(GAUSSIAN, cc.GetParams()->GetLWEParams()->GetKeyDist());
    EXPECT_EQ(GAUSSIAN, cc.GetParams()->GetRingGSWParams()->GetKeyDist());

    auto ccGinx = BinFHEContext();
    EXPECT_THROW(ccGinx.GenerateBinFHEContext(64, 512, 512, Q, 3.19, 25, 512, 23, GAUSSIAN, GINX, 9), OpenFHEException);
}

// Excluded at NATIVE_SIZE=32 for the reason given above: the large-precision constructor
// sets qKS = 1 << 35, which truncates to zero in a 32-bit NativeInteger.
#if NATIVEINT != 32
TEST(UNITTestFHEWExtended, ArbitraryFunctionContextUnaffected) {
    auto cc = BinFHEContext();
    EXPECT_NO_THROW(cc.GenerateBinFHEContext(TOY, false, 11, 0, GINX, false));
    EXPECT_EQ(UNIFORM_TERNARY, cc.GetParams()->GetLWEParams()->GetKeyDist());
    EXPECT_EQ(UNIFORM_TERNARY, cc.GetParams()->GetRingGSWParams()->GetKeyDist());
}
#endif

TEST(UNITTestFHEWExtended, MethodKeyDistCrossProduct) {
    // LMKCDEY rounds every coefficient of a to an odd value, which adds about n/2 secret key
    // coefficients to the phase. For a Gaussian secret that error has a standard deviation of
    // about 18, against a gate margin of q/8 = 64 at the TOY modulus q = 512: roughly one wrong
    // gate in 4000. Doubling q to 2N puts the margin at 7 standard deviations.
    struct Case {
        BINFHE_METHOD method;
        SecretKeyDist keyDist;
        uint32_t q;
    };
    const std::vector<Case> supported{{GINX, UNIFORM_TERNARY, 512},
                                      {AP, UNIFORM_TERNARY, 512},
                                      {LMKCDEY, UNIFORM_TERNARY, 512},
                                      {AP, GAUSSIAN, 512},
                                      {LMKCDEY, GAUSSIAN, 1024}};

    for (const auto& [method, keyDist, q] : supported) {
        auto cc = BinFHEContext();
        cc.GenerateBinFHEContext(ToyParams(keyDist, q), method);
        auto sk = cc.KeyGen();
        cc.BTKeyGen(sk);
        for (uint32_t i = 0; i < 4; ++i) {
            uint32_t b0 = i & 0x1, b1 = (i >> 1) & 0x1;
            auto ct = cc.EvalBinGate(NAND, cc.Encrypt(sk, b0), cc.Encrypt(sk, b1));
            LWEPlaintext result;
            cc.Decrypt(sk, ct, &result);
            EXPECT_EQ(static_cast<LWEPlaintext>(1 - (b0 & b1)), result)
                    << "NAND(" << b0 << "," << b1 << ") wrong for " << method << " / " << keyDist;
        }
    }
}

#if NATIVEINT != 32
// Evaluates every two-input gate on every input pair and compares with the truth table
static void ExpectGateTruthTables(const BinFHEContext& cc, ConstLWEPrivateKey& sk, const std::string& msg) {
    const std::vector<std::pair<BINGATE, int (*)(int, int)>> gates{
            {OR, [](int a, int b) { return a | b; }},        {AND, [](int a, int b) { return a & b; }},
            {NOR, [](int a, int b) { return 1 - (a | b); }}, {NAND, [](int a, int b) { return 1 - (a & b); }},
            {XOR, [](int a, int b) { return a ^ b; }},       {XNOR, [](int a, int b) { return 1 - (a ^ b); }}};

    for (int m1 = 0; m1 < 2; ++m1) {
        for (int m2 = 0; m2 < 2; ++m2) {
            for (const auto& g : gates) {
                LWEPlaintext r;
                cc.Decrypt(sk, cc.EvalBinGate(g.first, cc.Encrypt(sk, m1), cc.Encrypt(sk, m2)), &r);
                EXPECT_EQ(g.second(m1, m2), r) << msg << " gate " << g.first << " on " << m1 << m2;
            }
        }
    }
}

TEST(UNITTestFHEWExtended, KeySwitchingModulusAbove31Bits) {
    for (uint32_t QBits : {32u, 33u}) {
        const auto Q = LastPrime<NativeInteger>(QBits, 1024);
        ASSERT_TRUE((Q.ConvertToInt<uint64_t>() >> 31) & 1) << "Q = " << Q;
        for (auto method : {AP, LMKCDEY}) {
            auto cc = BinFHEContext();
            cc.GenerateBinFHEContext(64, 512, 512, Q, 3.19, 2, 512, 23, UNIFORM_TERNARY, method, 9);
            ASSERT_EQ(Q, cc.GetParams()->GetLWEParams()->GetqKS());
            auto sk = cc.KeyGen();
            cc.BTKeyGen(sk);
            std::ostringstream msg;
            msg << method << " qKS " << Q;
            ExpectGateTruthTables(cc, sk, msg.str());
        }
    }
}

// The same with a 27-bit Q, so that the refreshing key is generated in its 32-bit form. The
// switching key stays 64-bit, since qKS is above MAX_MODULUS_SIZE32 bits.
TEST(UNITTestFHEWExtended, KeySwitchingModulusAbove31BitsInternal32) {
    // a prime: a qKS that is a multiple of q would hide a truncation, since the exponent is reduced modulo q
    const uint32_t qKS = 4294967291u;
    const BinFHEContextParams params{27, 1024, 64, 512, qKS, 32, 512, 23, 9, UNIFORM_TERNARY, 3.19, {}};
    for (auto method : {AP, LMKCDEY}) {
        auto cc = BinFHEContext();
        cc.GenerateBinFHEContext(params, method);
        ASSERT_EQ(NativeInteger(qKS), cc.GetParams()->GetLWEParams()->GetqKS());
        auto sk = cc.KeyGen();
        cc.BTKeyGen(sk, SYM_ENCRYPT, /*internal32=*/true);
        ASSERT_NE(nullptr, cc.GetBTKey().BSkey32) << method << " the refreshing key should be 32-bit";
        std::ostringstream msg;
        msg << method << " qKS " << qKS;
        ExpectGateTruthTables(cc, sk, msg.str());
    }
}
#endif

TEST(UNITTestFHEWExtended, GinxKeyGenRejectsNonTernarySecret) {
    auto cc = BinFHEContext();
    cc.GenerateBinFHEContext(ToyParams(UNIFORM_TERNARY), GINX);
    auto&& lweParams = cc.GetParams()->GetLWEParams();
    auto sk = cc.GetLWEScheme()->KeyGenGaussian(lweParams->Getn(), lweParams->GetqKS());
    EXPECT_THROW(cc.BTKeyGen(sk), OpenFHEException);
}

// Encrypt/Decrypt accumulate the inner product over the whole dimension; holding a ciphertext
// at the ring modulus Q makes dim*Q exceed a 32-bit word, which corrupts the phase while still
// decrypting correctly. Only NATIVE_SIZE=32 is close enough to the bound to trip today.
TEST(UNITTestFHEWExtended, LargeModulusCiphertextPhaseIsClean) {
    auto cc = BinFHEContext();
    cc.GenerateBinFHEContext(STD128, GINX);
    auto&& lweParams = cc.GetParams()->GetLWEParams();
    auto Q = lweParams->GetQ();
    auto skN = cc.KeyGenN();

    NativeInteger mu = Q.ComputeMu();
    for (uint32_t m = 0; m < 2; ++m) {
        auto ct = cc.Encrypt(skN, m, LARGE_DIM, 4, Q);
        const auto& a = ct->GetA();
        const auto& s = skN->GetElement();
        NativeInteger inner(0);
        for (uint32_t i = 0; i < a.GetLength(); ++i)
            inner.ModAddFastEq(a[i].ModMulFast(s[i], Q, mu), Q);
        auto phase = ct->GetB().ModSub(inner, Q);
        phase.ModSubFastEq(NativeInteger(m) * (Q / NativeInteger(4)), Q);

        auto qi = static_cast<int64_t>(Q.ConvertToInt());
        auto err = static_cast<int64_t>(phase.ConvertToInt());
        if (err > qi / 2)
            err -= qi;
        EXPECT_LT(err < 0 ? -err : err, 1000) << "phase error " << err << " for m=" << m;
    }
}

// binfhe generates a Gaussian secret or a uniform ternary one and nothing else, so any other
// distribution would be silently substituted rather than honoured.
TEST(UNITTestFHEWExtended, RejectsUnsupportedKeyDist) {
    for (auto dist : {SPARSE_TERNARY, SPARSE_ENCAPSULATED, HYBRID_TERNARY}) {
        for (auto method : {GINX, AP, LMKCDEY}) {
            auto cc = BinFHEContext();
            EXPECT_THROW(cc.GenerateBinFHEContext(ToyParams(dist), method), OpenFHEException)
                    << "keyDist " << dist << ", method " << method;
        }
    }
}

// LMKCDEY sizes its automorphism-key vector by n and indexes it by numAutoKeys, so numAutoKeys
// == n writes one past the end -- a segfault before this was rejected.
TEST(UNITTestFHEWExtended, RejectsNumAutoKeysAtOrAboveLweDimension) {
    auto params = ToyParams(UNIFORM_TERNARY);
    ASSERT_EQ(64u, params.latticeParam);

    params.numAutoKeys = params.latticeParam - 1;
    {
        auto cc = BinFHEContext();
        EXPECT_NO_THROW(cc.GenerateBinFHEContext(params, LMKCDEY));
    }
    params.numAutoKeys = params.latticeParam;
    {
        auto cc = BinFHEContext();
        EXPECT_THROW(cc.GenerateBinFHEContext(params, LMKCDEY), OpenFHEException);
    }
    // the bound is LMKCDEY-only: GINX allocates no automorphism keys
    {
        auto cc = BinFHEContext();
        EXPECT_NO_THROW(cc.GenerateBinFHEContext(params, GINX));
    }
}

TEST(UNITTestFHEWExtended, RejectsLweModulusNotDividing2N) {
    auto params = ToyParams(UNIFORM_TERNARY);
    ASSERT_EQ(1024u, params.cyclOrder);
    params.mod = 768;
    for (auto method : {GINX, AP, LMKCDEY}) {
        auto cc = BinFHEContext();
        EXPECT_THROW(cc.GenerateBinFHEContext(params, method), OpenFHEException) << "method " << method;
    }
    params.mod = 256;
    for (auto method : {GINX, AP, LMKCDEY}) {
        auto cc = BinFHEContext();
        EXPECT_NO_THROW(cc.GenerateBinFHEContext(params, method)) << "method " << method;
    }
}

// A ciphertext whose modulus is neither q nor Q passes EvalBinGate's switch untouched. The
// bootstrap needs it to divide 2N, and the DM and LMKCDEY refresh keys are tied to q itself.
TEST(UNITTestFHEWExtended, BootstrapRejectsForeignCiphertextModulus) {
    for (auto method : {GINX, AP, LMKCDEY}) {
        auto cc = BinFHEContext();
        cc.GenerateBinFHEContext(TOY, method);
        auto sk = cc.KeyGen();
        cc.BTKeyGen(sk);
        const auto q = cc.GetParams()->GetLWEParams()->Getq();
        const auto N = cc.GetParams()->GetLWEParams()->GetN();
        ASSERT_EQ(NativeInteger(N), q) << "TOY has q == N";

        auto ct1 = cc.Encrypt(sk, 1, SMALL_DIM, 4, 4 * N);
        auto ct2 = cc.Encrypt(sk, 1, SMALL_DIM, 4, 4 * N);
        EXPECT_THROW(cc.EvalBinGate(AND, ct1, ct2), OpenFHEException) << "method " << method << ": modulus above 2N";

        if (method == GINX)
            continue;
        auto ct3 = cc.Encrypt(sk, 1, SMALL_DIM, 4, q >> 1);
        auto ct4 = cc.Encrypt(sk, 1, SMALL_DIM, 4, q >> 1);
        EXPECT_THROW(cc.EvalBinGate(AND, ct3, ct4), OpenFHEException) << "method " << method << ": modulus below q";
    }
}

TEST(UNITTestFHEWExtended, KeySwitchRejectsCiphertextAboveKeySwitchingModulus) {
    BinFHEContextParams params{27, 1024, 64, 512, 16384, 32, 512, 23, 9, UNIFORM_TERNARY, 3.19, {}};
    auto cc = BinFHEContext();
    cc.GenerateBinFHEContext(params, GINX);
    auto&& lwe = cc.GetParams()->GetLWEParams();
    ASSERT_LT(lwe->GetDigitExtentKS(lwe->GetDigitCountKS() - 1), lwe->GetBaseKS()) << "top position must be truncated";

    auto sk = cc.KeyGen();
    auto skN = cc.KeyGenN();
    auto ksk = cc.KeySwitchGen(sk, skN);
    auto ctQ = cc.Encrypt(skN, 1, LARGE_DIM, 4, lwe->GetQ());
    EXPECT_THROW(cc.GetLWEScheme()->KeySwitch(lwe, ksk, ctQ), OpenFHEException);

    LWEPlaintext result;
    cc.Decrypt(sk, cc.SwitchCTtoqn(ksk, ctQ), &result);
    EXPECT_EQ(1, static_cast<int>(result));
}

TEST(UNITTestFHEWExtended, LweParamsEqualityCoversKeySwitchingFields) {
    auto Q = LastPrime<NativeInteger>(27, 1024);
    LWECryptoParams a(64, 512, 512, Q, 4096, 3.19, 32);
    LWECryptoParams b(64, 512, 512, Q, 4096, 3.19, 32);
    EXPECT_TRUE(a == b);
    LWECryptoParams c(64, 512, 512, Q, 8192, 3.19, 32);
    EXPECT_TRUE(a != c) << "qKS must take part in the comparison";
    LWECryptoParams d(64, 512, 512, Q, 4096, 3.19, 32, GAUSSIAN);
    EXPECT_TRUE(a != d) << "keyDist must take part in the comparison";
}

TEST(UNITTestFHEWExtended, RingGSWParamsEqualityCoversSemanticFields) {
    constexpr uint32_t N = 64;
    constexpr uint32_t baseG = 1 << 9;
    constexpr uint32_t baseR = 32;
    constexpr uint32_t numAutoKeys = 10;
    constexpr double stdDev = 3.19;
    const NativeInteger Q = LastPrime<NativeInteger>(27, 2 * N);
    const NativeInteger q = 128;

    const RingGSWCryptoParams reference(N, Q, q, baseG, baseR, AP, stdDev, UNIFORM_TERNARY, false, numAutoKeys);
    const RingGSWCryptoParams same(N, Q, q, baseG, baseR, AP, stdDev, UNIFORM_TERNARY, false, numAutoKeys);
    EXPECT_EQ(reference, same);

    EXPECT_NE(reference,
              RingGSWCryptoParams(N, Q, q / 2, baseG, baseR, AP, stdDev, UNIFORM_TERNARY, false, numAutoKeys));
    EXPECT_NE(reference,
              RingGSWCryptoParams(N, Q, q, baseG, baseR, LMKCDEY, stdDev, UNIFORM_TERNARY, false, numAutoKeys));
    EXPECT_NE(reference, RingGSWCryptoParams(N, Q, q, baseG, baseR, AP, stdDev, GAUSSIAN, false, numAutoKeys));
    EXPECT_NE(reference,
              RingGSWCryptoParams(N, Q, q, baseG, baseR, AP, stdDev + 0.01, UNIFORM_TERNARY, false, numAutoKeys));
    EXPECT_NE(reference,
              RingGSWCryptoParams(N, Q, q, baseG, baseR, AP, stdDev, UNIFORM_TERNARY, false, numAutoKeys - 1));
}

// N = 512, q = 8N
static const BinFHEContextParams kAbove2N{27, 1024, 64, 4096, 16384, 32, 512, 23, 9, UNIFORM_TERNARY, 3.19, {}};

TEST(UNITTestFHEWExtended, ModulusAboveTwoNMustBeAMultipleOfTwoN) {
    for (auto method : {GINX, AP, LMKCDEY}) {
        auto cc = BinFHEContext();
        EXPECT_NO_THROW(cc.GenerateBinFHEContext(kAbove2N, method)) << "method " << method;
        auto bad = kAbove2N;
        bad.mod = 3 * 512;
        EXPECT_THROW(cc.GenerateBinFHEContext(bad, method), OpenFHEException) << "method " << method;
        // 6N: LMKCDEY's rounding to odd values needs a multiple of 4N
        auto six = kAbove2N;
        six.mod = 6 * 512;
        if (method == LMKCDEY)
            EXPECT_THROW(cc.GenerateBinFHEContext(six, method), OpenFHEException);
        else
            EXPECT_NO_THROW(cc.GenerateBinFHEContext(six, method)) << "method " << method;
    }
}

class UnitTestModulusAboveTwoN : public ::testing::TestWithParam<BINFHE_METHOD> {};

TEST_P(UnitTestModulusAboveTwoN, Gates) {
    auto cc = BinFHEContext();
    cc.GenerateBinFHEContext(kAbove2N, GetParam());
    auto sk = cc.KeyGen();
    cc.BTKeyGen(sk);
    ASSERT_EQ(NativeInteger(4096), cc.GetParams()->GetLWEParams()->Getq());

    const std::vector<std::pair<BINGATE, int (*)(int, int)>> two{
            {OR, [](int a, int b) { return a | b; }},        {AND, [](int a, int b) { return a & b; }},
            {NOR, [](int a, int b) { return 1 - (a | b); }}, {NAND, [](int a, int b) { return 1 - (a & b); }},
            {XOR, [](int a, int b) { return a ^ b; }},       {XNOR, [](int a, int b) { return 1 - (a ^ b); }}};
    for (int m1 = 0; m1 < 2; ++m1) {
        for (int m2 = 0; m2 < 2; ++m2) {
            for (const auto& g : two) {
                auto out = cc.EvalBinGate(g.first, cc.Encrypt(sk, m1), cc.Encrypt(sk, m2));
                LWEPlaintext r;
                cc.Decrypt(sk, out, &r);
                EXPECT_EQ(g.second(m1, m2), r) << "gate " << g.first << " on " << m1 << m2;
            }
        }
        auto bt = cc.Bootstrap(cc.Encrypt(sk, m1));
        LWEPlaintext r;
        cc.Decrypt(sk, bt, &r);
        EXPECT_EQ(m1, r) << "bootstrap of " << m1;
    }
    for (uint32_t inputs : {3u, 4u}) {
        const LWEPlaintextModulus p = 2 * inputs;
        for (uint32_t bits = 0; bits < (1u << inputs); ++bits) {
            std::vector<LWECiphertext> ct;
            uint32_t ones = 0;
            for (uint32_t i = 0; i < inputs; ++i) {
                ct.push_back(cc.Encrypt(sk, (bits >> i) & 1, SMALL_DIM, p));
                ones += (bits >> i) & 1;
            }
            LWEPlaintext ra, ro;
            cc.Decrypt(sk, cc.EvalBinGate(inputs == 3 ? AND3 : AND4, ct), &ra, p);
            cc.Decrypt(sk, cc.EvalBinGate(inputs == 3 ? OR3 : OR4, ct), &ro, p);
            EXPECT_EQ(ones == inputs ? 1 : 0, ra) << inputs << "-input AND on " << bits;
            EXPECT_EQ(ones > 0 ? 1 : 0, ro) << inputs << "-input OR on " << bits;
        }
    }
}

INSTANTIATE_TEST_SUITE_P(UNITTestFHEWExtended, UnitTestModulusAboveTwoN, ::testing::Values(GINX, AP, LMKCDEY));

TEST(UNITTestFHEWExtended, ModSwitchToOddRoundsToNearestOddWithZeroMean) {
    const uint32_t n = 256, M = 1024, Q = 4096, r = Q / M, trials = 4000;
    std::mt19937_64 rng(7);
    std::vector<int64_t> s(n);
    int64_t sum = 0, sum2 = 0;
    for (auto& v : s) {
        v = static_cast<int64_t>(rng() % 3) - 1;
        sum += v;
        sum2 += v * v;
    }
    LWEEncryptionScheme scheme;
    double mean = 0.0;
    for (uint32_t t = 0; t < trials; ++t) {
        NativeVector a(n, Q);
        for (uint32_t i = 0; i < n; ++i)
            a[i] = rng() % Q;
        auto ct = std::make_shared<LWECiphertextImpl>(a, NativeInteger(rng() % Q), 6);
        auto odd = scheme.ModSwitchToOdd(NativeInteger(M), ct);
        ASSERT_EQ(NativeInteger(M), odd->GetModulus());
        ASSERT_EQ(NativeInteger(6), odd->GetptModulus());
        int64_t e = 0;
        for (uint32_t i = 0; i < n; ++i) {
            const int64_t y = odd->GetA()[i].ConvertToInt<int64_t>();
            ASSERT_EQ(1, y % 2) << "coefficient " << i;
            const int64_t q64 = Q;
            int64_t d = (y * r - a[i].ConvertToInt<int64_t>()) % q64;
            d = d > q64 / 2 ? d - q64 : (d < -q64 / 2 ? d + q64 : d);
            ASSERT_LE(std::abs(d), static_cast<int64_t>(r)) << "coefficient " << i;
            e += d * s[i];
        }
        mean += static_cast<double>(e) / trials;
    }
    // rounding error variance 0.34375 r^2 per coefficient
    const double se = r * std::sqrt(0.34375 * sum2 / trials);
    EXPECT_LT(std::abs(mean), 5 * se) << "mean " << mean << ", SUM(s) " << sum;
}

TEST(UNITTestFHEWExtended, ModSwitchSplitsTiesWithZeroMean) {
    // every s_i = 1, so rounding ties up would shift the phase by n / 2
    const uint32_t n = 256, M = 1024, Q = 4096, r = Q / M, trials = 4000;
    std::mt19937_64 rng(11);
    LWEEncryptionScheme scheme;
    double mean = 0.0;
    for (uint32_t t = 0; t < trials; ++t) {
        NativeVector a(n, Q);
        for (uint32_t i = 0; i < n; ++i)
            a[i] = rng() % Q;
        auto ct = std::make_shared<LWECiphertextImpl>(a, NativeInteger(0));
        auto low = scheme.ModSwitch(NativeInteger(M), ct);
        int64_t e = 0;
        for (uint32_t i = 0; i < n; ++i) {
            const int64_t q64 = Q;
            int64_t d = (low->GetA()[i].ConvertToInt<int64_t>() * r - a[i].ConvertToInt<int64_t>()) % q64;
            d = d > q64 / 2 ? d - q64 : (d < -q64 / 2 ? d + q64 : d);
            ASSERT_LE(std::abs(d), static_cast<int64_t>(r / 2)) << "coefficient " << i;
            e += d;
        }
        mean += static_cast<double>(e) / trials;
    }
    // rounding error variance 1.5 per coefficient in units of 1/Q
    const double se = std::sqrt(1.5 * n / trials);
    EXPECT_LT(std::abs(mean), 5 * se) << "mean " << mean;
}
