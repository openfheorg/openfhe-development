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

#include <cstdint>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include "binfhecontext-ser.h"
#include "gtest/gtest.h"

using namespace lbcrypto;

// BinFHE at the build's true native word size.
//
// The rest of the suite exercises whatever the defaults do, and since keys whose moduli fit
// 32 bits are now held and evaluated in a narrowed form by default, that is the 32-bit path
// for every parameter set those tests use. Nothing there runs at the native word size any
// more. These tests ask for it explicitly, and they check that the narrowed representation
// agrees with it rather than merely working on its own.
//
// A NATIVE_SIZE=32 build has no narrowed form to select, so the native size is what the rest
// of the suite already covers and this file is empty there.
//
// For anyone extending these: BTKeyGen defaults to internal32 = true, so a test that wants a
// native-width key must say so.

#if NATIVEINT != 32

namespace {

struct Gate {
    BINGATE gate;
    const char* name;
    int truth[4];  // indexed by (2 * a + b)
};

const std::vector<Gate> gates{{AND, "AND", {0, 0, 0, 1}}, {OR, "OR", {0, 1, 1, 1}},   {NAND, "NAND", {1, 1, 1, 0}},
                              {NOR, "NOR", {1, 0, 0, 0}}, {XOR, "XOR", {0, 1, 1, 0}}, {XNOR, "XNOR", {1, 0, 0, 1}}};

// every gate against every input pair, decrypted and compared with its truth table
void ExpectTruthTables(BinFHEContext& cc, ConstLWEPrivateKey& sk, const std::string& msg) {
    for (const auto& g : gates) {
        for (int a = 0; a < 2; ++a) {
            for (int b = 0; b < 2; ++b) {
                auto ct = cc.EvalBinGate(g.gate, cc.Encrypt(sk, a), cc.Encrypt(sk, b));
                LWEPlaintext result;
                cc.Decrypt(sk, ct, &result);
                EXPECT_EQ(g.truth[2 * a + b], static_cast<int>(result))
                        << msg << " " << g.name << "(" << a << "," << b << ")";
            }
        }
    }
}

}  // namespace

// Narrowing an existing key must not change a single ciphertext bit: same key, same inputs,
// evaluated before and after the conversion.
void UnitTestInternal32BitIdentical(BINFHE_PARAMSET set, BINFHE_METHOD method, const std::string& msg) {
    BinFHEContext cc;
    cc.GenerateBinFHEContext(set, method);
    auto sk = cc.KeyGen();
    cc.BTKeyGen(sk, SYM_ENCRYPT, /*internal32=*/false);
    ASSERT_FALSE(cc.HasInternal32RefreshKey()) << msg << " expected a native-width refresh key to start from";

    // fixed inputs, so the two evaluations differ only in the key representation
    std::vector<LWECiphertext> in0, in1, before;
    for (const auto& g : gates) {
        in0.push_back(cc.Encrypt(sk, 1));
        in1.push_back(cc.Encrypt(sk, 0));
        before.push_back(cc.EvalBinGate(g.gate, in0.back(), in1.back()));
    }

    // narrow through the public route an application would use
    cc.BTKeyLoad(cc.GetBTKey(), /*internal32=*/true);
    ASSERT_TRUE(cc.HasInternal32RefreshKey()) << msg << " refresh key did not convert";
    ASSERT_TRUE(cc.HasInternal32SwitchKey()) << msg << " switching key did not convert";

    for (size_t i = 0; i < gates.size(); ++i) {
        auto after = cc.EvalBinGate(gates[i].gate, in0[i], in1[i]);
        EXPECT_EQ(*before[i], *after) << msg << " " << gates[i].name << " differs after narrowing";
    }
}

// Keys generated directly in the 32-bit form are not bit-comparable with narrowed ones, because
// they are sampled natively, so the truth tables are the oracle.
void UnitTestInternal32KeyGen(BINFHE_PARAMSET set, BINFHE_METHOD method, const std::string& msg) {
    BinFHEContext cc;
    cc.GenerateBinFHEContext(set, method);
    auto sk = cc.KeyGen();
    cc.BTKeyGen(sk, SYM_ENCRYPT, /*internal32=*/true);
    EXPECT_TRUE(cc.HasInternal32RefreshKey()) << msg << " refresh key was not generated in 32-bit form";
    EXPECT_TRUE(cc.HasInternal32SwitchKey()) << msg << " switching key was not generated in 32-bit form";
    ExpectTruthTables(cc, sk, msg);
}

// The native word size, whatever the build selected. Asking for it explicitly matters twice
// over: no other test reaches it any more, and a parameter set that merely fails to qualify
// would give a mixed context rather than a native one.
void UnitTestNativeSizePath(BINFHE_PARAMSET set, BINFHE_METHOD method, const std::string& msg) {
    BinFHEContext cc;
    cc.GenerateBinFHEContext(set, method);
    auto sk = cc.KeyGen();
    cc.BTKeyGen(sk, SYM_ENCRYPT, /*internal32=*/false);
    ASSERT_FALSE(cc.HasInternal32RefreshKey()) << msg << " refresh key should have stayed native width";
    ASSERT_FALSE(cc.HasInternal32SwitchKey()) << msg << " switching key should have stayed native width";
    ExpectTruthTables(cc, sk, msg);
}

TEST(UnitTestFHEWNativeSize, NativeSizePathGINX) {
    UnitTestNativeSizePath(TOY, GINX, "UnitTestFHEWNativeSize.NativeSizePathGINX:");
}
TEST(UnitTestFHEWNativeSize, NativeSizePathAP) {
    UnitTestNativeSizePath(TOY, AP, "UnitTestFHEWNativeSize.NativeSizePathAP:");
}
TEST(UnitTestFHEWNativeSize, NativeSizePathLMKCDEY) {
    UnitTestNativeSizePath(TOY, LMKCDEY, "UnitTestFHEWNativeSize.NativeSizePathLMKCDEY:");
}

TEST(UnitTestFHEWNativeSize, BitIdenticalGINX) {
    UnitTestInternal32BitIdentical(TOY, GINX, "UnitTestFHEWNativeSize.BitIdenticalGINX:");
}
TEST(UnitTestFHEWNativeSize, BitIdenticalAP) {
    UnitTestInternal32BitIdentical(TOY, AP, "UnitTestFHEWNativeSize.BitIdenticalAP:");
}
TEST(UnitTestFHEWNativeSize, BitIdenticalLMKCDEY) {
    UnitTestInternal32BitIdentical(TOY, LMKCDEY, "UnitTestFHEWNativeSize.BitIdenticalLMKCDEY:");
}

TEST(UnitTestFHEWNativeSize, Internal32KeyGenGINX) {
    UnitTestInternal32KeyGen(TOY, GINX, "UnitTestFHEWNativeSize.Internal32KeyGenGINX:");
}
TEST(UnitTestFHEWNativeSize, Internal32KeyGenLMKCDEY) {
    UnitTestInternal32KeyGen(TOY, LMKCDEY, "UnitTestFHEWNativeSize.Internal32KeyGenLMKCDEY:");
}

// Qualification is per key. Every predefined set now fits both keys, so the mixed case is
// built explicitly: a 37-bit modulus is too wide for a 32-bit refresh key while its
// key-switching modulus still fits, so the context ends up mixed and must still evaluate.
TEST(UnitTestFHEWNativeSize, PartialQualification) {
    const std::string msg("UnitTestFHEWNativeSize.PartialQualification:");
    BinFHEContext cc;
    cc.GenerateBinFHEContext(
            BinFHEContextParams{37, 4096, 821, 2048, 32768, 32, 8192, 64, 10, UNIFORM_TERNARY, 3.19, {}}, GINX);
    auto sk = cc.KeyGen();
    cc.BTKeyGen(sk, SYM_ENCRYPT, /*internal32=*/true);
    EXPECT_FALSE(cc.HasInternal32RefreshKey()) << msg << " a 37-bit modulus must not yield a 32-bit refresh key";
    EXPECT_TRUE(cc.HasInternal32SwitchKey()) << msg << " the key-switching modulus fits and should convert";

    LWEPlaintext result;
    cc.Decrypt(sk, cc.EvalBinGate(AND, cc.Encrypt(sk, 1), cc.Encrypt(sk, 1)), &result);
    EXPECT_EQ(1, static_cast<int>(result)) << msg << " AND(1,1) on the mixed path";
}

// Loading a 64-bit key with internal32 requested must narrow it and keep evaluating correctly.
TEST(UnitTestFHEWNativeSize, KeyLoadNarrows) {
    const std::string msg("UnitTestFHEWNativeSize.KeyLoadNarrows:");
    BinFHEContext src;
    src.GenerateBinFHEContext(TOY, GINX);
    auto sk = src.KeyGen();
    src.BTKeyGen(sk, SYM_ENCRYPT, /*internal32=*/false);

    BinFHEContext dst;
    dst.GenerateBinFHEContext(TOY, GINX);
    dst.BTKeyLoad(src.GetBTKey(), /*internal32=*/true);
    EXPECT_TRUE(dst.HasInternal32RefreshKey()) << msg << " loaded refresh key did not narrow";
    EXPECT_TRUE(dst.HasInternal32SwitchKey()) << msg << " loaded switching key did not narrow";
    ExpectTruthTables(dst, sk, msg);
}

// A 32-bit key serializes at its own width, and the archive records which width that was, so it
// reloads narrow by default and widens only when the caller asks for the native form.
TEST(UnitTestFHEWNativeSize, NarrowKeysSerializeNarrow) {
    const std::string msg("UnitTestFHEWNativeSize.NarrowKeysSerializeNarrow:");
    BinFHEContext cc;
    cc.GenerateBinFHEContext(TOY, GINX);
    auto sk = cc.KeyGen();
    cc.BTKeyGen(sk, SYM_ENCRYPT, /*internal32=*/true);
    ASSERT_TRUE(cc.HasInternal32RefreshKey()) << msg << " expected a 32-bit refresh key to start from";
    ASSERT_EQ(nullptr, cc.GetRefreshKey()) << msg << " the 64-bit handle must be empty while the 32-bit one is held";

    std::stringstream s;
    Serial::Serialize(cc.GetBTKey(), s, SerType::BINARY);
    EXPECT_TRUE(cc.HasInternal32RefreshKey()) << msg << " the context lost its 32-bit refresh key";
    EXPECT_TRUE(cc.HasInternal32SwitchKey()) << msg << " the context lost its 32-bit switching key";

    RingGSWBTKey key;
    Serial::Deserialize(key, s, SerType::BINARY);
    ASSERT_NE(nullptr, key.BSkey32) << msg << " the archive should carry the 32-bit refresh key";
    ASSERT_NE(nullptr, key.KSkey32) << msg << " the archive should carry the 32-bit switching key";
    EXPECT_EQ(nullptr, key.BSkey) << msg << " no 64-bit refresh key should have been written";
    EXPECT_EQ(*key.BSkey32, *cc.GetBTKey().BSkey32) << msg << " refresh key differs after the round trip";
    EXPECT_EQ(*key.KSkey32, *cc.GetBTKey().KSkey32) << msg << " switching key differs after the round trip";

    BinFHEContext narrow;
    narrow.GenerateBinFHEContext(TOY, GINX);
    narrow.BTKeyLoad(key, /*internal32=*/true);
    EXPECT_TRUE(narrow.HasInternal32RefreshKey()) << msg << " the narrow archive should load narrow";
    ExpectTruthTables(narrow, sk, msg);

    BinFHEContext wide;
    wide.GenerateBinFHEContext(TOY, GINX);
    wide.BTKeyLoad(key, /*internal32=*/false);
    EXPECT_FALSE(wide.HasInternal32RefreshKey()) << msg << " asking for the native width should widen";
    ExpectTruthTables(wide, sk, msg);
}

// The switching key holds rows for digit values 1..baseKS-1 only, and its top digit position only
// for the values a coefficient below qKS can reach, in both key widths; the key switch still decrypts.
TEST(UnitTestFHEWNativeSize, SwitchingKeyTopPositionCompact) {
    const std::string msg("UnitTestFHEWNativeSize.SwitchingKeyTopPositionCompact:");
    BinFHEContext cc;
    // explicit parameters: the top digit position must be only partly filled
    cc.GenerateBinFHEContext(
            BinFHEContextParams{27, 2048, 554, 2048, 32768, 256, 128, 64, 10, UNIFORM_TERNARY, 3.19, {}}, GINX);
    auto&& lwe = cc.GetParams()->GetLWEParams();
    const uint32_t d = lwe->GetDigitCountKS();
    const uint32_t baseKS = lwe->GetBaseKS();
    const uint32_t top = lwe->GetDigitExtentKS(d - 1);
    ASSERT_EQ(2u, d) << msg;
    EXPECT_EQ(baseKS, lwe->GetDigitExtentKS(0)) << msg;
    EXPECT_EQ(128u, top) << msg << " qKS = 2^15 in base 256 reaches 128 values at the top position";

    auto sk = cc.KeyGen();
    auto skN = cc.KeyGenN();
    auto ksk = cc.KeySwitchGen(sk, skN);
    const auto& A = ksk->GetElementsA();
    ASSERT_EQ(lwe->GetN(), A.size()) << msg;
    ASSERT_EQ(baseKS - 1, A[0].size()) << msg << " no row for digit value 0";
    EXPECT_EQ(d, A[0][top - 2].size()) << msg;
    EXPECT_EQ(d - 1, A[0][top - 1].size()) << msg << " rows above the top extent must not be stored";

    auto ct = cc.Encrypt(skN, 1, LARGE_DIM, 4, lwe->GetQ());
    LWEPlaintext result;
    cc.Decrypt(sk, cc.SwitchCTtoqn(ksk, ct), &result);
    EXPECT_EQ(1, static_cast<int>(result)) << msg;

    LWESwitchingKey32Impl narrow(*lwe, *ksk);
    const uint64_t rows = static_cast<uint64_t>(lwe->GetN()) * ((d - 1) * (baseKS - 1) + (top - 1));
    EXPECT_EQ(rows * (lwe->Getn() + 1) * sizeof(uint32_t), narrow.KeyBytes()) << msg;
    EXPECT_EQ(*ksk, *narrow.Widen(*lwe)) << msg << " narrowing and widening must round-trip the compact key";
}

TEST(UnitTestFHEWNativeSize, SwitchingKey32FitsCapsModulus) {
    auto Q = LastPrime<NativeInteger>(27, 1024);
    auto fits = [&](uint64_t qKS) {
        return LWESwitchingKey32Impl::Fits(LWECryptoParams(64, 512, 512, Q, qKS, 3.19, 32));
    };
    EXPECT_TRUE(fits((1ull << 28) - 57));
    EXPECT_FALSE(fits(1ull << 28));
    EXPECT_FALSE(fits((1ull << 31) + 11));
    EXPECT_FALSE(fits((1ull << 32) - 5));
}

TEST(UnitTestFHEWNativeSize, SwitchingKey32RejectsCiphertextAboveKeySwitchingModulus) {
    const std::string msg("UnitTestFHEWNativeSize.SwitchingKey32RejectsCiphertextAboveKeySwitchingModulus:");
    BinFHEContext cc;
    cc.GenerateBinFHEContext(BinFHEContextParams{27, 1024, 64, 512, 16384, 32, 512, 23, 9, UNIFORM_TERNARY, 3.19, {}},
                             GINX);
    auto&& lwe = cc.GetParams()->GetLWEParams();
    auto sk = cc.KeyGen();
    auto skN = cc.KeyGenN();
    auto ksk = std::make_shared<LWESwitchingKey32Impl>(*lwe, *cc.KeySwitchGen(sk, skN));
    auto ctQ = cc.Encrypt(skN, 1, LARGE_DIM, 4, lwe->GetQ());
    EXPECT_THROW(cc.GetLWEScheme()->KeySwitch(lwe, ksk, ctQ), OpenFHEException) << msg;

    LWEPlaintext result;
    cc.Decrypt(sk, cc.GetLWEScheme()->SwitchCTtoqn(lwe, ksk, ctQ), &result);
    EXPECT_EQ(1, static_cast<int>(result)) << msg;
}

#endif  // NATIVEINT != 32
