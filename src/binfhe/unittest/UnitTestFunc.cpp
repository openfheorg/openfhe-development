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

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <string>

#include "binfhecontext.h"
#include "gtest/gtest.h"

using namespace lbcrypto;

// ---------------  TESTING METHODS OF FHEW ---------------

// Checks the arbitrary function evaluation
#if NATIVEINT != 32
TEST(UnitTestFHEWGINX, EvalArbFunc) {
    auto cc = BinFHEContext();
    cc.GenerateBinFHEContext(TOY, true, 12);
    auto sk = cc.KeyGen();
    cc.BTKeyGen(sk);
    uint32_t p = cc.GetMaxPlaintextSpace().ConvertToInt();
    auto fp = [](NativeInteger m, NativeInteger p1) -> NativeInteger {
        if (m < p1)
            return (m * m * m) % p1;
        else
            return ((m - p1 / 2) * (m - p1 / 2) * (m - p1 / 2)) % p1;
    };
    auto lut = cc.GenerateLUTviaFunction(fp, p);

    for (uint32_t i = 0; i < p; ++i) {
        auto ct1 = cc.Encrypt(sk, i, LARGE_DIM, p);

        auto ct_cube = cc.EvalFunc(ct1, lut);

        LWEPlaintext result;

        cc.Decrypt(sk, ct_cube, &result, p);
        // std::cerr << ", i: " << i << ", f=" << fp(i, p).ConvertToInt() << ", r=" << result << std::endl;
        std::string failed = "Arbitrary Function Evaluation failed";
        EXPECT_EQ(LWEPlaintext(fp(i, p).ConvertToInt()), result) << failed;
    }
}

// Checks the rounding down evaluation
TEST(UnitTestFHEWGINX, EvalFloorFunc) {
    auto cc = BinFHEContext();
    cc.GenerateBinFHEContext(TOY, false, 12);

    auto sk = cc.KeyGen();

    cc.BTKeyGen(sk);

    int p = cc.GetMaxPlaintextSpace().ConvertToInt();  // Obtain the maximum plaintext space

    for (int i = p / 2 - 3; i < p / 2 + 5; ++i) {
        auto ct1 = cc.Encrypt(sk, i, LARGE_DIM, p);

        // round by one bit.
        auto ctRounded = cc.EvalFloor(ct1, 1);

        LWEPlaintext result;

        cc.Decrypt(sk, ctRounded, &result, p / 2);
        //  std::cerr << "i: " << i << ", f=" << (i / 2) << ", r=" << result << std::endl;
        std::string failed = "Floor Function Evalution failed";
        EXPECT_EQ(LWEPlaintext(i / 2), result) << failed;
    }
}

// Checks the sign evaluation
TEST(UnitTestFHEWGINX, EvalSignFuncTime) {
    auto cc = BinFHEContext();
    cc.GenerateBinFHEContext(TOY, false, 29, 0, GINX, true);

    uint32_t Q = 1 << 29;
    int q = 4096;
    int factor = 1 << int(29 - std::log2(q));
    int p = cc.GetMaxPlaintextSpace().ConvertToInt();
    auto sk = cc.KeyGen();
    cc.BTKeyGen(sk);

    std::string failed = "Large Precision Sign Evalution failed";

    for (int i = 0; i < 8; ++i) {
        auto ct1 = cc.Encrypt(sk, p * factor / 2 + i - 3, LARGE_DIM, p * factor, Q);
        ct1 = cc.EvalSign(ct1);
        LWEPlaintext result;
        cc.Decrypt(sk, ct1, &result, 2);
        // std::cerr << "i: " << i << ", f=" << (i >= 3) << ", r=" << result << std::endl;
        EXPECT_EQ(LWEPlaintext(i >= 3), result) << failed;
    }
}

// Checks the sign evaluation
TEST(UnitTestFHEWGINX, EvalSignFuncSpace) {
    auto cc = BinFHEContext();
    cc.GenerateBinFHEContext(TOY, false, 29, 0, GINX, false);

    uint32_t Q = 1 << 29;
    int q = 4096;
    int factor = 1 << int(29 - std::log2(q));
    int p = cc.GetMaxPlaintextSpace().ConvertToInt();
    auto sk = cc.KeyGen();
    cc.BTKeyGen(sk);

    std::string failed = "Large Precision Sign Evalution failed";

    for (int i = 0; i < 8; ++i) {
        auto ct1 = cc.Encrypt(sk, p * factor / 2 + i - 3, LARGE_DIM, p * factor, Q);
        ct1 = cc.EvalSign(ct1);
        LWEPlaintext result;
        cc.Decrypt(sk, ct1, &result, 2);
        EXPECT_EQ(LWEPlaintext(i >= 3), result) << failed;
    }
}

// Checks the digit decomposition evaluation
TEST(UnitTestFHEWGINX, EvalDigitDecompTime) {
    auto cc = BinFHEContext();
    cc.GenerateBinFHEContext(TOY, false, 29, 0, GINX, true);
    uint32_t Q = 1 << 29;

    int basic = 4096;                                        // q
    int factor = 1 << int(std::log2(Q) - std::log2(basic));  // Q/q
    uint64_t p_basic = cc.GetMaxPlaintextSpace().ConvertToInt();
    uint64_t P = p_basic * factor;
    auto st = P / 2 - 3;
    // Generate the secret key
    auto sk = cc.KeyGen();
    cc.BTKeyGen(sk);
    std::string failed = "Large Precision Ciphertext Decomposition failed";

    // digit decomposes values starting with st upto st + 7 and checks every digit of each decomposition
    for (uint64_t i = st; i < st + 8; ++i) {
        auto ct1 = cc.Encrypt(sk, i, LARGE_DIM, p_basic * factor, Q);

        auto decomp = cc.EvalDecomp(ct1);
        EXPECT_EQ(size_t(std::ceil(std::log(factor) / std::log(p_basic)) + 1), decomp.size()) << failed;

        auto p_basicdecrypt = p_basic;
        LWEPlaintext result;
        for (size_t j = 0; j < decomp.size(); ++j) {
            ct1 = decomp[j];

            if (j == decomp.size() - 1) {
                // after every evalfloor, the least significant digit is dropped so the last modulus is computed as log p = (log P) mod (log GetMaxPlaintextSpace)
                auto logp = GetMSB(P - 1) % GetMSB(p_basic - 1);
                p_basicdecrypt = 1 << logp;
            }
            cc.Decrypt(sk, ct1, &result, p_basicdecrypt);

            if (i < st + 3) {
                if (j == 0) {
                    EXPECT_EQ(LWEPlaintext(13 + i - st), result) << failed;
                } else if (j == decomp.size() - 1) {
                    EXPECT_EQ(LWEPlaintext(0), result) << failed;
                } else {
                    EXPECT_EQ(LWEPlaintext(15), result) << failed;
                }
            } else {
                if (j == 0) {
                    EXPECT_EQ(LWEPlaintext(0 + i - (st + 3)), result) << failed;
                } else if (j == decomp.size() - 1) {
                    EXPECT_EQ(LWEPlaintext(1), result) << failed;
                } else {
                    EXPECT_EQ(LWEPlaintext(0), result) << failed;
                }
            }
        }
    }
}

// Checks the sign evaluation
TEST(UnitTestFHEWGINX, EvalDigitDecompSpace) {
    auto cc = BinFHEContext();
    cc.GenerateBinFHEContext(TOY, false, 29, 0, GINX, false);
    uint32_t Q = 1 << 29;

    int basic = 4096;                                        // q
    int factor = 1 << int(std::log2(Q) - std::log2(basic));  // Q/q
    uint64_t p_basic = cc.GetMaxPlaintextSpace().ConvertToInt();
    uint64_t P = p_basic * factor;
    auto st = P / 2 - 3;
    // Generate the secret key
    auto sk = cc.KeyGen();
    cc.BTKeyGen(sk);
    std::string failed = "Large Precision Ciphertext Decomposition failed";

    for (uint64_t i = st; i < st + 8; ++i) {
        auto ct1 = cc.Encrypt(sk, i, LARGE_DIM, p_basic * factor, Q);

        auto decomp = cc.EvalDecomp(ct1);
        EXPECT_EQ(size_t(std::ceil(std::log(factor) / std::log(p_basic)) + 1), decomp.size()) << failed;

        auto p_basicdecrypt = p_basic;
        LWEPlaintext result;
        for (size_t j = 0; j < decomp.size(); ++j) {
            ct1 = decomp[j];

            if (j == decomp.size() - 1) {
                // after every evalfloor, the least significant digit is dropped so the last modulus is computed as log p = (log P) mod (log GetMaxPlaintextSpace)
                auto logp = GetMSB(P - 1) % GetMSB(p_basic - 1);
                p_basicdecrypt = 1 << logp;
            }
            cc.Decrypt(sk, ct1, &result, p_basicdecrypt);

            if (i < st + 3) {
                if (j == 0) {
                    EXPECT_EQ(LWEPlaintext(13 + i - st), result) << failed;
                } else if (j == decomp.size() - 1) {
                    EXPECT_EQ(LWEPlaintext(0), result) << failed;
                } else {
                    EXPECT_EQ(LWEPlaintext(15), result) << failed;
                }
            } else {
                if (j == 0) {
                    EXPECT_EQ(LWEPlaintext(0 + i - (st + 3)), result) << failed;
                } else if (j == decomp.size() - 1) {
                    EXPECT_EQ(LWEPlaintext(1), result) << failed;
                } else {
                    EXPECT_EQ(LWEPlaintext(0), result) << failed;
                }
            }
        }
    }
}

// Checks that the functional bootstrap scales its lookup table exactly: the residue of EvalFloor's output modulo q
// is bootstrapping noise with mean zero, where a truncated scaling factor shifts half of the outputs by about 32
TEST(UnitTestFHEWGINX, EvalFloorResidueCentered) {
    auto cc = BinFHEContext();
    cc.GenerateBinFHEContext(TOY, false, 29, 0, GINX, false);
    uint32_t Q = 1 << 29;
    int64_t q = 4096;
    uint64_t P = cc.GetMaxPlaintextSpace().ConvertToInt() * (Q / q);
    auto sk = cc.KeyGen();
    cc.BTKeyGen(sk);

    const int samples = 64;
    double sum = 0;
    for (int i = 0; i < samples; ++i) {
        auto ct1 = cc.Encrypt(sk, (P / samples) * i + i % 16, LARGE_DIM, P, Q);
        ct1 = cc.EvalFloor(ct1);
        // a plaintext modulus equal to the ciphertext modulus returns the phase
        LWEPlaintext phase;
        cc.Decrypt(sk, ct1, &phase, Q);
        int64_t e = phase % q;
        sum += (e < q / 2) ? e : e - q;
    }
    EXPECT_LT(std::abs(sum / samples), 8.0) << "Large Precision Floor Evaluation is offset";
}

// Functional bootstraps with an LWE modulus q = 8N, as in the predefined sets with q above 2N
namespace {
constexpr uint32_t kN = 1024;
constexpr uint32_t kq = 8 * kN;

BinFHEContext ContextAboveTwoN() {
    auto cc = BinFHEContext();
    cc.GenerateBinFHEContext(32, kN, kq, LastPrime<NativeInteger>(50, 2 * kN), 3.19, 32, 1 << 18, 23, UNIFORM_TERNARY,
                             GINX);
    return cc;
}
}  // namespace

TEST(UnitTestFHEWGINX, EvalSignModulusAboveTwoN) {
    auto cc = ContextAboveTwoN();
    auto sk = cc.KeyGen();
    cc.BTKeyGen(sk);
    // the modulus left after the last floor depends on the input modulus, so cover several
    for (uint32_t logQ = 14; logQ <= 22; ++logQ) {
        for (LWEPlaintext m = 0; m < 16; ++m) {
            auto ct = cc.EvalSign(cc.Encrypt(sk, m % 4, LARGE_DIM, 4, uint64_t{1} << logQ));
            LWEPlaintext result;
            cc.Decrypt(sk, ct, &result, 2);
            EXPECT_EQ(LWEPlaintext(m % 4 >= 2), result) << "logQ " << logQ << " m " << m % 4;
        }
    }
}

TEST(UnitTestFHEWGINX, EvalFloorModulusAboveTwoN) {
    auto cc = ContextAboveTwoN();
    auto sk = cc.KeyGen();
    cc.BTKeyGen(sk);
    const uint64_t Q = 1 << 20;
    const uint64_t P = Q / 256;
    for (uint32_t roundbits = 1; roundbits <= 3; ++roundbits) {
        for (uint64_t i = 0; i < 16; ++i) {
            const uint64_t m = (i * 977) % P;
            auto ct = cc.EvalFloor(cc.Encrypt(sk, m, LARGE_DIM, P, Q), roundbits);
            LWEPlaintext result;
            cc.Decrypt(sk, ct, &result, P);
            EXPECT_EQ(LWEPlaintext(m >> roundbits << roundbits), result) << "roundbits " << roundbits << " m " << m;
        }
    }
    // 2^(roundbits + 1) * beta = 4N does not fit the accumulator
    EXPECT_THROW(cc.EvalFloor(cc.Encrypt(sk, 0, LARGE_DIM, P, Q), 4), OpenFHEException);
}

TEST(UnitTestFHEWGINX, EvalDecompModulusAboveTwoN) {
    auto cc = ContextAboveTwoN();
    auto sk = cc.KeyGen();
    cc.BTKeyGen(sk);
    const uint64_t Q = 1 << 20;
    const uint64_t P = Q / 256;
    const uint64_t p = cc.GetMaxPlaintextSpace().ConvertToInt();
    for (uint64_t i = 0; i < 16; ++i) {
        const uint64_t m = (i * 977) % P;
        auto digits = cc.EvalDecomp(cc.Encrypt(sk, m, LARGE_DIM, P, Q));
        uint64_t rest = m, range = P;
        for (auto& ct : digits) {
            const uint64_t pj = std::min(p, range);
            LWEPlaintext result;
            cc.Decrypt(sk, ct, &result, pj);
            EXPECT_EQ(LWEPlaintext(rest % pj), result) << "m " << m;
            rest /= pj;
            range /= pj;
        }
        EXPECT_EQ(range, 1u);
    }
}

TEST(UnitTestFHEWGINX, EvalFuncModulusAboveTwoN) {
    auto cc = ContextAboveTwoN();
    auto sk = cc.KeyGen();
    cc.BTKeyGen(sk);
    const uint32_t p = 2 * kN / 256;
    EXPECT_EQ(NativeInteger(p), cc.GetMaxPlaintextSpace());

    auto negacyclic = [](NativeInteger m, NativeInteger p1) -> NativeInteger {
        return (m < p1 / 2) ? NativeInteger(1) : p1 - 1;
    };
    auto periodic = [](NativeInteger m, NativeInteger p1) -> NativeInteger {
        return (m * m) % (p1 / 2);
    };
    // encrypt at 8 times the precision to offset the phase by up to 3/8 of a plaintext step:
    // the error margin has to be half of a step at the modulus q, not at 2N
    for (auto f : {+negacyclic, +periodic}) {
        auto lut = cc.GenerateLUTviaFunction(f, p);
        for (uint32_t m = 0; m < p; ++m) {
            for (int32_t offset : {-3, 0, 3}) {
                auto ct = cc.EvalFunc(cc.Encrypt(sk, (8 * (m + p) + offset) % (8 * p), SMALL_DIM, 8 * p), lut);
                LWEPlaintext result;
                cc.Decrypt(sk, ct, &result, p);
                EXPECT_EQ(LWEPlaintext(f(m, p).ConvertToInt()), result) << "m " << m << " offset " << offset;
            }
        }
    }
}
#endif
