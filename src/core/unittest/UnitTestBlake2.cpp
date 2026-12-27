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
  This code tests the BLAKE2Xb implementations behind the default PRNG engine
 */

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <string>
#include <vector>

#include "gtest/gtest.h"
#include "utils/prng/blake2.h"
#include "utils/prng/blake2engine.h"
#include "utils/prng/blake2xb-simd.h"

using default_prng::Blake2Engine;
using default_prng::Blake2xbImpl;
using default_prng::Blake2xbKey;
using default_prng::Blake2xbKeySetup;
using default_prng::Blake2xbPreferred;
using default_prng::Blake2xbSimd;
using default_prng::Blake2xbSupported;

namespace {

struct KnownAnswer {
    size_t outlen;
    const char* out;
};

// keyed blake2xb entries of testvectors/blake2-kat.json in the BLAKE2 reference package:
// the key is the bytes 00..3f and the input the bytes 00..ff
const KnownAnswer KNOWN_ANSWERS[] = {
        {1, "64"},
        {64,
         "4324561d76c370ef35ac36a4adf8f3773a50d86504bd284f71f7ce9e2bc4c1f1d34a7fb2d67561d101955d448b67577e"
         "b30dfee96a95c7f921ef53e20be8bc44"},
        {200,
         "8ca704fe7208fe5f9c23110c0b3b4eee0ef632cae82bda68d8db2436ad409aa05cf159223586e1e6d8bdae9f316ea786"
         "809fbe7fe81ec61c61552d3a83cd6beaf652d1263862664df6aae321d0323440430f400f291c3efbe5d5c690b0cc6b0b"
         "f871b3933befb40bc870e2ee1ebb68025a2dcc11b68daadef6be29b5f21e440374301bde1e80dcfade4c9d681480e65e"
         "c494a6af48df232c3d51447b9d06be714949249c44c43cf73ed13ef0d533e770284e51369d94ae241a5fb2f163893071"
         "b2b4c118aeaf9eae"},
        {256,
         "1e9b2c454e9de3a2d723d850331037dbf54133dbe27488ff757dd255833a27d8eb8a128ad12d0978b6884e25737086a7"
         "04fb289aaaccf930d5b582ab4df1f55f0c429b6875edec3fe45464fa74164be056a55e243c4222c586bec5b18f39036a"
         "a903d98180f24f83d09a454dfa1e03a60e6a3ba4613e99c35f874d790174ee48a557f4f021ade4d1b278d7997ef09456"
         "9b37b3db0505951e9ee8400adaea275c6db51b325ee730c69df97745b556ae41cd98741e28aa3a49544541eeb3da1b1e"
         "8fa4e8e9100d66dd0c7f5e2c271b1ecc077de79c462b9fe4c273543ecd82a5bea63c5acc01eca5fb780c7d7c8c9fe208"
         "ae8bd50cad1769693d92c6c8649d20d8"},
};

std::string ToHex(const std::vector<uint8_t>& bytes) {
    static const char digits[] = "0123456789abcdef";
    std::string hex;
    hex.reserve(2 * bytes.size());
    for (uint8_t b : bytes) {
        hex.push_back(digits[b >> 4]);
        hex.push_back(digits[b & 15]);
    }
    return hex;
}

std::vector<uint8_t> Sequence(size_t len) {
    std::vector<uint8_t> bytes(len);
    for (size_t i = 0; i < len; ++i)
        bytes[i] = static_cast<uint8_t>(i);
    return bytes;
}

struct Implementation {
    Blake2xbImpl impl;
    const char* name;
};

const Implementation IMPLEMENTATIONS[] = {
        {Blake2xbImpl::REFERENCE, "REFERENCE"},
        {Blake2xbImpl::AVX2, "AVX2"},
        {Blake2xbImpl::AVX512, "AVX512"},
};

}  // namespace

TEST(UTBlake2, blake2xb_known_answers) {
    const auto key = Sequence(BLAKE2B_KEYBYTES);
    const auto in = Sequence(256);
    for (const auto& kat : KNOWN_ANSWERS) {
        std::vector<uint8_t> out(kat.outlen);
        ASSERT_EQ(blake2xb(out.data(), out.size(), in.data(), in.size(), key.data(), key.size()), 0);
        EXPECT_EQ(ToHex(out), kat.out) << "blake2xb, outlen " << kat.outlen;
        Blake2xbKey prepared{};
        ASSERT_EQ(Blake2xbKeySetup(prepared, kat.outlen, key.data(), key.size()), 0);
        for (const auto& [impl, name] : IMPLEMENTATIONS) {
            if (!Blake2xbSupported(impl))
                continue;
            std::fill(out.begin(), out.end(), 0);
            ASSERT_EQ(Blake2xbSimd(impl, out.data(), out.size(), in.data(), in.size(), prepared), 0);
            EXPECT_EQ(ToHex(out), kat.out) << name << ", outlen " << kat.outlen;
        }
    }
}

TEST(UTBlake2, implementations_match_reference) {
    constexpr size_t GUARD{64};
    constexpr size_t MAX_OUTLEN{1100};
    constexpr uint8_t FILL{0xa5};
    const auto key = Sequence(BLAKE2B_KEYBYTES);
    const auto in = Sequence(300);
    const size_t inlens[]{1, 8, 127, 128, 129, 257, 300};
    const size_t keylens[]{1, 32, BLAKE2B_KEYBYTES - 1, BLAKE2B_KEYBYTES};

    std::vector<uint8_t> ref(MAX_OUTLEN + GUARD);
    std::vector<uint8_t> out(MAX_OUTLEN + GUARD);
    for (size_t outlen = 1; outlen <= MAX_OUTLEN; ++outlen) {
        const size_t inlen{inlens[outlen % std::size(inlens)]};
        const size_t keylen{keylens[(outlen / std::size(inlens)) % std::size(keylens)]};
        std::fill(ref.begin(), ref.end(), FILL);
        ASSERT_EQ(blake2xb(ref.data(), outlen, in.data(), inlen, key.data(), keylen), 0);
        Blake2xbKey prepared{};
        ASSERT_EQ(Blake2xbKeySetup(prepared, outlen, key.data(), keylen), 0);
        for (const auto& [impl, name] : IMPLEMENTATIONS) {
            if (!Blake2xbSupported(impl))
                continue;
            std::fill(out.begin(), out.end(), FILL);
            ASSERT_EQ(Blake2xbSimd(impl, out.data(), outlen, in.data(), inlen, prepared), 0);
            // the bytes past outlen are compared as well: they have to keep the fill value
            ASSERT_EQ(ref, out) << name << ", outlen " << outlen << ", inlen " << inlen << ", keylen " << keylen;
        }
        std::fill(out.begin(), out.end(), FILL);
        ASSERT_EQ(Blake2xbSimd(out.data(), outlen, in.data(), inlen, prepared), 0);
        ASSERT_EQ(ref, out) << "preferred, outlen " << outlen << ", inlen " << inlen << ", keylen " << keylen;
    }
}

TEST(UTBlake2, invalid_arguments_are_rejected) {
    uint8_t out[BLAKE2B_OUTBYTES];
    const auto key = Sequence(BLAKE2B_KEYBYTES + 1);
    const auto in = Sequence(8);

    Blake2xbKey prepared{};
    EXPECT_EQ(Blake2xbKeySetup(prepared, 0, key.data(), BLAKE2B_KEYBYTES), -1);
    EXPECT_EQ(Blake2xbKeySetup(prepared, sizeof(out), nullptr, BLAKE2B_KEYBYTES), -1);
    EXPECT_EQ(Blake2xbKeySetup(prepared, sizeof(out), key.data(), 0), -1);
    EXPECT_EQ(Blake2xbKeySetup(prepared, sizeof(out), key.data(), BLAKE2B_KEYBYTES + 1), -1);

    ASSERT_EQ(Blake2xbKeySetup(prepared, sizeof(out), key.data(), BLAKE2B_KEYBYTES), 0);
    struct Arguments {
        void* out;
        size_t outlen;
        const void* in;
        size_t inlen;
    };
    const Arguments invalid[] = {
            {nullptr, sizeof(out), in.data(), in.size()},
            {out, 0, in.data(), in.size()},
            {out, sizeof(out), nullptr, in.size()},
            {out, sizeof(out), in.data(), 0},
    };
    for (const auto& a : invalid) {
        for (const auto& [impl, name] : IMPLEMENTATIONS)
            EXPECT_EQ(Blake2xbSimd(impl, a.out, a.outlen, a.in, a.inlen, prepared), -1) << name;
    }
}

TEST(UTBlake2, unsupported_implementation_is_rejected) {
    uint8_t out[BLAKE2B_OUTBYTES];
    const auto key = Sequence(BLAKE2B_KEYBYTES);
    const auto in = Sequence(8);
    Blake2xbKey prepared{};
    ASSERT_EQ(Blake2xbKeySetup(prepared, sizeof(out), key.data(), key.size()), 0);
    EXPECT_TRUE(Blake2xbSupported(Blake2xbImpl::REFERENCE));
    EXPECT_TRUE(Blake2xbSupported(Blake2xbPreferred()));
    for (const auto& [impl, name] : IMPLEMENTATIONS) {
        const int expected{Blake2xbSupported(impl) ? 0 : -1};
        EXPECT_EQ(Blake2xbSimd(impl, out, sizeof(out), in.data(), in.size(), prepared), expected) << name;
    }
}

TEST(UTBlake2, engine_stream_is_blake2xb_of_counter) {
    constexpr uint64_t FIRST_COUNTER{5};
    constexpr size_t BLOCKS{3};
    Blake2Engine::blake2_seed_array_t seed{};
    for (size_t i = 0; i < seed.size(); ++i)
        seed[i] = static_cast<uint32_t>(0x9e3779b9U * (i + 1));

    Blake2Engine engine(seed, FIRST_COUNTER);
    for (size_t block = 0; block < BLOCKS; ++block) {
        const uint64_t counter{FIRST_COUNTER + block};
        Blake2Engine::blake2_buff_array_t expected;
        ASSERT_EQ(blake2xb(expected.data(), sizeof(expected), &counter, sizeof(counter), seed.data(), sizeof(seed)), 0);
        for (size_t i = 0; i < expected.size(); ++i)
            ASSERT_EQ(engine(), expected[i]) << "block " << block << ", sample " << i;
    }
}
