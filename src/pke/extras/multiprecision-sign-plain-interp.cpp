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
  Multi-precision sign (AKP25, Algorithms 2 and 3) with plain (Lagrange, degree p/2) trigonometric
  interpolation of the digit LUT in the floor steps, compared to first-order trigonometric Hermite
  interpolation (degree p-1). Findings: multiprecision-sign-plain-interp.md in this directory.

  usage: multiprecision-sign-plain-interp logP logp logQ logq scaleTHI scaleStepTHI mode numSlots ringDim seed
                                          [QinitBits] [noiseAmp]
    mode 0: Hermite floor LUTs and Hermite step LUT (current approach)
    mode 1: plain floor LUTs, Hermite step LUT
    mode 2: plain floor LUTs and plain step LUT
    QinitBits: initial RLWE modulus bits (0 = default: 80 if logQ > 58, else 60)
    noiseAmp: uniform noise in [-noiseAmp, noiseAmp] plaintext units injected into the input

  examples: 32-bit sign, 8-bit digits:  32 8 71 47 256 32 <mode> 65536 65536 7
            12-bit sign, 4-bit digits:  12 4 48 40 32 8 <mode> 65536 65536 7
*/

#include <algorithm>
#include <chrono>
#include <cmath>
#include <complex>
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <iostream>
#include <memory>
#include <random>
#include <vector>

#include "math/hermite.h"
#include "openfhe.h"
#include "schemelet/rlwe-mp.h"

using namespace lbcrypto;

// Plain trigonometric interpolation of func on Z_p, as coefficients c_k (k = 0..p/2) such that
// func(x) = 2 Re(sum_k c_k z^k), z = exp(2 pi i x / p), divided by scale (same convention as GetHermiteTrigCoefficients)
static std::vector<std::complex<double>> PlainTrigCoefficients(std::function<int64_t(int64_t)> func, uint32_t p,
                                                               double scale) {
    std::vector<std::complex<double>> G(p);
    for (uint32_t k = 0; k < p; ++k)
        for (uint32_t j = 0; j < p; ++j)
            G[k] += static_cast<double>(func(j)) * std::polar(1.0, -2. * M_PI * double(k) * j / p);
    std::vector<std::complex<double>> c(p / 2 + 1);
    const double norm = double(p) * scale;
    c[0] = G[0] / (2. * norm);
    for (uint32_t k = 1; k < p / 2; ++k)
        c[k] = G[k] / norm;
    c[p / 2] = G[p / 2] / (2. * norm);
    return c;
}

// raw phase in plaintext units (resolution 2^-F), centered relative to exact (mod P)
static std::vector<double> PhaseError(const std::vector<Poly>& ct, const BigInteger& Q, const BigInteger& P,
                                      const PrivateKey<DCRTPoly>& sk,
                                      const std::shared_ptr<ILDCRTParams<DCRTPoly::Integer>>& ep, uint32_t slotsCKKS,
                                      uint32_t numSlots, const std::vector<int64_t>& exact, uint32_t F) {
    BigInteger Pf = P << F;
    auto raw = SchemeletRLWEMP::DecryptCoeff(ct, Q, Pf, sk, ep, slotsCKKS, numSlots);
    const double Pd = P.ConvertToDouble();
    std::vector<double> err(numSlots);
    for (uint32_t i = 0; i < numSlots; ++i) {
        double v = std::ldexp(double(raw[i]), -int(F)) - double(exact[i]);
        v = std::remainder(v, Pd);
        err[i] = v;
    }
    return err;
}

static double MaxAbs(const std::vector<double>& v) {
    double m = 0;
    for (auto x : v)
        m = std::max(m, std::fabs(x));
    return m;
}

int main(int argc, char** argv) {
    if (argc < 11) {
        std::cerr
                << "usage: logP logp logQ logq scaleTHI scaleStepTHI mode(0/1/2) numSlots ringDim seed [QinitBits] [noiseAmp]\n";
        return 1;
    }
    uint32_t logP = atoi(argv[1]), logp = atoi(argv[2]), logQ = atoi(argv[3]), logq = atoi(argv[4]);
    uint64_t scaleTHI = atoll(argv[5]), scaleStepTHI = atoll(argv[6]);
    int modeArg = atoi(argv[7]);
    bool plain = modeArg >= 1;
    bool plainStep = modeArg >= 2;
    uint32_t numSlots = atoi(argv[8]), ringDim = atoi(argv[9]);
    uint32_t seed = atoi(argv[10]);
    uint32_t qinitBits = (argc > 11 && atoi(argv[11]) > 0) ? atoi(argv[11]) : (logQ > 58 ? 80 : 60);
    double noiseAmp = (argc > 12) ? atof(argv[12]) : 0.0;  // injected input noise, plaintext units, uniform +-amp
    const uint32_t kInj = 16;

    BigInteger PInput = BigInteger(1) << logP, PDigit = BigInteger(1) << logp, Q = BigInteger(1) << logQ,
               Bigq = BigInteger(1) << logq, QBFVInit = BigInteger(1) << qinitBits;
    const BigInteger POrig = PInput;

    bool flagSP = (numSlots <= ringDim / 2);
    auto numSlotsCKKS = flagSP ? numSlots : numSlots / 2;

    const int64_t a = PInput.ConvertToInt<int64_t>(), b = PDigit.ConvertToInt<int64_t>();
    auto funcMod = [b](int64_t x) -> int64_t {
        return x % b;
    };
    auto funcStep = [a, b](int64_t x) -> int64_t {
        return (x % a) >= (b / 2);
    };

    std::mt19937_64 rng(seed);
    std::uniform_int_distribution<int64_t> dist(0, a - 1);
    std::vector<int64_t> x(numSlots);
    for (auto& v : x)
        v = dist(rng);
    // edge cases around the threshold and the wrap-around
    std::vector<int64_t> edges = {a / 2 - 1, a / 2, a / 2 + 1, 0, 1, a - 1, a - 2, b - 1, b, a / 2 - b, a / 2 + b - 1};
    for (size_t i = 0; i < edges.size() && i < numSlots; ++i)
        x[i] = edges[i];

    auto coeffMod =
            plain ? PlainTrigCoefficients(funcMod, b, scaleTHI) : GetHermiteTrigCoefficients(funcMod, b, 1, scaleTHI);
    auto coeffStep = plainStep ? PlainTrigCoefficients(funcStep, b, scaleStepTHI) :
                                 GetHermiteTrigCoefficients(funcStep, b, 1, scaleStepTHI);
    while (coeffStep.size() > 1 && std::abs(coeffStep.back()) < 1e-12)
        coeffStep.pop_back();

    uint32_t dMod = GetMultiplicativeDepthByCoeffVector(coeffMod, true);
    uint32_t dStep = GetMultiplicativeDepthByCoeffVector(coeffStep, true);
    const auto& deeper = (dMod >= dStep) ? coeffMod : coeffStep;
    uint32_t dropMod = std::max(dMod, dStep) - dMod, dropStep = std::max(dMod, dStep) - dStep;

    uint32_t dcrtBits = logq;
    SecretKeyDist skd = HYBRID_TERNARY;
    std::vector<uint32_t> lvlb = {3, 3};
    CCParams<CryptoContextCKKSRNS> parameters;
    parameters.SetSecretKeyDist(skd);
    parameters.SetSecurityLevel(HEStd_NotSet);
    parameters.SetScalingModSize(dcrtBits);
    parameters.SetScalingTechnique(FIXEDMANUAL);
    parameters.SetFirstModSize(dcrtBits);
    parameters.SetNumLargeDigits(3);
    parameters.SetBatchSize(numSlotsCKKS);
    parameters.SetRingDim(ringDim);
    uint32_t depth = FHECKKSRNS::GetFBTDepth(lvlb, deeper, PDigit, 1, skd);
    parameters.SetMultiplicativeDepth(depth);

    auto cc = GenCryptoContext(parameters);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);
    cc->Enable(ADVANCEDSHE);
    cc->Enable(FHE);
    auto keyPair = cc->KeyGen();
    cc->EvalMultKeyGen(keyPair.secretKey);
    cc->EvalFBTSetup(deeper, numSlotsCKKS, PDigit, PInput, Bigq, keyPair.publicKey, {0, 0}, lvlb, 0, 0, 1, numSlots);
    cc->EvalBootstrapKeyGen(keyPair.secretKey, numSlotsCKKS);

    std::cout << "mode="
              << (plainStep ? "plain+plainstep" :
                  plain     ? "plain" :
                              "hermite")
              << " logP=" << logP << " logp=" << logp << " N=" << ringDim << " slots=" << numSlots << " depth=" << depth
              << " degMod=" << coeffMod.size() - 1 << " degStep=" << coeffStep.size() - 1 << " dMod=" << dMod
              << " dStep=" << dStep << " dropMod=" << dropMod << " dropStep=" << dropStep << std::endl;

    auto ep = SchemeletRLWEMP::GetElementParams(keyPair.secretKey, depth);
    std::vector<Poly> ct;
    if (noiseAmp > 0) {
        std::uniform_real_distribution<double> nd(-noiseAmp, noiseAmp);
        std::vector<int64_t> xs(numSlots);
        for (uint32_t i = 0; i < numSlots; ++i)
            xs[i] = (x[i] << kInj) + std::llround(std::ldexp(nd(rng), kInj));
        ct = SchemeletRLWEMP::EncryptCoeff(xs, QBFVInit, PInput << kInj, keyPair.secretKey, ep);
    } else {
        ct = SchemeletRLWEMP::EncryptCoeff(x, QBFVInit, PInput, keyPair.secretKey, ep);
    }
    SchemeletRLWEMP::ModSwitch(ct, Q, QBFVInit);

    std::vector<int64_t> cur = x;  // exact plaintext at the current level
    const uint32_t F = 26;
    double totalTime = 0, modTime = 0;
    uint32_t QBits = logQ;
    uint32_t iter = 0;
    bool fail = false;
    while (true) {
        bool last = (QBits <= dcrtBits);
        auto err = PhaseError(ct, Q, PInput, keyPair.secretKey, ep, numSlotsCKKS, numSlots, cur, F);
        double einMax = MaxAbs(err);

        auto digitCt = ct;
        digitCt[0].SwitchModulus(Bigq, 1, 0, 0);
        digitCt[1].SwitchModulus(Bigq, 1, 0, 0);
        auto ctxt = SchemeletRLWEMP::ConvertRLWEToCKKS(*cc, digitCt, keyPair.publicKey, Bigq, numSlotsCKKS, depth);
        // post-scaling: the output is encoded for POutput = original P; each floor step divides P by p
        uint64_t post = (last ? scaleStepTHI : scaleTHI) * (uint64_t(1) << (logp * iter));
        auto t0 = std::chrono::steady_clock::now();
        auto out = cc->EvalFBT(ctxt, last ? coeffStep : coeffMod, logp, ep->GetModulus(), post,
                               last ? dropStep : dropMod, 1);
        double dt = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
        totalTime += dt;
        if (!last)
            modTime += dt;
        auto polys = SchemeletRLWEMP::ConvertCKKSToRLWE(out, Q);

        // exact LUT output, and its error in plaintext units
        std::vector<int64_t> lut(numSlots);
        const int64_t Pc = PInput.ConvertToInt<int64_t>();
        for (uint32_t i = 0; i < numSlots; ++i)
            lut[i] = last ? (cur[i] >= Pc / 2 ? 1 : 0) : (cur[i] % b);
        auto lerr = PhaseError(polys, Q, PInput, keyPair.secretKey, ep, numSlotsCKKS, numSlots, lut, F);
        double eoutMax = MaxAbs(lerr);

        std::cout << "  iter " << iter << (last ? " [step] " : " [floor]") << " P=2^" << PInput.GetMSB() - 1 << " Q=2^"
                  << QBits << " |e_in|max=2^" << std::log2(einMax + 1e-300) << " |e_LUT|max=2^"
                  << std::log2(eoutMax + 1e-300) << " time=" << dt << "s" << std::endl;
        if (last) {
            // final check against sign of the original input
            uint64_t wrong = 0;
            for (uint32_t i = 0; i < numSlots; ++i) {
                int64_t want = x[i] >= POrig.ConvertToInt<int64_t>() / 2;
                if (lut[i] != want)
                    fail = true;  // plaintext recursion broken (should not happen)
                double v = lerr[i];
                if (std::fabs(v) >= 0.5)
                    ++wrong;
            }
            std::cout << "RESULT mode="
                      << (plainStep ? "plain+plainstep" :
                          plain     ? "plain" :
                                      "hermite")
                      << " wrong=" << wrong << "/" << numSlots << " finalErr=2^" << std::log2(eoutMax + 1e-300)
                      << " total=" << totalTime << "s floorSteps=" << modTime << "s"
                      << (fail ? " PLAINTEXT-RECURSION-MISMATCH" : "") << std::endl;
            break;
        }
        ct[0] = ct[0] - polys[0];
        ct[1] = ct[1] - polys[1];
        BigInteger QNew = Q >> logp;
        ct[0] = ct[0].MultiplyAndRound(QNew, Q);
        ct[0].SwitchModulus(QNew, 1, 0, 0);
        ct[1] = ct[1].MultiplyAndRound(QNew, Q);
        ct[1].SwitchModulus(QNew, 1, 0, 0);
        Q = QNew;
        PInput >>= logp;
        QBits -= logp;
        for (auto& v : cur)
            v = v / b;  // floor
        ++iter;
    }
    return 0;
}
