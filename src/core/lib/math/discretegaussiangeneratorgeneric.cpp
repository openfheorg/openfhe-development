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
  This code provides generation of gaussian distributions of discrete values. Discrete uniform generator relies on
  the built-in C++ generator for 32-bit unsigned integers defined in <random>
 */

/**
 * WARNING FOR PARAMETER SELECTION IN GENERIC SAMPLER
 *
 * MAKE SURE THAT PRECISION - BERNOULLI FLIPS IS ALWAYS DIVISIBLE BY LOG_BASE
 * WHEN CHOOSING A STANDARD DEVIATION SIGMA_B FOR BASE SAMPLER, MAKE SURE THAT
 * SIGMA_B>=4*SQRT(2)*N WHERE N IS THE SMOOTHING PARAMETER
 * */

#include "math/discretegaussiangeneratorgeneric.h"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <memory>
#include <random>
#include <vector>

#include "utils/exception.h"
#include "utils/inttypes.h"

namespace lbcrypto {

// const double DG_ERROR = 8.27181e-25;
// const int32_t N_MAX = 16384;
// const double SIGMA = std::sqrt(std::log(2 * N_MAX / DG_ERROR) / M_PI);
// const int32_t PRECISION = 128;
// const double TAIL_CUT = std::sqrt(log(2)*2*(double)(PRECISION));
// const int32_t DDG_DEPTH = 13;
constexpr int32_t MAX_TREE_DEPTH = 64;

constexpr int32_t PRECISION = 53;
constexpr int32_t BERNOULLI_FLIPS = 23;

BaseSampler::BaseSampler(double mean, double std, BitGenerator* generator, BaseSamplerType type)
    : m_mean(mean), m_std(std), m_bg(generator), m_type(type) {
    double acc = 1e-17;
    m_fin = static_cast<int>(std::ceil(m_std * std::sqrt(-2 * std::log(acc))));
    if (mean >= 0)
        m_mean = std::floor(mean);
    else
        m_mean = std::ceil(mean);

    mean = mean - m_mean * 1.0;
    if (m_type == PEIKERT)
        Initialize(mean);
    else
        GenerateProbMatrix(m_std, mean);
}
int64_t BaseSampler::GenerateInteger() {
    if (m_type == PEIKERT)
        return GenerateIntegerPeikert();
    else
        return GenerateIntegerKnuthYao();
}
/**
 *Generates the probability matrix of given distribution, which is used in
 *Knuth-Yao method
 */
void BaseSampler::GenerateProbMatrix(double stddev, double mean) {
    /*if (DDGColumn != nullptr) {
          delete[] DDGColumn;
  }*/
    std::vector<uint64_t> probMatrix;
    m_matrixSize = 2 * m_fin + 1;
    m_hammingWeights.resize(64, 0);
    probMatrix.resize(m_matrixSize);
    std::vector<double> probs(m_matrixSize);
    double S = 0.0;
    m_std = stddev;
    double error = 1.0;
    for (int i = -1 * m_fin; i <= m_fin; i++) {
        double prob = std::pow(M_E, -std::pow((i - mean), 2) / (2. * stddev * stddev));
        S += prob;
        probs[i + m_fin] = prob;
    }
    probMatrix[m_matrixSize - 1] = error * std::pow(2, 64);
    for (int i = 0; i < m_matrixSize; i++) {
        error -= probs[i] * (1.0 / S);
        probMatrix[i] = probs[i] * (1.0 / S) * /*(1<<64)*/ std::pow(2, 64);
        for (int j = 0; j < 64; j++) {
            m_hammingWeights[j] += ((probMatrix[i] >> (63 - j)) & 1);
        }
    }
    GenerateDDGTree(probMatrix);
}

void BaseSampler::GenerateDDGTree(const std::vector<uint64_t>& probMatrix) {
    for (unsigned int i = 0; i < probMatrix.size(); i++) {
    }
    m_firstNonZero = -1;
    for (int i = 0; i < 64 && m_firstNonZero == -1; i++)
        if (m_hammingWeights[i] != 0)
            m_firstNonZero = i;
    m_endIndex = m_firstNonZero;
    int32_t iNodeCount = 1;
    for (int i = 0; i < m_firstNonZero; i++) {
        iNodeCount *= 2;
    }
    bool end = false;
    unsigned int maxNodeCount = iNodeCount;
    for (int i = m_firstNonZero; i < MAX_TREE_DEPTH && !end; i++) {
        iNodeCount *= 2;
        m_endIndex++;
        if ((uint32_t)iNodeCount >= maxNodeCount)
            maxNodeCount = iNodeCount;
        iNodeCount -= m_hammingWeights[i];
        if (iNodeCount <= 0) {
            end = true;
            if (iNodeCount < 0) {
                m_endIndex--;
            }
        }
    }

    uint64_t size = maxNodeCount; /*1 << (depth + 1)*/
    m_DDGTree.resize(size);

    for (unsigned int i = 0; i < size; i++) {
        m_DDGTree[i].resize(m_endIndex - m_firstNonZero, -2);
    }
    iNodeCount = 1;
    for (int i = 0; i < m_firstNonZero; i++) {
        iNodeCount *= 2;
    }

    for (int i = m_firstNonZero; i < m_endIndex; i++) {
        iNodeCount *= 2;
        iNodeCount -= m_hammingWeights[i];
        for (unsigned int j = 0; j < (uint32_t)iNodeCount; j++) {
            m_DDGTree[j][i - m_firstNonZero] = -1;
        }
        uint32_t eNodeCount = 0;
        for (int j = 0; j < m_matrixSize && eNodeCount != m_hammingWeights[i]; j++) {
            if ((probMatrix[j] >> (63 - i)) & 1) {
                m_DDGTree[iNodeCount + eNodeCount][i - m_firstNonZero] = j;
                eNodeCount++;
            }
        }
    }
}

int64_t BaseSampler::GenerateIntegerKnuthYao() {
    int64_t ans = -1;
    bool hit = false;

    while (!hit) {
        uint32_t nodeIndex = 0;
        // int64_t nodeCount = 1;
        bool error = false;
        for (int i = 0; i < MAX_TREE_DEPTH && !hit && !error; i++) {
            short bit = m_bg->Generate();  // NOLINT
            nodeIndex *= 2;
            // nodeCount *= 2;
            if (bit) {
                nodeIndex += 1;
            }
            if (m_firstNonZero <= i) {
                if (i <= m_endIndex) {
                    ans = m_DDGTree[nodeIndex][i - m_firstNonZero];
                }
                if (ans >= 0) {
                    if (ans != m_matrixSize - 1)
                        hit = true;
                    else
                        error = true;
                } else {
                    if (ans == -2) {
                        error = true;
                    }
                }
            }
        }
    }

    return (ans - m_fin + m_mean);
}

void BaseSampler::Initialize(double mean) {
    m_vals.clear();
    double variance = m_std * m_std;

    // this value of fin (M) corresponds to the limit for double precision
    // usually the bound of m_std * M is used, whe re M = 20 .. 40 - see DG14 for
    // details M = 20 corresponds to 1e-87
    // double mr = 20; // see DG14 for details
    // int fin = (int)ceil(m_std * mr);
    double cusum = 0.0;
    for (int x = -1 * m_fin; x <= m_fin; x++) {
        cusum = cusum + std::exp(-(x - mean) * (x - mean) / (variance * 2));
    }

    m_a = 1 / cusum;

    double temp;

    m_vals.reserve(2 * m_fin + 2);
    for (int i = -1 * m_fin; i <= m_fin; i++) {
        temp = m_a * std::exp(-(static_cast<double>((i - mean) * (i - mean) / (2 * variance))));
        m_vals.push_back(temp);
    }

    // take cumulative summation
    for (uint32_t i = 1; i < m_vals.size(); i++) {
        m_vals[i] += m_vals[i - 1];
    }
}

int64_t BaseSampler::GenerateIntegerPeikert() const {
    std::uniform_real_distribution<double> distribution(0.0, 1.0);

    int64_t val = 0;
    double seed;
    int32_t ans = 0;
    // TODO (dsuponit): this function should be reviewed as you may not hide caught exceptions
    try {
        // we need to use the binary uniform generator rathen than regular
        // continuous distribution; see DG14 for details
        seed = distribution(PseudoRandomNumberGenerator::GetPRNG());
        val = FindInVector(m_vals, seed);
        ans = val;
    } catch (std::exception& e) {
    }
    return ans - m_fin + m_mean;
}

uint32_t BaseSampler::FindInVector(const std::vector<double>& S, double search) const {
    // STL binary search implementation
    auto lower = std::lower_bound(S.begin(), S.end(), search);
    if (lower != S.end())
        return lower - S.begin();

    OPENFHE_THROW("DGG Inversion Sampling. FindInVector value not found: " + std::to_string(search));
}

DiscreteGaussianGeneratorGeneric::DiscreteGaussianGeneratorGeneric(BaseSampler** samplers, const double std,
                                                                   const int b, double N) {
    // Precomputations for sigma bar
    int x1, x2;
    m_base_samplers = samplers;
    m_log_base = b;
    double base_variance = std * std;
    // SampleI Non-base case
    m_wide_sampler = samplers[0];
    m_wide_variance = base_variance;
    for (int i = 1; i < MAX_LEVELS; ++i) {
        x1 = static_cast<int>(std::floor(std::sqrt(m_wide_variance / (2 * N * N))));
        x2 = std::max(x1 - 1, 1);
        m_combiners[i - 1] = std::make_unique<SamplerCombiner>(m_wide_sampler, m_wide_sampler, x1, x2);
        m_wide_sampler = m_combiners[i - 1].get();
        m_wide_variance = (x1 * x1 + x2 * x2) * m_wide_variance;
    }

    m_k = static_cast<int>(std::ceil(static_cast<double>(PRECISION - BERNOULLI_FLIPS) / m_log_base));
    m_mask = (1UL << m_log_base) - 1;

    // compute rr_sigma2
    m_sampler_variance = 1;
    long double t = 1.0 / (1UL << (2 * m_log_base));
    long double s = 1;
    for (int i = 1; i < m_k; ++i) {
        s *= t;
        m_sampler_variance += s;
    }
    m_sampler_variance *= base_variance;
}

DiscreteGaussianGeneratorGeneric::~DiscreteGaussianGeneratorGeneric() = default;

// SampleZ
int64_t DiscreteGaussianGeneratorGeneric::GenerateInteger(double center, double std) {
    double variance = std * std;
    // SampleI Base Case
    m_x = m_wide_sampler->GenerateInteger();

    // Center perturbation
    m_c = center + m_x * (std::sqrt((variance - m_sampler_variance) / m_wide_variance));

    m_ci = std::floor(m_c);
    m_c -= m_ci;

    return (int64_t)m_ci + flipAndRound(m_c);
}
// Part of SampleC
int64_t DiscreteGaussianGeneratorGeneric::flipAndRound(double center) {
    int64_t c = (int64_t)(center * (1ULL << PRECISION));
    int64_t base_c = (c >> BERNOULLI_FLIPS);
    short randomBit;  // NOLINT

    // Rounding the center based on the coin flip
    for (int i = BERNOULLI_FLIPS - 1; i >= 0; --i) {
        randomBit = m_base_samplers[0]->RandomBit();
        if (randomBit > extractBit(c, i))
            return SampleC((int64_t)base_c);
        if (randomBit < extractBit(c, i))
            return SampleC((int64_t)(base_c + 1));
    }
    return SampleC((int64_t)base_c + 1);
}

// SampleC defined in the UCSD paper
int64_t DiscreteGaussianGeneratorGeneric::SampleC(int64_t center) {
    int64_t c;
    c = center;
    int64_t sample;
    for (int i = 0; i < m_k; ++i) {
        sample = m_base_samplers[m_mask & c]->GenerateInteger();
        if ((m_mask & c) > 0 && c < 0)
            sample -= 1;
        for (int j = 0; j < m_log_base; ++j) {
            c /= 2;
        }
        c += sample;
    }
    return c;
}

}  // namespace lbcrypto
