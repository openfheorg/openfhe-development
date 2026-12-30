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
  Example of a linear transform in CKKS: the product of a plaintext matrix and an encrypted vector
 */

#include <cmath>
#include <cstdint>
#include <iostream>
#include <vector>

#include "openfhe.h"

using namespace lbcrypto;

int main() {
    // the matrix has as many rows and columns as the ciphertext has slots
    const uint32_t slots = 16;

    CCParams<CryptoContextCKKSRNS> parameters;
    parameters.SetMultiplicativeDepth(2);
    parameters.SetScalingModSize(50);
    parameters.SetBatchSize(slots);

    auto cc = GenCryptoContext(parameters);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);
    cc->Enable(ADVANCEDSHE);

    auto keys = cc->KeyGen();

    // The number of baby steps: one rotation key is generated per baby step. The default 0 selects the square root
    // of the number of slots; a larger value takes more keys and fewer full rotations. The same value has to be
    // passed to EvalLinearTransformKeyGen and EvalLinearTransformPrecompute.
    const uint32_t dim1 = 0;
    cc->EvalLinearTransformKeyGen(keys.secretKey, slots, dim1);

    std::vector<std::vector<double>> matrix(slots, std::vector<double>(slots));
    std::vector<double> x(slots);
    for (uint32_t i = 0; i < slots; ++i) {
        x[i] = 0.1 * i;
        for (uint32_t j = 0; j < slots; ++j)
            matrix[i][j] = std::cos(i + 2.0 * j);
    }

    auto ciphertext = cc->Encrypt(keys.publicKey, cc->MakeCKKSPackedPlaintext(x));

    // Encode the matrix once for each level it is used at: here at the level of a fresh ciphertext, and one level
    // below for the second product.
    auto firstTransform = cc->EvalLinearTransformPrecompute(matrix, dim1);
    auto product = cc->EvalLinearTransform(ciphertext, firstTransform);

    // the product has a pending rescaling (noise scale degree 2), so it is multiplied one level further down
    auto secondTransform = cc->EvalLinearTransformPrecompute(matrix, dim1, product->GetLevel() + 1);
    auto secondProduct = cc->EvalLinearTransform(product, secondTransform);

    auto multiply = [&](const std::vector<double>& v) {
        std::vector<double> result(slots);
        for (uint32_t i = 0; i < slots; ++i)
            for (uint32_t j = 0; j < slots; ++j)
                result[i] += matrix[i][j] * v[j];
        return result;
    };

    Plaintext decrypted;
    std::cout.precision(8);

    cc->Decrypt(keys.secretKey, product, &decrypted);
    decrypted->SetLength(slots);
    std::cout << "A * x         = " << decrypted;
    std::cout << "expected      = " << multiply(x) << "\n\n";

    cc->Decrypt(keys.secretKey, secondProduct, &decrypted);
    decrypted->SetLength(slots);
    std::cout << "A * (A * x)   = " << decrypted;
    std::cout << "expected      = " << multiply(multiply(x)) << std::endl;

    return 0;
}
