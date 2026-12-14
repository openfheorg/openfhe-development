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
  Implementation file for Boolean Circuit FHE context class
 */

#include "binfhecontext.h"

#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

static constexpr double STD_DEV = 3.19;

namespace lbcrypto {

// RingGSWCryptoParams never sees the LWE dimension, so the map and n meet only here
static void VerifyGadgetBaseMapCoverage(const std::map<uint32_t, uint32_t>& baseGMap, uint32_t n) {
    uint32_t count{0};
    for (const auto& item : baseGMap)
        count += item.second;
    if (count != n)
        OPENFHE_THROW("Gadget base map should cover the LWE dimension.");
}

void BinFHEContext::GenerateBinFHEContext(uint32_t n, uint32_t N, NativeInteger q, NativeInteger Q, double std,
                                          uint32_t baseKS, uint32_t baseG, uint32_t baseR, SecretKeyDist keyDist,
                                          BINFHE_METHOD method, uint32_t numAutoKeys) {
    auto lweparams = std::make_shared<LWECryptoParams>(n, N, q, Q, Q, std, baseKS, keyDist);
    auto rgswparams =
            std::make_shared<RingGSWCryptoParams>(N, Q, q, baseG, baseR, method, std, keyDist, true, numAutoKeys);
    m_params = std::make_shared<BinFHECryptoParams>(lweparams, rgswparams);
    m_binfhescheme = std::make_shared<BinFHEScheme>(method);
}

void BinFHEContext::GenerateBinFHEContext(BINFHE_PARAMSET s, bool arbFunc, uint32_t logQ, uint32_t N,
                                          BINFHE_METHOD method, bool timeOptimization) {
    if (method != GINX)
        OPENFHE_THROW("CGGI is the only supported method");
    if (s != STD128 && s != TOY)
        OPENFHE_THROW("STD128 and TOY are the only supported sets");
    if (logQ > 29)
        OPENFHE_THROW("logQ > 29 is not supported");
    if (logQ < 11)
        OPENFHE_THROW("logQ < 11 is not supported");

    isMethodCompatible(method, s);

    // n, qKS and logQprime give 128 bits of security under the estimate recorded in binfhe-constants.h
    auto logQprime = 53;
    uint32_t baseG = 0;
    if (logQ > 25) {
        baseG = 1 << 14;
    } else if (logQ > 16) {
        baseG = 1 << 18;
    } else if (logQ > 11) {
        baseG = 1 << 27;
    } else {  // if (logQ == 11)
        baseG = 1 << 5;
        logQprime = 26;
    }

    // choose minimum ringD satisfying sl and Q
    // if specified some larger N, security is also satisfied
    auto minRingDim = StdLatticeParm::FindRingDim(HEStd_ternary, HEORG24_128, logQprime);
    uint32_t ringDim = N > minRingDim ? N : minRingDim;

    // find prime Q for NTT
    NativeInteger Q = LastPrime<NativeInteger>(logQprime, 2 * ringDim);

    // q = 2*ringDim by default for maximum plaintext space, if needed for arbitrary function evaluation, q = ringDim
    uint32_t q = arbFunc ? ringDim : 2 * ringDim;

    uint64_t qKS = uint64_t(1) << 35;

    uint32_t n = (s == TOY) ? 32 : 1347;
    auto lweparams = std::make_shared<LWECryptoParams>(n, ringDim, q, Q, qKS, STD_DEV, 32);
    auto rgswparams = std::make_shared<RingGSWCryptoParams>(ringDim, Q, q, baseG, 23, method, STD_DEV, UNIFORM_TERNARY,
                                                            ((logQ != 11) && timeOptimization));

    m_params = std::make_shared<BinFHECryptoParams>(lweparams, rgswparams);
    m_binfhescheme = std::make_shared<BinFHEScheme>(method);
    m_timeOptimization = timeOptimization;
}

void BinFHEContext::GenerateBinFHEContext(BINFHE_PARAMSET s, BINFHE_METHOD method) {
    enum { PRIME = 0 };  // value for modKS if you want to use the intermediate prime for modulus for key switching

    isMethodCompatible(method, s);

    // clang-format off
    static const std::unordered_map<BINFHE_PARAMSET, BinFHEContextParams> paramsMap{
    //  { BINFHE_PARAMSET         { bits, cycOrder, latParam, modq,   modKS, Bks,        Bg, Brk, autoKeys,         keyDist, stdDev, gadgetBaseMap } },
        { TOY,                    {   27,     1024,       64,  512,   PRIME,  25,       512,  23,        9, UNIFORM_TERNARY,   3.19, {{512, 64}} } },
        { TOY_MULTI_BASE,         {   27,     1024,       64,  512,   PRIME,  25,       512,  23,        9, UNIFORM_TERNARY,   3.19, {{128, 32}, {512, 32}} } },
        { MEDIUM,                 {   28,     2048,      422, 1024,   16384, 128,      1024,  32,       10, UNIFORM_TERNARY,   3.19, {{1024, 422}} } },
        { STD128,                 {   26,     2048,      570, 2048,   32768,  32,       128,  64,       10, UNIFORM_TERNARY,   3.19, {{128, 534}, {512, 36}} } },
        { STD128_3,               {   26,     2048,      609, 2048,   65536, 256,        64,  64,       10, UNIFORM_TERNARY,   3.19, {{64, 609}} } },
        { STD128_4,               {   26,     2048,      647, 2048,  131072, 512,         8,  64,       10, UNIFORM_TERNARY,   3.19, {{8, 516}, {16, 131}} } },
        { STD128Q,                {   25,     2048,      598, 2048,   32768,  32,        32,  64,       10, UNIFORM_TERNARY,   3.19, {{32, 425}, {128, 173}} } },
        { STD128Q_3,              {   25,     2048,      639, 2048,   65536, 256,        16,  64,       10, UNIFORM_TERNARY,   3.19, {{16, 287}, {32, 352}} } },
        { STD128Q_4,              {   28,     4096,      680, 4096,  131072, 128,        64,  64,       10, UNIFORM_TERNARY,   3.19, {{64, 261}, {128, 419}} } },
        { STD192,                 {   28,     4096,      864, 4096,   32768, 128,       128,  64,       10, UNIFORM_TERNARY,   3.19, {{128, 750}, {1024, 114}} } },
        { STD192_3,               {   28,     4096,      920, 4096,   65536, 128,        64,  64,       10, UNIFORM_TERNARY,   3.19, {{64, 66}, {128, 854}} } },
        { STD192_4,               {   28,     4096,      975, 4096,  131072,  64,        64,  64,       10, UNIFORM_TERNARY,   3.19, {{64, 803}, {128, 172}} } },
        { STD192Q,                {   28,     4096,      909, 4096,   32768,  64,       128,  64,       10, UNIFORM_TERNARY,   3.19, {{128, 831}, {1024, 78}} } },
        { STD192Q_3,              {   28,     4096,      968, 4096,   65536, 256,       128,  64,       10, UNIFORM_TERNARY,   3.19, {{128, 957}, {1024, 11}} } },
        { STD192Q_4,              {   28,     4096,     1027, 4096,  131072,  64,        64,  64,       10, UNIFORM_TERNARY,   3.19, {{64, 896}, {128, 131}} } },
        { STD256,                 {   27,     4096,     1147, 4096,   32768, 256,       128,  64,       10, UNIFORM_TERNARY,   3.19, {{128, 1128}, {512, 19}} } },
        { STD256_3,               {   27,     4096,     1290, 4096,  131072,  32,        64,  64,       10, UNIFORM_TERNARY,   3.19, {{64, 1117}, {128, 173}} } },
        { STD256_4,               {   27,     4096,     1362, 4096,  262144,  32,        32,  64,       10, UNIFORM_TERNARY,   3.19, {{32, 1307}, {64, 55}} } },
        { STD256Q,                {   26,     4096,     1206, 4096,   32768, 256,        32,  64,       10, UNIFORM_TERNARY,   3.19, {{32, 234}, {64, 972}} } },
        { STD256Q_3,              {   26,     4096,     1357, 4096,  131072,  32,        16,  64,       10, UNIFORM_TERNARY,   3.19, {{16, 210}, {32, 1147}} } },
        { STD256Q_4,              {   26,     4096,     1431, 4096,  262144,  64,         8,  64,       10, UNIFORM_TERNARY,   3.19, {{8, 401}, {16, 1030}} } },
        { LPF_STD128,             {   26,     2048,      570, 2048,   32768, 256,        64,  64,       10, UNIFORM_TERNARY,   3.19, {{64, 485}, {128, 85}} } },
        { LPF_STD128_3,           {   26,     2048,      647, 2048,  131072, 256,        16,  64,       10, UNIFORM_TERNARY,   3.19, {{16, 493}, {32, 154}} } },
        { LPF_STD128_4,           {   28,     4096,      686, 4096,  262144,  32,        32,  64,       10, UNIFORM_TERNARY,   3.19, {{32, 8}, {64, 678}} } },
        { LPF_STD128Q,            {   25,     2048,      598, 2048,   32768, 256,        16,  64,       10, UNIFORM_TERNARY,   3.19, {{16, 106}, {32, 492}} } },
        { LPF_STD128Q_3,          {   25,     2048,      680, 2048,  131072, 512,         4,  64,       10, UNIFORM_TERNARY,   3.19, {{4, 43}, {8, 637}} } },
        { LPF_STD128Q_4,          {   28,     4096,      721, 4096,  262144,  64,        64,  64,       10, UNIFORM_TERNARY,   3.19, {{64, 717}, {128, 4}} } },
        { LPF_STD192,             {   28,     4096,      920, 4096,   65536,  32,       128,  64,       10, UNIFORM_TERNARY,   3.19, {{128, 862}, {1024, 58}} } },
        { LPF_STD192_3,           {   28,     4096,      975, 4096,  131072,  64,        64,  64,       10, UNIFORM_TERNARY,   3.19, {{64, 577}, {128, 398}} } },
        { LPF_STD192_4,           {   28,     4096,     1031, 4096,  262144,  64,        16,  64,       10, UNIFORM_TERNARY,   3.19, {{16, 108}, {32, 923}} } },
        { LPF_STD192Q,            {   28,     4096,      968, 4096,   65536,  32,       128,  64,       10, UNIFORM_TERNARY,   3.19, {{128, 913}, {1024, 55}} } },
        { LPF_STD192Q_3,          {   28,     4096,     1027, 4096,  131072,  64,        64,  64,       10, UNIFORM_TERNARY,   3.19, {{64, 670}, {128, 357}} } },
        { LPF_STD192Q_4,          {   28,     4096,     1143, 4096,  524288,  32,        32,  64,       10, UNIFORM_TERNARY,   3.19, {{32, 1092}, {64, 51}} } },
        { LPF_STD256,             {   27,     4096,     1219, 4096,   65536,  64,        64,  64,       10, UNIFORM_TERNARY,   3.19, {{64, 668}, {128, 551}} } },
        { LPF_STD256_3,           {   27,     4096,     1290, 4096,  131072,  64,        32,  64,       10, UNIFORM_TERNARY,   3.19, {{32, 1279}, {64, 11}} } },
        { LPF_STD256_4,           {   28,     8192,     1362, 8192,  262144,  32,        16,  64,       10, UNIFORM_TERNARY,   3.19, {{16, 536}, {32, 826}} } },
        { LPF_STD256Q,            {   26,     4096,     1282, 4096,   65536,  32,        32,  64,       10, UNIFORM_TERNARY,   3.19, {{32, 1152}, {64, 130}} } },
        { LPF_STD256Q_3,          {   26,     4096,     1431, 4096,  262144,  32,        16,  64,       10, UNIFORM_TERNARY,   3.19, {{16, 1395}, {32, 36}} } },
        { LPF_STD256Q_4,          {   28,     8192,     1506, 8192,  524288,  32,        32,  64,       10, UNIFORM_TERNARY,   3.19, {{32, 1273}, {64, 233}} } },
        { STD128_LMKCDEY,         {   26,     2048,      570, 2048,   32768,  32,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 436}, {512, 134}} } },
        { STD128_3_LMKCDEY,       {   26,     2048,      647, 2048,  131072, 256,        32,  64,       40, UNIFORM_TERNARY,   3.19, {{32, 377}, {64, 270}} } },
        { STD128_4_LMKCDEY,       {   28,     4096,      647, 4096,  131072, 128,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 646}, {1024, 1}} } },
        { STD128Q_LMKCDEY,        {   25,     2048,      598, 2048,   32768, 128,        32,  64,       40, UNIFORM_TERNARY,   3.19, {{32, 126}, {128, 472}} } },
        { STD128Q_3_LMKCDEY,      {   25,     2048,      680, 2048,  131072, 512,         8,  64,       40, UNIFORM_TERNARY,   3.19, {{8, 1}, {16, 679}} } },
        { STD128Q_4_LMKCDEY,      {   28,     4096,      680, 4096,  131072, 512,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 674}, {1024, 6}} } },
        { STD192_LMKCDEY,         {   28,     4096,      864, 4096,   32768, 256,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 394}, {1024, 470}} } },
        { STD192_3_LMKCDEY,       {   28,     4096,      920, 4096,   65536, 256,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 867}, {1024, 53}} } },
        { STD192_4_LMKCDEY,       {   28,     4096,     1031, 4096,  262144,  32,        64,  64,       40, UNIFORM_TERNARY,   3.19, {{64, 475}, {128, 556}} } },
        { STD192Q_LMKCDEY,        {   28,     4096,      909, 4096,   32768, 256,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 448}, {1024, 461}} } },
        { STD192Q_3_LMKCDEY,      {   28,     4096,      968, 4096,   65536, 256,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 921}, {1024, 47}} } },
        { STD192Q_4_LMKCDEY,      {   28,     4096,     1084, 4096,  262144,  32,        64,  64,       40, UNIFORM_TERNARY,   3.19, {{64, 698}, {128, 386}} } },
        { STD256_LMKCDEY,         {   27,     4096,     1147, 4096,   32768, 128,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 1059}, {512, 88}} } },
        { STD256_3_LMKCDEY,       {   27,     4096,     1290, 4096,  131072,  32,        64,  64,       40, UNIFORM_TERNARY,   3.19, {{64, 407}, {128, 883}} } },
        { STD256_4_LMKCDEY,       {   27,     4096,     1433, 4096,  524288, 128,         8,  64,       40, UNIFORM_TERNARY,   3.19, {{8, 533}, {16, 900}} } },
        { STD256Q_LMKCDEY,        {   26,     4096,     1282, 4096,   65536,  32,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 1255}, {512, 27}} } },
        { STD256Q_3_LMKCDEY,      {   26,     4096,     1357, 4096,  131072,  32,        32,  64,       40, UNIFORM_TERNARY,   3.19, {{32, 952}, {64, 405}} } },
        { STD256Q_4_LMKCDEY,      {   28,     8192,     1431, 8192,  262144,  32,        64,  64,       40, UNIFORM_TERNARY,   3.19, {{64, 735}, {128, 696}} } },
        { LPF_STD128_LMKCDEY,     {   26,     2048,      609, 2048,   65536, 128,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 609}} } },
        { LPF_STD128_3_LMKCDEY,   {   28,     4096,      647, 4096,  131072,  32,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 638}, {1024, 9}} } },
        { LPF_STD128_4_LMKCDEY,   {   28,     4096,      724, 4096,  524288, 128,        16,  64,       40, UNIFORM_TERNARY,   3.19, {{16, 75}, {32, 649}} } },
        { LPF_STD128Q_LMKCDEY,    {   25,     2048,      639, 2048,   65536,  32,        32,  64,       40, UNIFORM_TERNARY,   3.19, {{32, 597}, {128, 42}} } },
        { LPF_STD128Q_3_LMKCDEY,  {   28,     4096,      680, 4096,  131072,  32,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 676}, {1024, 4}} } },
        { LPF_STD128Q_4_LMKCDEY,  {   28,     8192,      721, 8192,  262144,  64,        64,  64,       40, UNIFORM_TERNARY,   3.19, {{64, 521}, {128, 200}} } },
        { LPF_STD192_LMKCDEY,     {   28,     4096,      920, 4096,   65536,  32,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 742}, {1024, 178}} } },
        { LPF_STD192_3_LMKCDEY,   {   28,     4096,     1031, 4096,  262144,  64, 128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 1029}, {1024, 2}} } },
        { LPF_STD192_4_LMKCDEY,   {   28,     8192,     1087, 8192,  524288,  32,        64,  64,       40, UNIFORM_TERNARY,   3.19, {{64, 878}, {128, 209}} } },
        { LPF_STD192Q_LMKCDEY,    {   28,     4096,      968, 4096,   65536,  32,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 799}, {1024, 169}} } },
        { LPF_STD192Q_3_LMKCDEY,  {   28,     4096,     1084, 4096,  262144,  32,        64,  64,       40, UNIFORM_TERNARY,   3.19, {{64, 270}, {128, 814}} } },
        { LPF_STD192Q_4_LMKCDEY,  {   28,     8192,     1143, 8192,  524288,  32,        64,  64,       40, UNIFORM_TERNARY,   3.19, {{64, 972}, {128, 171}} } },
        { LPF_STD256_LMKCDEY,     {   27,     4096,     1219, 4096,   65536,  32,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 1214}, {512, 5}} } },
        { LPF_STD256_3_LMKCDEY,   {   27,     4096,     1362, 4096,  262144,  64,        16,  64,       40, UNIFORM_TERNARY,   3.19, {{16, 639}, {32, 723}} } },
        { LPF_STD256_4_LMKCDEY,   {   28,     8192,     1433, 8192,  524288,  32,        32,  64,       40, UNIFORM_TERNARY,   3.19, {{32, 118}, {64, 1315}} } },
        { LPF_STD256Q_LMKCDEY,    {   26,     4096,     1357, 4096,  131072,  32,        64,  64,       40, UNIFORM_TERNARY,   3.19, {{64, 1086}, {128, 271}} } },
        { LPF_STD256Q_3_LMKCDEY,  {   26,     4096,     1431, 4096,  262144,  64,         4,  64,       40, UNIFORM_TERNARY,   3.19, {{4, 780}, {8, 651}} } },
        { LPF_STD256Q_4_LMKCDEY,  {   28,     8192,     1506, 8192,  524288,  32,        32,  64,       40, UNIFORM_TERNARY,   3.19, {{32, 336}, {64, 1170}} } },
        { STD128_AP,              {   26,     2048,      570, 1024,   32768,  32,       128, 128,       10, UNIFORM_TERNARY,   3.19, {{128, 524}, {512, 46}} } },
        { STD128_3_AP,            {   26,     2048,      609, 2048,   65536, 256,        64, 128,       10, UNIFORM_TERNARY,   3.19, {{64, 261}, {128, 348}} } },
        { STD128_4_AP,            {   26,     2048,      686, 2048,  262144,  64,        16,  32,       10, UNIFORM_TERNARY,   3.19, {{16, 685}, {32, 1}} } },
        { STD128Q_AP,             {   25,     2048,      598, 2048,   32768, 128,        32, 128,       10, UNIFORM_TERNARY,   3.19, {{32, 123}, {128, 475}} } },
        { STD128Q_3_AP,           {   25,     2048,      639, 2048,   65536,  64,        32, 128,       10, UNIFORM_TERNARY,   3.19, {{32, 629}, {128, 10}} } },
        { STD128Q_4_AP,           {   28,     4096,      680, 4096,  131072,  64,       128,  32,       10, UNIFORM_TERNARY,   3.19, {{128, 680}} } },
        { STD192_AP,              {   28,     4096,      920, 1024,   65536,  32,       128,  32,       10, UNIFORM_TERNARY,   3.19, {{128, 789}, {1024, 131}} } },
        { STD192_3_AP,            {   28,     4096,      975, 2048,  131072,  32,       128,  32,       10, UNIFORM_TERNARY,   3.19, {{128, 964}, {1024, 11}} } },
        { STD192_4_AP,            {   28,     4096,     1031, 4096,  262144,  32,        64,  32,       10, UNIFORM_TERNARY,   3.19, {{64, 221}, {128, 810}} } },
        { STD192Q_AP,             {   28,     4096,      968, 1024,   65536,  32,       128,  32,       10, UNIFORM_TERNARY,   3.19, {{128, 863}, {1024, 105}} } },
        { STD192Q_3_AP,           {   28,     4096,     1027, 2048,  131072,  32,       128,  32,       10, UNIFORM_TERNARY,   3.19, {{128, 1024}, {1024, 3}} } },
        { STD192Q_4_AP,           {   28,     4096,     1084, 4096,  262144,  32,        64,  32,       10, UNIFORM_TERNARY,   3.19, {{64, 326}, {128, 758}} } },
        { STD256_AP,              {   28,     4096,     1033, 4096,   65536,  32,       128,  32,       10,        GAUSSIAN,   3.19, {{128, 981}, {1024, 52}} } },
        { STD256_3_AP,            {   27,     4096,     1290, 4096,  131072,  32,        64,   8,       10, UNIFORM_TERNARY,   3.19, {{64, 1033}, {128, 257}} } },
        { STD256_4_AP,            {   27,     4096,     1362, 4096,  262144,  32,        32,   8,       10, UNIFORM_TERNARY,   3.19, {{32, 1232}, {64, 130}} } },
        { STD256Q_AP,             {   28,     4096,     1090, 4096,   65536,  32,       128,  32,       10,        GAUSSIAN,   3.19, {{128, 1060}, {1024, 30}} } },
        { STD256Q_3_AP,           {   26,     4096,     1357, 4096,  131072,  32,        16,   8,       10, UNIFORM_TERNARY,   3.19, {{16, 27}, {32, 1330}} } },
        { STD256Q_4_AP,           {   26,     4096,     1431, 4096,  262144,  32,         8,   8,       10, UNIFORM_TERNARY,   3.19, {{8, 317}, {16, 1114}} } },
        { LPF_STD128_AP,          {   26,     2048,      570, 2048,   32768, 256,        64, 128,       10, UNIFORM_TERNARY,   3.19, {{64, 74}, {128, 496}} } },
        { LPF_STD128_3_AP,        {   26,     2048,      647, 2048,  131072,  64,        16, 128,       10, UNIFORM_TERNARY,   3.19, {{16, 163}, {32, 484}} } },
        { LPF_STD128_4_AP,        {   28,     4096,      686, 4096,  262144,  32,        64,  32,       10, UNIFORM_TERNARY,   3.19, {{64, 587}, {128, 99}} } },
        { LPF_STD128Q_AP,         {   25,     2048,      598, 2048,   32768, 128,        32, 128,       10, UNIFORM_TERNARY,   3.19, {{32, 587}, {128, 11}} } },
        { LPF_STD128Q_3_AP,       {   25,     2048,      680, 2048,  131072, 512,         8,  32,       10, UNIFORM_TERNARY,   3.19, {{8, 487}, {16, 193}} } },
        { LPF_STD128Q_4_AP,       {   28,     4096,      721, 4096,  262144,  64,        64,  32,       10, UNIFORM_TERNARY,   3.19, {{64, 607}, {128, 114}} } },
        { LPF_STD192_AP,          {   28,     4096,      920, 2048,   65536,  32,       128,  32,       10, UNIFORM_TERNARY,   3.19, {{128, 872}, {1024, 48}} } },
        { LPF_STD192_3_AP,        {   28,     4096,      975, 4096,  131072,  64,        64,  32,       10, UNIFORM_TERNARY,   3.19, {{64, 258}, {128, 717}} } },
        { LPF_STD192_4_AP,        {   28,     4096,     1031, 4096,  262144,  64,        32,   8,       10, UNIFORM_TERNARY,   3.19, {{32, 1016}, {64, 15}} } },
        { LPF_STD192Q_AP,         {   28,     4096,      968, 2048,   65536,  32,       128,  32,       10, UNIFORM_TERNARY,   3.19, {{128, 927}, {1024, 41}} } },
        { LPF_STD192Q_3_AP,       {   28,     4096,     1084, 4096,  262144,  32,        64,  32,       10, UNIFORM_TERNARY,   3.19, {{64, 4}, {128, 1080}} } },
        { LPF_STD192Q_4_AP,       {   28,     4096,     1143, 4096,  524288,  32,        32,   8,       10, UNIFORM_TERNARY,   3.19, {{32, 1029}, {64, 114}} } },
        { LPF_STD256_AP,          {   27,     4096,     1290, 4096,  131072,  32,       128,  32,       10, UNIFORM_TERNARY,   3.19, {{128, 1270}, {512, 20}} } },
        { LPF_STD256_3_AP,        {   27,     4096,     1290, 4096,  131072,  64,        32,   8,       10, UNIFORM_TERNARY,   3.19, {{32, 1212}, {64, 78}} } },
        { LPF_STD256_4_AP,        {   51,     8192,     1362, 8192,  262144,  32,  67108864,   8,       10, UNIFORM_TERNARY,   3.19, {{67108864, 1362}} } },
        { LPF_STD256Q_AP,         {   26,     4096,     1282, 4096,   65536,  64,        32,   8,       10, UNIFORM_TERNARY,   3.19, {{32, 972}, {64, 310}} } },
        { LPF_STD256Q_3_AP,       {   26,     4096,     1431, 4096,  262144,  32,        16,   8,       10, UNIFORM_TERNARY,   3.19, {{16, 1323}, {32, 108}} } },
        { LPF_STD256Q_4_AP,       {   51,     8192,     1431, 8192,  262144,  32,  67108864,   8,       10, UNIFORM_TERNARY,   3.19, {{67108864, 1431}} } },
        { SIGNED_MOD_TEST,        {   28,     2048,      512, 1024,   PRIME,  25,       128,  23,       10, UNIFORM_TERNARY,   3.19, {{128, 512}} } },
    };
    // clang-format on

    auto search = paramsMap.find(s);
    if (paramsMap.end() == search)
        OPENFHE_THROW("unknown parameter set");

    auto& params = search->second;

    auto Q = LastPrime<NativeInteger>(params.numberBits, params.cyclOrder);
    auto ringDim = params.cyclOrder >> 1;
    auto lweparams = std::make_shared<LWECryptoParams>(params.latticeParam, ringDim, params.mod, Q,
                                                       (params.modKS == PRIME ? Q : params.modKS), params.stdDev,
                                                       params.baseKS, params.keyDist);
    VerifyGadgetBaseMapCoverage(params.gadgetBaseMap, params.latticeParam);

    auto rgswparams = std::make_shared<RingGSWCryptoParams>(ringDim, Q, params.mod, params.gadgetBase,
                                                            params.gadgetBaseMap, params.baseRK, method, params.stdDev,
                                                            params.keyDist, false, params.numAutoKeys);
    m_params = std::make_shared<BinFHECryptoParams>(lweparams, rgswparams);

    m_binfhescheme = std::make_shared<BinFHEScheme>(method);
}

void BinFHEContext::GenerateBinFHEContext(const BinFHEContextParams& params, BINFHE_METHOD method) {
    enum { PRIME = 0 };  // value for modKS if you want to use the intermediate prime for modulus for key switching

    auto Q = LastPrime<NativeInteger>(params.numberBits, params.cyclOrder);
    auto ringDim = params.cyclOrder >> 1;
    auto lweparams = std::make_shared<LWECryptoParams>(params.latticeParam, ringDim, params.mod, Q,
                                                       (params.modKS == PRIME ? Q : params.modKS), params.stdDev,
                                                       params.baseKS, params.keyDist);
    std::shared_ptr<RingGSWCryptoParams> rgswparams;
    if (params.gadgetBaseMap.empty()) {
        rgswparams =
                std::make_shared<RingGSWCryptoParams>(ringDim, Q, params.mod, params.gadgetBase, params.baseRK, method,
                                                      params.stdDev, params.keyDist, false, params.numAutoKeys);
    } else {
        VerifyGadgetBaseMapCoverage(params.gadgetBaseMap, params.latticeParam);

        rgswparams = std::make_shared<RingGSWCryptoParams>(ringDim, Q, params.mod, params.gadgetBase,
                                                           params.gadgetBaseMap, params.baseRK, method, params.stdDev,
                                                           params.keyDist, false, params.numAutoKeys);
    }
    m_params = std::make_shared<BinFHECryptoParams>(lweparams, rgswparams);
    m_binfhescheme = std::make_shared<BinFHEScheme>(method);
}

LWEPrivateKey BinFHEContext::KeyGen() const {
    auto&& LWEParams = m_params->GetLWEParams();
    if (LWEParams->GetKeyDist() == GAUSSIAN)
        return m_LWEscheme->KeyGenGaussian(LWEParams->Getn(), LWEParams->GetqKS());
    return m_LWEscheme->KeyGen(LWEParams->Getn(), LWEParams->GetqKS());
}

LWEPrivateKey BinFHEContext::KeyGenN() const {
    auto&& LWEParams = m_params->GetLWEParams();
    if (LWEParams->GetKeyDist() == GAUSSIAN)
        return m_LWEscheme->KeyGenGaussian(LWEParams->GetN(), LWEParams->GetQ());
    return m_LWEscheme->KeyGen(LWEParams->GetN(), LWEParams->GetQ());
}

LWEKeyPair BinFHEContext::KeyGenPair() const {
    return m_LWEscheme->KeyGenPair(m_params->GetLWEParams());
}

LWEPublicKey BinFHEContext::PubKeyGen(ConstLWEPrivateKey& sk) const {
    if (sk == nullptr)
        OPENFHE_THROW("PrivateKey is empty");
    return m_LWEscheme->PubKeyGen(m_params->GetLWEParams(), sk);
}

LWECiphertext BinFHEContext::Encrypt(ConstLWEPrivateKey& sk, LWEPlaintext m, BINFHE_OUTPUT output,
                                     LWEPlaintextModulus p, NativeInteger mod) const {
    if (sk == nullptr)
        OPENFHE_THROW("PrivateKey is empty");
    auto&& LWEParams = m_params->GetLWEParams();
    auto ct = m_LWEscheme->Encrypt(LWEParams, sk, m, p, (mod == 0 ? LWEParams->Getq() : mod));

    // BINFHE_OUTPUT is kept as it is for backward compatibility but
    // this logic is obsolete now and commented out
    // if ((output != FRESH) && (p == 4)) {
    //    ct = m_binfhescheme->Bootstrap(m_params, m_BTKey, ct);
    //}
    return ct;
}

LWECiphertext BinFHEContext::Encrypt(ConstLWEPublicKey& pk, LWEPlaintext m, BINFHE_OUTPUT output, LWEPlaintextModulus p,
                                     NativeInteger mod) const {
    if (pk == nullptr)
        OPENFHE_THROW("PublicKey is empty");
    auto&& LWEParams = m_params->GetLWEParams();
    auto ct = m_LWEscheme->EncryptN(LWEParams, pk, m, p, (mod == 0 ? LWEParams->GetQ() : mod));

    // Switch from ct of modulus Q and dimension N to smaller q and n
    // This is done by default while calling Encrypt but the output could
    // be set to LARGE_DIM to skip this switching
    if (output == SMALL_DIM) {
#if NATIVEINT != 32
        if (m_BTKey.KSkey32 != nullptr)
            ct = m_LWEscheme->SwitchCTtoqn(LWEParams, m_BTKey.KSkey32, ct);
        else
#endif
            ct = SwitchCTtoqn(m_BTKey.KSkey, ct);
        ct->SetptModulus(p);
    }
    return ct;
}

LWECiphertext BinFHEContext::SwitchCTtoqn(ConstLWESwitchingKey& ksk, ConstLWECiphertext& ct) const {
    if (ksk == nullptr)
        OPENFHE_THROW("SwitchingKey is empty");
    if (ct == nullptr)
        OPENFHE_THROW("Ciphertext is empty");
    auto&& LWEParams = m_params->GetLWEParams();
    if (ct->GetLength() != LWEParams->GetN() || ct->GetModulus() != LWEParams->GetQ())
        OPENFHE_THROW("ciphertext must have large dimension N and modulus Q");
    return m_LWEscheme->SwitchCTtoqn(LWEParams, ksk, ct);
}

void BinFHEContext::Decrypt(ConstLWEPrivateKey& sk, ConstLWECiphertext& ct, LWEPlaintext* result,
                            LWEPlaintextModulus p) const {
    if (sk == nullptr)
        OPENFHE_THROW("PrivateKey is empty");
    if (ct == nullptr)
        OPENFHE_THROW("Ciphertext is empty");
    m_LWEscheme->Decrypt(m_params->GetLWEParams(), sk, ct, result, p);
}

LWESwitchingKey BinFHEContext::KeySwitchGen(ConstLWEPrivateKey& sk, ConstLWEPrivateKey& skN) const {
    if (sk == nullptr)
        OPENFHE_THROW("New PrivateKey is empty");
    if (skN == nullptr)
        OPENFHE_THROW("Old PrivateKey is empty");

    return m_LWEscheme->KeySwitchGen(m_params->GetLWEParams(), sk, skN);
}

void BinFHEContext::BTKeyGen(ConstLWEPrivateKey& sk, KEYGEN_MODE keygenMode, bool internal32) {
    if (sk == nullptr)
        OPENFHE_THROW("PrivateKey is empty");
    auto&& RGSWParams = m_params->GetRingGSWParams();
    auto temp = RGSWParams->GetBaseG();

    // the map is keyed by gadget base alone, but what it caches is only valid for the secret
    // key it was generated from; take a cached entry only when this call just regenerated it
    if (m_timeOptimization) {
        for (auto&& [k, v] : RGSWParams->GetGPowerMap()) {
            RGSWParams->Change_BaseG(k);
            m_BTKey_map[k] = m_binfhescheme->KeyGen(m_params, sk, keygenMode, internal32);
        }
        RGSWParams->Change_BaseG(temp);
        m_BTKey = m_BTKey_map[temp];
    } else {
        m_BTKey = m_binfhescheme->KeyGen(m_params, sk, keygenMode, internal32);
        m_BTKey_map[temp] = m_BTKey;
    }

#if NATIVEINT != 32
    ReleaseMonomialsIfAll32();
#endif
}

LWECiphertext BinFHEContext::EvalBinGate(const BINGATE gate, ConstLWECiphertext& ct1, ConstLWECiphertext& ct2,
                                         bool extended) const {
    if (ct1 == nullptr)
        OPENFHE_THROW("Ciphertext1 is empty");
    if (ct2 == nullptr)
        OPENFHE_THROW("Ciphertext2 is empty");
    return m_binfhescheme->EvalBinGate(m_params, gate, m_BTKey, ct1, ct2, extended);
}

LWECiphertext BinFHEContext::EvalBinGate(const BINGATE gate, const std::vector<LWECiphertext>& ctvector,
                                         bool extended) const {
    return m_binfhescheme->EvalBinGate(m_params, gate, m_BTKey, ctvector, extended);
}

LWECiphertext BinFHEContext::Bootstrap(ConstLWECiphertext& ct, bool extended) const {
    if (ct == nullptr)
        OPENFHE_THROW("Ciphertext is empty");
    return m_binfhescheme->Bootstrap(m_params, m_BTKey, ct, extended);
}

LWECiphertext BinFHEContext::EvalNOT(ConstLWECiphertext& ct) const {
    if (ct == nullptr)
        OPENFHE_THROW("Ciphertext is empty");
    return m_binfhescheme->EvalNOT(m_params, ct);
}

LWECiphertext BinFHEContext::EvalConstant(bool value) const {
    return m_LWEscheme->NoiselessEmbedding(m_params->GetLWEParams(), value);
}

LWECiphertext BinFHEContext::EvalFunc(ConstLWECiphertext& ct, const std::vector<NativeInteger>& LUT) const {
    if (ct == nullptr)
        OPENFHE_THROW("Ciphertext is empty");
    return m_binfhescheme->EvalFunc(m_params, m_BTKey, ct, LUT, GetBeta());
}

LWECiphertext BinFHEContext::EvalFloor(ConstLWECiphertext& ct, uint32_t roundbits) const {
    //    auto q = m_params->GetLWEParams()->Getq().ConvertToInt();
    //    if (roundbits != 0) {
    //        NativeInteger newp = this->GetMaxPlaintextSpace();
    //        SetQ(q / newp * (1 << roundbits));
    //    }
    //    SetQ(q);
    //    return res;
    if (ct == nullptr)
        OPENFHE_THROW("Ciphertext is empty");
    return m_binfhescheme->EvalFloor(m_params, m_BTKey, ct, GetBeta(), roundbits);
}

LWECiphertext BinFHEContext::EvalSign(ConstLWECiphertext& ct, bool schemeSwitch) {
    if (ct == nullptr)
        OPENFHE_THROW("Ciphertext is empty");
    return m_binfhescheme->EvalSign(std::make_shared<BinFHECryptoParams>(*m_params), m_BTKey_map, ct, GetBeta(),
                                    schemeSwitch);
}

std::vector<LWECiphertext> BinFHEContext::EvalDecomp(ConstLWECiphertext& ct) {
    if (ct == nullptr)
        OPENFHE_THROW("Ciphertext is empty");
    return m_binfhescheme->EvalDecomp(m_params, m_BTKey_map, ct, GetBeta());
}

std::vector<NativeInteger> BinFHEContext::GenerateLUTviaFunction(NativeInteger (*f)(NativeInteger m, NativeInteger p),
                                                                 NativeInteger p) {
    if (!IsPowerOfTwo(p.ConvertToInt<BasicInteger>()))
        OPENFHE_THROW("plaintext p not power of two");

    NativeInteger q{GetParams()->GetLWEParams()->Getq()};
    NativeInteger x{0};

    std::vector<NativeInteger> vec(q.ConvertToInt(), q / p);
    for (size_t i = 0; i < vec.size(); ++i, x += p) {
        vec[i] *= f(x / q, p);  // x/q = (i*p)/q = i/(q/p)
        if (vec[i] >= q)        // (f(x/q, p) >= p) --> (f(x/q, p)*(q/p) >= q)
            OPENFHE_THROW("input function should output in Z_{p_output}");
    }
    return vec;
}

}  // namespace lbcrypto
