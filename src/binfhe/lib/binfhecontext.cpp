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
        { STD128_4,               {   26,     2048,      609, 8192,   65536, 256,        16,  64,       10, UNIFORM_TERNARY,   3.19, {{16, 170}, {32, 439}} } },
        { STD128Q,                {   25,     2048,      598, 2048,   32768,  32,        32,  64,       10, UNIFORM_TERNARY,   3.19, {{32, 425}, {128, 173}} } },
        { STD128Q_3,              {   25,     2048,      639, 8192,   65536, 256,        16,  64,       10, UNIFORM_TERNARY,   3.19, {{16, 2}, {32, 637}} } },
        { STD128Q_4,              {   25,     2048,      680, 8192,  131072,  64,        16,  64,       10, UNIFORM_TERNARY,   3.19, {{16, 660}, {32, 20}} } },
        { STD192,                 {   28,     4096,      864, 4096,   32768, 128,       128,  64,       10, UNIFORM_TERNARY,   3.19, {{128, 750}, {1024, 114}} } },
        { STD192_3,               {   28,     4096,      920, 4096,   65536, 128,        64,  64,       10, UNIFORM_TERNARY,   3.19, {{64, 66}, {128, 854}} } },
        { STD192_4,               {   28,     4096,      975, 16384,  131072,  64,        64,  64,       10, UNIFORM_TERNARY,   3.19, {{64, 497}, {128, 478}} } },
        { STD192Q,                {   28,     4096,      909, 4096,   32768,  64,       128,  64,       10, UNIFORM_TERNARY,   3.19, {{128, 831}, {1024, 78}} } },
        { STD192Q_3,              {   28,     4096,      968, 4096,   65536, 256,       128,  64,       10, UNIFORM_TERNARY,   3.19, {{128, 957}, {1024, 11}} } },
        { STD192Q_4,              {   28,     4096,     1027, 16384,  131072,  64,        64,  64,       10, UNIFORM_TERNARY,   3.19, {{64, 574}, {128, 453}} } },
        { STD256,                 {   27,     4096,     1147, 4096,   32768, 256,       128,  64,       10, UNIFORM_TERNARY,   3.19, {{128, 1128}, {512, 19}} } },
        { STD256_3,               {   27,     4096,     1290, 4096,  131072,  32,        64,  64,       10, UNIFORM_TERNARY,   3.19, {{64, 1117}, {128, 173}} } },
        { STD256_4,               {   27,     4096,     1290, 16384,  131072,  64,        32,  64,       10, UNIFORM_TERNARY,   3.19, {{32, 1079}, {64, 211}} } },
        { STD256Q,                {   26,     4096,     1206, 4096,   32768, 256,        32,  64,       10, UNIFORM_TERNARY,   3.19, {{32, 234}, {64, 972}} } },
        { STD256Q_3,              {   26,     4096,     1357, 16384,  131072,  32,        32,  64,       10, UNIFORM_TERNARY,   3.19, {{32, 1326}, {64, 31}} } },
        { STD256Q_4,              {   26,     4096,     1357, 16384,  131072,  64,         8,  64,       10, UNIFORM_TERNARY,   3.19, {{8, 23}, {16, 1334}} } },
        { LPF_STD128,             {   26,     2048,      570, 2048,   32768, 256,        64,  64,       10, UNIFORM_TERNARY,   3.19, {{64, 485}, {128, 85}} } },
        { LPF_STD128_3,           {   26,     2048,      609, 8192,   65536, 256,        32,  64,       10, UNIFORM_TERNARY,   3.19, {{32, 591}, {64, 18}} } },
        { LPF_STD128_4,           {   26,     2048,      647, 8192,  131072, 512,         8,  64,       10, UNIFORM_TERNARY,   3.19, {{8, 2}, {16, 645}} } },
        { LPF_STD128Q,            {   25,     2048,      598, 2048,   32768, 256,        16,  64,       10, UNIFORM_TERNARY,   3.19, {{16, 106}, {32, 492}} } },
        { LPF_STD128Q_3,          {   25,     2048,      680, 8192,  131072,  64,        16,  64,       10, UNIFORM_TERNARY,   3.19, {{16, 609}, {32, 71}} } },
        { LPF_STD128Q_4,          {   25,     2048,      721, 8192,  262144, 512,         4,  64,       10, UNIFORM_TERNARY,   3.19, {{4, 94}, {8, 627}} } },
        { LPF_STD192,             {   28,     4096,      920, 4096,   65536,  32,       128,  64,       10, UNIFORM_TERNARY,   3.19, {{128, 862}, {1024, 58}} } },
        { LPF_STD192_3,           {   28,     4096,      975, 16384,  131072,  64,        64,  64,       10, UNIFORM_TERNARY,   3.19, {{64, 308}, {128, 667}} } },
        { LPF_STD192_4,           {   28,     4096,     1031, 16384,  262144,  32,        64,  64,       10, UNIFORM_TERNARY,   3.19, {{64, 984}, {128, 47}} } },
        { LPF_STD192Q,            {   28,     4096,      968, 4096,   65536,  32,       128,  64,       10, UNIFORM_TERNARY,   3.19, {{128, 913}, {1024, 55}} } },
        { LPF_STD192Q_3,          {   28,     4096,     1027, 16384,  131072,  64,        64,  64,       10, UNIFORM_TERNARY,   3.19, {{64, 387}, {128, 640}} } },
        { LPF_STD192Q_4,          {   28,     4096,     1084, 16384,  262144,  32,        64,  64,       10, UNIFORM_TERNARY,   3.19, {{64, 1062}, {128, 22}} } },
        { LPF_STD256,             {   27,     4096,     1219, 4096,   65536,  64,        64,  64,       10, UNIFORM_TERNARY,   3.19, {{64, 668}, {128, 551}} } },
        { LPF_STD256_3,           {   27,     4096,     1290, 16384,  131072,  64,        32,  64,       10, UNIFORM_TERNARY,   3.19, {{32, 882}, {64, 408}} } },
        { LPF_STD256_4,           {   27,     4096,     1362, 16384,  262144,  32,        16,  64,       10, UNIFORM_TERNARY,   3.19, {{16, 846}, {32, 516}} } },
        { LPF_STD256Q,            {   26,     4096,     1282, 4096,   65536,  32,        32,  64,       10, UNIFORM_TERNARY,   3.19, {{32, 1152}, {64, 130}} } },
        { LPF_STD256Q_3,          {   26,     4096,     1357, 16384,  131072,  32,        16,  64,       10, UNIFORM_TERNARY,   3.19, {{16, 1317}, {32, 40}} } },
        { LPF_STD256Q_4,          {   26,     4096,     1431, 16384,  262144,  32,         8,  64,       10, UNIFORM_TERNARY,   3.19, {{8, 1275}, {16, 156}} } },
        { STD128_LMKCDEY,         {   26,     2048,      570,  8192,  32768,  32,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 372}, {512, 198}} } },
        { STD128_3_LMKCDEY,       {   26,     2048,      609,  8192,  65536, 256,        64,  64,       40, UNIFORM_TERNARY,   3.19, {{64, 206}, {128, 403}} } },
        { STD128_4_LMKCDEY,       {   26,     2048,      686,  8192, 262144, 512,         8,  64,       40, UNIFORM_TERNARY,   3.19, {{8, 643}, {16, 43}} } },
        { STD128Q_LMKCDEY,        {   25,     2048,      598,  8192,  32768, 128,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 593}, {512, 5}} } },
        { STD128Q_3_LMKCDEY,      {   25,     2048,      639,  8192,  65536,  64,        32,  64,       40, UNIFORM_TERNARY,   3.19, {{32, 636}, {128, 3}} } },
        { STD128Q_4_LMKCDEY,      {   28,     4096,      680, 16384, 131072,  32,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 659}, {1024, 21}} } },
        { STD192_LMKCDEY,         {   28,     4096,      864, 16384,  32768, 256,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 361}, {1024, 503}} } },
        { STD192_3_LMKCDEY,       {   28,     4096,      920, 16384,  65536,  32,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 905}, {1024, 15}} } },
        { STD192_4_LMKCDEY,       {   28,     4096,      975, 16384, 131072,  64,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 971}, {1024, 4}} } },
        { STD192Q_LMKCDEY,        {   28,     4096,      909, 16384,  32768, 256,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 373}, {1024, 536}} } },
        { STD192Q_3_LMKCDEY,      {   28,     4096,      968, 16384,  65536,  32,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 959}, {1024, 9}} } },
        { STD192Q_4_LMKCDEY,      {   28,     4096,     1027, 16384, 131072, 128,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 1026}, {1024, 1}} } },
        { STD256_LMKCDEY,         {   27,     4096,     1147, 16384,  32768, 128,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 1010}, {512, 137}} } },
        { STD256_3_LMKCDEY,       {   27,     4096,     1290, 16384, 131072,  32,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 1273}, {512, 17}} } },
        { STD256_4_LMKCDEY,       {   27,     4096,     1362, 16384, 262144,  32,        64,  64,       40, UNIFORM_TERNARY,   3.19, {{64, 1356}, {128, 6}} } },
        { STD256Q_LMKCDEY,        {   26,     4096,     1282, 16384,  65536,  32,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 1234}, {512, 48}} } },
        { STD256Q_3_LMKCDEY,      {   26,     4096,     1357, 16384, 131072,  32,        32,  64,       40, UNIFORM_TERNARY,   3.19, {{32, 366}, {64, 991}} } },
        { STD256Q_4_LMKCDEY,      {   26,     4096,     1357, 16384, 131072,  64,        16,  64,       40, UNIFORM_TERNARY,   3.19, {{16, 1288}, {32, 69}} } },
        { LPF_STD128_LMKCDEY,     {   26,     2048,      609,  8192,  65536,  32,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 578}, {512, 31}} } },
        { LPF_STD128_3_LMKCDEY,   {   28,     4096,      647, 16384, 131072,  32,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 609}, {1024, 38}} } },
        { LPF_STD128_4_LMKCDEY,   {   28,     4096,      686, 16384, 262144,  64,        64,  64,       40, UNIFORM_TERNARY,   3.19, {{64, 192}, {128, 494}} } },
        { LPF_STD128Q_LMKCDEY,    {   25,     2048,      639,  8192,  65536,  32,        32,  64,       40, UNIFORM_TERNARY,   3.19, {{32, 485}, {128, 154}} } },
        { LPF_STD128Q_3_LMKCDEY,  {   28,     4096,      680, 16384, 131072,  32,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 646}, {1024, 34}} } },
        { LPF_STD128Q_4_LMKCDEY,  {   28,     4096,      721, 16384, 262144,  64,        64,  64,       40, UNIFORM_TERNARY,   3.19, {{64, 293}, {128, 428}} } },
        { LPF_STD192_LMKCDEY,     {   28,     4096,      920, 16384,  65536,  32,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 697}, {1024, 223}} } },
        { LPF_STD192_3_LMKCDEY,   {   28,     4096,      975, 16384, 131072,  64,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 963}, {1024, 12}} } },
        { LPF_STD192_4_LMKCDEY,   {   28,     4096,     1087, 16384, 524288, 128,        64,  64,       40, UNIFORM_TERNARY,   3.19, {{64, 1081}, {128, 6}} } },
        { LPF_STD192Q_LMKCDEY,    {   28,     4096,      968, 16384,  65536,  32,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 752}, {1024, 216}} } },
        { LPF_STD192Q_3_LMKCDEY,  {   28,     4096,     1027, 16384, 131072,  64,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 1021}, {1024, 6}} } },
        { LPF_STD192Q_4_LMKCDEY,  {   28,     4096,     1143, 16384, 524288,  32,        32,  64,       40, UNIFORM_TERNARY,   3.19, {{32, 530}, {64, 613}} } },
        { LPF_STD256_LMKCDEY,     {   27,     4096,     1219, 16384,  65536,  32,       128,  64,       40, UNIFORM_TERNARY,   3.19, {{128, 1183}, {512, 36}} } },
        { LPF_STD256_3_LMKCDEY,   {   27,     4096,     1362, 16384, 262144,  32,        64,  64,       40, UNIFORM_TERNARY,   3.19, {{64, 1346}, {128, 16}} } },
        { LPF_STD256_4_LMKCDEY,   {   28,     8192,     1433, 32768, 524288,  32,        64,  64,       40, UNIFORM_TERNARY,   3.19, {{64, 1231}, {128, 202}} } },
        { LPF_STD256Q_LMKCDEY,    {   26,     4096,     1282, 16384,  65536,  64,        64,  64,       40, UNIFORM_TERNARY,   3.19, {{64, 1197}, {128, 85}} } },
        { LPF_STD256Q_3_LMKCDEY,  {   26,     4096,     1357, 16384, 131072,  64,        16,  64,       40, UNIFORM_TERNARY,   3.19, {{16, 1257}, {32, 100}} } },
        { LPF_STD256Q_4_LMKCDEY,  {   28,     8192,     1506, 32768, 524288,  32,        64,  64,       40, UNIFORM_TERNARY,   3.19, {{64, 1343}, {128, 163}} } },
        { STD128_AP,              {   28,     2048,      488, 8192,   32768, 256,       128, 128,       10,        GAUSSIAN,   3.19, {{128, 298}, {1024, 190}} } },
        { STD128_3_AP,            {   26,     2048,      609, 8192,   65536, 256,       128, 128,       10, UNIFORM_TERNARY,   3.19, {{128, 608}, {512, 1}} } },
        { STD128_4_AP,            {   26,     2048,      647, 8192,  131072,  64,        32, 128,       10, UNIFORM_TERNARY,   3.19, {{32, 43}, {64, 604}} } },
        { STD128Q_AP,             {   27,     2048,      520, 8192,   32768, 256,       128, 128,       10,        GAUSSIAN,   3.19, {{128, 478}, {512, 42}} } },
        { STD128Q_3_AP,           {   25,     2048,      639, 2048,   65536,  64,        32, 128,       10, UNIFORM_TERNARY,   3.19, {{32, 629}, {128, 10}} } },
        { STD128Q_4_AP,           {   25,     2048,      680, 8192,  131072,  64,        16, 128,       10, UNIFORM_TERNARY,   3.19, {{16, 329}, {32, 351}} } },
        { STD192_AP,              {   28,     4096,      920, 1024,   65536,  32,       128,  32,       10, UNIFORM_TERNARY,   3.19, {{128, 789}, {1024, 131}} } },
        { STD192_3_AP,            {   28,     4096,      841, 16384,  131072,  64,        64,  32,       10,        GAUSSIAN,   3.19, {{64, 123}, {128, 718}} } },
        { STD192_4_AP,            {   28,     4096,      975, 16384,  131072,  64,        64,  32,       10, UNIFORM_TERNARY,   3.19, {{64, 143}, {128, 832}} } },
        { STD192Q_AP,             {   28,     4096,      968, 1024,   65536,  32,       128,  32,       10, UNIFORM_TERNARY,   3.19, {{128, 863}, {1024, 105}} } },
        { STD192Q_3_AP,           {   28,     4096,     1027, 2048,  131072,  32,       128,  32,       10, UNIFORM_TERNARY,   3.19, {{128, 1024}, {1024, 3}} } },
        { STD192Q_4_AP,           {   28,     4096,     1027, 16384,  131072,  64,        64,  32,       10, UNIFORM_TERNARY,   3.19, {{64, 223}, {128, 804}} } },
        { STD256_AP,              {   28,     4096,      962, 16384,   32768, 128,       128,  32,       10,        GAUSSIAN,   3.19, {{128, 949}, {1024, 13}} } },
        { STD256_3_AP,            {   27,     4096,     1290, 4096,  131072,  32,        64,   8,       10, UNIFORM_TERNARY,   3.19, {{64, 1033}, {128, 257}} } },
        { STD256_4_AP,            {   27,     4096,     1290, 16384,  131072,  64,        32,   8,       10, UNIFORM_TERNARY,   3.19, {{32, 992}, {64, 298}} } },
        { STD256Q_AP,             {   28,     4096,     1016, 16384,   32768, 128,       128,  32,       10,        GAUSSIAN,   3.19, {{128, 1015}, {1024, 1}} } },
        { STD256Q_3_AP,           {   26,     4096,     1357, 4096,  131072,  32,        16,   8,       10, UNIFORM_TERNARY,   3.19, {{16, 27}, {32, 1330}} } },
        { STD256Q_4_AP,           {   26,     4096,     1431, 16384,  262144,  32,        16,   8,       10, UNIFORM_TERNARY,   3.19, {{16, 1127}, {32, 304}} } },
        { LPF_STD128_AP,          {   26,     2048,      570, 8192,   32768, 256,       128, 128,       10, UNIFORM_TERNARY,   3.19, {{128, 561}, {512, 9}} } },
        { LPF_STD128_3_AP,        {   26,     2048,      647, 8192,  131072, 256,        64, 128,       10, UNIFORM_TERNARY,   3.19, {{64, 593}, {128, 54}} } },
        { LPF_STD128_4_AP,        {   26,     2048,      686, 8192,  262144,  32,        16, 128,       10, UNIFORM_TERNARY,   3.19, {{16, 200}, {32, 486}} } },
        { LPF_STD128Q_AP,         {   25,     2048,      598, 8192,   32768, 128,        32, 128,       10, UNIFORM_TERNARY,   3.19, {{32, 547}, {128, 51}} } },
        { LPF_STD128Q_3_AP,       {   25,     2048,      680, 8192,  131072,  64,        16, 128,       10, UNIFORM_TERNARY,   3.19, {{16, 227}, {32, 453}} } },
        { LPF_STD128Q_4_AP,       {   25,     2048,      680, 8192,  131072, 512,         4,  32,       10, UNIFORM_TERNARY,   3.19, {{4, 30}, {8, 650}} } },
        { LPF_STD192_AP,          {   28,     4096,      785, 16384,   65536,  64,        64,  32,       10,        GAUSSIAN,   3.19, {{64, 2}, {128, 783}} } },
        { LPF_STD192_3_AP,        {   28,     4096,      975, 4096,  131072,  64,        64,  32,       10, UNIFORM_TERNARY,   3.19, {{64, 258}, {128, 717}} } },
        { LPF_STD192_4_AP,        {   28,     4096,     1031, 16384,  262144,  32,        64,  32,       10, UNIFORM_TERNARY,   3.19, {{64, 809}, {128, 222}} } },
        { LPF_STD192Q_AP,         {   28,     4096,      968, 2048,   65536,  32,       128,  32,       10, UNIFORM_TERNARY,   3.19, {{128, 927}, {1024, 41}} } },
        { LPF_STD192Q_3_AP,       {   28,     4096,     1027, 16384,  131072,  64,       128,  32,       10, UNIFORM_TERNARY,   3.19, {{128, 1026}, {1024, 1}} } },
        { LPF_STD192Q_4_AP,       {   28,     4096,     1084, 16384,  262144,  32,        64,  32,       10, UNIFORM_TERNARY,   3.19, {{64, 890}, {128, 194}} } },
        { LPF_STD256_AP,          {   28,     4096,     1104, 16384,  131072,  64,        64,  32,       10,        GAUSSIAN,   3.19, {{64, 50}, {128, 1054}} } },
        { LPF_STD256_3_AP,        {   27,     4096,     1290, 16384,  131072,  64,        32,   8,       10, UNIFORM_TERNARY,   3.19, {{32, 774}, {64, 516}} } },
        { LPF_STD256_4_AP,        {   27,     4096,     1362, 16384,  262144,  32,        16,   8,       10, UNIFORM_TERNARY,   3.19, {{16, 725}, {32, 637}} } },
        { LPF_STD256Q_AP,         {   28,     4096,     1165, 16384,  131072,  32,        64,  32,       10,        GAUSSIAN,   3.19, {{64, 601}, {128, 564}} } },
        { LPF_STD256Q_3_AP,       {   26,     4096,     1357, 16384,  131072,  32,        16,   8,       10, UNIFORM_TERNARY,   3.19, {{16, 1248}, {32, 109}} } },
        { LPF_STD256Q_4_AP,       {   26,     4096,     1431, 16384,  262144,  32,         8,   8,       10, UNIFORM_TERNARY,   3.19, {{8, 1177}, {16, 254}} } },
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
