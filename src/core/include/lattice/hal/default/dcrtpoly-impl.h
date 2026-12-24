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
  Implementation of the integer lattice using double-CRT representations
 */

#ifndef SRC_CORE_INCLUDE_LATTICE_HAL_DEFAULT_DCRTPOLY_IMPL_H_
#define SRC_CORE_INCLUDE_LATTICE_HAL_DEFAULT_DCRTPOLY_IMPL_H_

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <initializer_list>
#include <limits>
#include <memory>
#include <ostream>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

#include "config_core.h"
#include "lattice/hal/default/dcrtpoly.h"
#include "lattice/hal/default/poly-impl.h"
#include "utils/exception.h"
#include "utils/inttypes.h"
#include "utils/parallel.h"
#include "utils/utilities-int.h"
#include "utils/utilities.h"

namespace lbcrypto {

template <typename VecType>
DCRTPolyImpl<VecType>::DCRTPolyImpl(const PolyLargeType& rhs,
                                    const std::shared_ptr<DCRTPolyImpl::Params>& params) noexcept
    : DCRTPolyImpl<VecType>::DCRTPolyImpl(params, rhs.GetFormat(), true) {
    const uint32_t rdim = rhs.GetLength();
    for (auto& v : m_vectors) {
        const auto& m = v.GetParams()->GetModulus();
        for (uint32_t i = 0; i < rdim; ++i)
            v[i] = rhs[i].Mod(m);
    }
}

template <typename VecType>
DCRTPolyImpl<VecType>& DCRTPolyImpl<VecType>::operator=(const PolyLargeType& rhs) noexcept {
    m_vectors.clear();
    m_vectors.reserve(m_params->GetParams().size());
    const uint32_t rdim = rhs.GetLength();
    for (const auto& p : m_params->GetParams()) {
        m_vectors.emplace_back(p, m_format, true);
        const auto& m = p->GetModulus();
        auto& v = m_vectors.back();
        for (uint32_t i = 0; i < rdim; ++i)
            v[i] = rhs[i].Mod(m);
    }
    return *this;
}

template <typename VecType>
DCRTPolyImpl<VecType>::DCRTPolyImpl(const PolyType& rhs, const std::shared_ptr<DCRTPolyImpl::Params>& params) noexcept
    : m_params{params}, m_format{rhs.GetFormat()} {
    const auto& p = params->GetParams();
    const uint32_t size = p.size();
    if (rhs.IsEmpty()) {
        m_vectors.resize(size, rhs);
        return;
    }
    m_vectors.reserve(size);
    m_vectors.push_back(rhs);
    for (uint32_t i = 1; i < size; ++i) {
        PolyType tmp(p[i], m_format);
        tmp.SetValues(NativeVector(rhs.GetValues(), p[i]->GetModulus()), m_format);
        m_vectors.push_back(std::move(tmp));
    }
}

template <typename VecType>
DCRTPolyImpl<VecType>& DCRTPolyImpl<VecType>::operator=(const PolyType& rhs) noexcept {
    m_format = rhs.GetFormat();
    m_vectors.clear();
    const auto& p = m_params->GetParams();
    const uint32_t size = p.size();
    if (rhs.IsEmpty()) {
        m_vectors.resize(size, rhs);
        return *this;
    }
    m_vectors.reserve(size);
    m_vectors.push_back(rhs);
    for (uint32_t i = 1; i < size; ++i) {
        PolyType tmp(p[i], rhs.GetFormat());
        tmp.SetValues(NativeVector(rhs.GetValues(), p[i]->GetModulus()), rhs.GetFormat());
        m_vectors.push_back(std::move(tmp));
    }
    return *this;
}

/* Construct using a tower of vectors.
 * The params and format for the DCRTPolyImpl will be derived from the towers */
template <typename VecType>
DCRTPolyImpl<VecType>::DCRTPolyImpl(const std::vector<DCRTPolyImpl::PolyType>& towers)
    : m_params{nullptr}, m_format{towers[0].GetFormat()}, m_vectors(towers) {
    std::vector<std::shared_ptr<ILNativeParams>> parms;
    parms.reserve(m_vectors.size());
    const auto cyclotomicOrder = m_vectors[0].GetCyclotomicOrder();
    for (const auto& v : m_vectors) {
        if (v.GetCyclotomicOrder() != cyclotomicOrder)
            OPENFHE_THROW("Polys provided to constructor must have the same ring dimension");
        parms.emplace_back(v.GetParams());
    }
    m_params = std::make_shared<DCRTPolyImpl::Params>(cyclotomicOrder, parms);
}

template <typename VecType>
DCRTPolyImpl<VecType>::DCRTPolyImpl(const DggType& dgg, const std::shared_ptr<DCRTPolyImpl::Params>& dcrtParams,
                                    Format format)
    : m_params{dcrtParams}, m_format{format} {
    const uint32_t rdim = m_params->GetRingDimension();
    const auto dggValues = dgg.GenerateIntVector(rdim);
    m_vectors.reserve(m_params->GetParams().size());
    for (auto& p : m_params->GetParams()) {
        NativeVector ildv(rdim, p->GetModulus(), lbcrypto::UninitializedTag{});
        if (dgg.GetStd() > p->GetModulus().ConvertToDouble()) {
            auto modulus = (p->GetModulus()).template ConvertToInt<int64_t>();
            for (uint32_t j = 0; j < rdim; ++j) {
                NativeInteger::SignedNativeInt k = (dggValues[j] % modulus);
                ildv[j] = (k < 0) ? p->GetModulus() - static_cast<NativeInteger>(-k) : static_cast<NativeInteger>(k);
            }
        } else {
            using NInt = typename NativeInteger::Integer;
            const NInt modv{p->GetModulus().template ConvertToInt<NInt>()};
            for (uint32_t j = 0; j < rdim; ++j) {
                const NInt x{static_cast<NInt>(dggValues[j])};
                const NInt negMask{NInt(0) - NInt(dggValues[j] < 0)};
                ildv[j] = NativeInteger(x + (modv & negMask));
            }
        }
        m_vectors.emplace_back(p);
        m_vectors.back().SetValues(std::move(ildv), Format::COEFFICIENT);
        m_vectors.back().SetFormat(m_format);
    }
}

template <typename VecType>
DCRTPolyImpl<VecType>::DCRTPolyImpl(DugType& dug, const std::shared_ptr<Params>& dcrtParams, Format format)
    : m_params{dcrtParams}, m_format{format} {
    m_vectors.reserve(m_params->GetParams().size());
    for (auto& p : m_params->GetParams()) {
        m_vectors.emplace_back(p);
        m_vectors.back().SetValues(NativeVector(dug.GenerateVector(p->GetRingDimension(), p->GetModulus())), m_format);
    }
}

template <typename VecType>
DCRTPolyImpl<VecType>::DCRTPolyImpl(const BugType& bug, const std::shared_ptr<Params>& dcrtParams, Format format)
    : m_params{dcrtParams}, m_format{format} {
    m_vectors.reserve(m_params->GetParams().size());
    bool first = true;
    DCRTPolyImpl<VecType>::PolyType ilvector(bug, m_params->GetParams()[0], Format::COEFFICIENT);
    for (auto& p : m_params->GetParams()) {
        if (!first)
            ilvector.SwitchModulus(p->GetModulus(), p->GetRootOfUnity(), 0, 0);
        m_vectors.push_back(ilvector);
        m_vectors.back().SetFormat(m_format);
        first = false;
    }
}

template <typename VecType>
DCRTPolyImpl<VecType>::DCRTPolyImpl(const TugType& tug, const std::shared_ptr<Params>& dcrtParams, Format format,
                                    uint32_t h)
    : m_params{dcrtParams}, m_format{format} {
    const uint32_t rdim = m_params->GetRingDimension();
    const auto tugValues = tug.GenerateIntVector(rdim, h);
    m_vectors.reserve(m_params->GetParams().size());
    for (auto& p : m_params->GetParams()) {
        NativeVector iltvs(rdim, p->GetModulus(), lbcrypto::UninitializedTag{});
        using NInt = typename NativeInteger::Integer;
        const NInt modv{p->GetModulus().template ConvertToInt<NInt>()};
        for (uint32_t j = 0; j < rdim; ++j) {
            const NInt x{static_cast<NInt>(static_cast<int64_t>(tugValues[j]))};
            const NInt negMask{NInt(0) - NInt(tugValues[j] < 0)};
            iltvs[j] = NativeInteger(x + (modv & negMask));
        }
        m_vectors.emplace_back(p);
        m_vectors.back().SetValues(std::move(iltvs), Format::COEFFICIENT);
        m_vectors.back().SetFormat(m_format);
    }
}

template <typename VecType>
DCRTPolyImpl<VecType> DCRTPolyImpl<VecType>::CloneWithNoise(const DiscreteGaussianGeneratorImpl<VecType>& dgg,
                                                            Format format) const {
    auto c{m_params->GetCyclotomicOrder()};
    const auto& m{m_params->GetModulus()};
    auto parm{std::make_shared<ILParamsImpl<Integer>>(c, m, 1)};
    DCRTPolyImpl<VecType>::PolyLargeType element(parm);
    // the samples are the coefficients of the noise polynomial, whatever format is requested
    element.SetValues(dgg.GenerateVector(c / 2, m), Format::COEFFICIENT);
    DCRTPolyImpl<VecType> result(m_params, Format::COEFFICIENT);
    result = element;
    result.SetFormat(format);
    return result;
}

template <typename VecType>
DCRTPolyImpl<VecType> DCRTPolyImpl<VecType>::CloneTowers(uint32_t startTower, uint32_t endTower) const {
    auto cycorder = m_params->GetCyclotomicOrder();
    auto params = std::make_shared<Params>(cycorder, m_params->GetParamPartition(startTower, endTower));
    auto res = DCRTPolyImpl(params, m_format, false);
    for (uint32_t i = startTower; i <= endTower; ++i)
        res.SetElementAtIndex(i - startTower, this->GetElementAtIndex(i));
    return res;
}

template <typename VecType>
std::vector<DCRTPolyImpl<VecType>> DCRTPolyImpl<VecType>::BaseDecompose(uint32_t baseBits, bool evalModeAnswer) const {
    auto bdV(CRTInterpolate().BaseDecompose(baseBits, false));
    std::vector<DCRTPolyImpl<VecType>> result;
    result.reserve(bdV.size());
    for (auto& dv : bdV) {
        result.emplace_back(dv, m_params);
        if (evalModeAnswer)
            result.back().SwitchFormat();
    }
    return result;
}

template <typename VecType>
std::vector<DCRTPolyImpl<VecType>> DCRTPolyImpl<VecType>::CRTDecompose(uint32_t baseBits) const {
    DCRTPolyImpl<VecType> cp(*this);
    cp.SwitchFormat();
    const DCRTPolyImpl<VecType>* coef = (m_format == Format::COEFFICIENT) ? this : &cp;
    const DCRTPolyImpl<VecType>* eval = (m_format == Format::COEFFICIENT) ? &cp : this;
    uint32_t size(m_vectors.size());

    if (baseBits == 0) {
        std::vector<DCRTPolyType> result(size);
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(size))
        for (uint32_t i = 0; i < size; ++i) {
            result[i] = DCRTPolyType((*eval).m_params, Format::EVALUATION, false);
            for (uint32_t k = 0; k < size; ++k) {
                if (i != k) {
                    DCRTPolyImpl::PolyType tmp((*coef).m_vectors[k].GetParams(), Format::COEFFICIENT);
                    tmp.SetValues(NativeVector((*coef).m_vectors[i].GetValues(), (*coef).m_vectors[k].GetModulus()),
                                  Format::COEFFICIENT);
                    tmp.SetFormat(Format::EVALUATION);
                    result[i].m_vectors[k] = std::move(tmp);
                }
            }
            result[i].m_vectors[i] = (*eval).m_vectors[i];
        }
        return result;
    }

    uint32_t nWindows{0};
    // used to store the number of digits for each small modulus
    std::vector<uint32_t> arrWindows(size);
    // creates an array of digits up to a certain tower
    for (uint32_t i = 0; i < size; ++i) {
        uint32_t nBits{m_vectors[i].GetModulus().GetLengthForBase(2)};
        uint32_t curWindows{nBits / baseBits};
        if (nBits % baseBits != 0)
            curWindows++;
        arrWindows[i] = nWindows;
        nWindows += curWindows;
    }
    std::vector<DCRTPolyType> result(nWindows);

#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(size))
    for (uint32_t i = 0; i < size; ++i) {
        auto decomposed = (*coef).m_vectors[i].BaseDecompose(baseBits, false);
        const uint32_t decomposedsize = decomposed.size();
        for (uint32_t j = 0; j < decomposedsize; ++j) {
            DCRTPolyImpl<VecType> currentDCRTPoly((*coef).m_params, Format::COEFFICIENT, false);
            for (uint32_t k = 0; k < size; ++k) {
                if (i != k) {
                    DCRTPolyImpl::PolyType tmp((*coef).m_vectors[k].GetParams(), Format::COEFFICIENT);
                    tmp.SetValues(NativeVector(decomposed[j].GetValues(), (*coef).m_vectors[k].GetModulus()),
                                  Format::COEFFICIENT);
                    currentDCRTPoly.m_vectors[k] = std::move(tmp);
                }
            }
            currentDCRTPoly.m_vectors[i] = std::move(decomposed[j]);
            currentDCRTPoly.SwitchFormat();
            result[j + arrWindows[i]] = std::move(currentDCRTPoly);
        }
    }
    return result;
}

template <typename VecType>
std::vector<DCRTPolyImpl<VecType>> DCRTPolyImpl<VecType>::PowersOfBase(uint32_t baseBits) const {
    // prepare for the calculations by gathering a big integer version of each of the little moduli
    std::vector<Integer> mods;
    mods.reserve(m_params->GetParams().size());
    for (auto& p : m_params->GetParams())
        mods.emplace_back(p->GetModulus());

    uint32_t nBits = m_params->GetModulus().GetLengthForBase(2);
    uint32_t nWindows = nBits / baseBits;
    if (nBits % baseBits != 0)
        ++nWindows;

    std::vector<DCRTPolyImpl<VecType>> result;
    result.reserve(nWindows);
    Integer twoPow(1);
    uint32_t size(m_vectors.size());
    for (uint32_t i = 0; i < nWindows; ++i) {
        DCRTPolyImpl<VecType> x(m_params, m_format);
        twoPow.LShiftEq(baseBits);
        for (uint32_t t = 0; t < size; ++t)
            x.m_vectors[t] = m_vectors[t] * twoPow.Mod(mods[t]).ConvertToInt();
        result.push_back(std::move(x));
    }
    return result;
}

template <typename VecType>
DCRTPolyImpl<VecType> DCRTPolyImpl<VecType>::AutomorphismTransform(uint32_t idx) const {
    DCRTPolyImpl<VecType> tmp(m_params, m_format);
    uint32_t size(m_vectors.size());
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(size))
    for (uint32_t i = 0; i < size; ++i)
        tmp.m_vectors[i] = m_vectors[i].AutomorphismTransform(idx);
    return tmp;
}

template <typename VecType>
DCRTPolyImpl<VecType> DCRTPolyImpl<VecType>::AutomorphismTransform(uint32_t idx,
                                                                   const std::vector<uint32_t>& vec) const {
    DCRTPolyImpl<VecType> tmp(m_params, m_format);
    uint32_t size(m_vectors.size());
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(size))
    for (uint32_t i = 0; i < size; ++i)
        tmp.m_vectors[i] = m_vectors[i].AutomorphismTransform(idx, vec);
    return tmp;
}

template <typename VecType>
DCRTPolyImpl<VecType> DCRTPolyImpl<VecType>::MultiplicativeInverse() const {
    DCRTPolyImpl<VecType> tmp(m_params, m_format);
    uint32_t size(m_vectors.size());
    // MultiplicativeInverse throws on non-invertible elements, and an exception cannot leave
    // an OpenMP region (the runtime terminates instead -- the "segfault" this pragma was once
    // disabled over). Record the failure inside the region and throw after it, preserving the
    // throwing contract the unit tests pin.
    int fail = 0;
#pragma omp parallel for reduction(| : fail) num_threads(OpenFHEParallelControls.GetThreadLimit(size))
    for (uint32_t i = 0; i < size; ++i) {
        try {
            tmp.m_vectors[i] = m_vectors[i].MultiplicativeInverse();
        } catch (...) {
            fail = 1;
        }
    }
    if (fail)
        OPENFHE_THROW("MultiplicativeInverse: a tower has a non-invertible element");
    return tmp;
}

template <typename VecType>
DCRTPolyImpl<VecType> DCRTPolyImpl<VecType>::Negate() const {
    DCRTPolyImpl<VecType> tmp(m_params, m_format);
    uint32_t size(m_vectors.size());
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(size))
    for (uint32_t i = 0; i < size; ++i)
        tmp.m_vectors[i] = m_vectors[i].Negate();
    return tmp;
}

template <typename VecType>
DCRTPolyImpl<VecType> DCRTPolyImpl<VecType>::operator-() const {
    return DCRTPolyImpl<VecType>(m_params, m_format, true) -= *this;
}

template <typename VecType>
DCRTPolyImpl<VecType> DCRTPolyImpl<VecType>::Minus(const DCRTPolyImpl& rhs) const {
    if (m_vectors.size() != rhs.m_vectors.size())
        OPENFHE_THROW("tower size mismatch; cannot subtract");
    DCRTPolyImpl<VecType> tmp(m_params, m_format);
    uint32_t size(m_vectors.size());
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(size))
    for (uint32_t i = 0; i < size; ++i)
        tmp.m_vectors[i] = m_vectors[i].Minus(rhs.m_vectors[i]);
    return tmp;
}

template <typename VecType>
DCRTPolyImpl<VecType>& DCRTPolyImpl<VecType>::operator+=(const DCRTPolyImpl& rhs) {
    uint32_t size(m_vectors.size());
    if (size > rhs.m_vectors.size())
        OPENFHE_THROW("tower size mismatch; cannot add");
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(size))
    for (uint32_t i = 0; i < size; ++i)
        m_vectors[i] += rhs.m_vectors[i];
    return *this;
}

template <typename VecType>
DCRTPolyImpl<VecType>& DCRTPolyImpl<VecType>::operator+=(const Integer& rhs) {
    NativeInteger val{rhs};
    uint32_t size(m_vectors.size());
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(size))
    for (uint32_t i = 0; i < size; ++i)
        m_vectors[i] += val;
    return *this;
}

template <typename VecType>
DCRTPolyImpl<VecType>& DCRTPolyImpl<VecType>::operator+=(const NativeInteger& rhs) {
    uint32_t size(m_vectors.size());
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(size))
    for (uint32_t i = 0; i < size; ++i)
        m_vectors[i] += rhs;
    return *this;
}

template <typename VecType>
DCRTPolyImpl<VecType>& DCRTPolyImpl<VecType>::operator-=(const DCRTPolyImpl& rhs) {
    uint32_t size(m_vectors.size());
    if (size > rhs.m_vectors.size())
        OPENFHE_THROW("tower size mismatch; cannot subtract");
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(size))
    for (uint32_t i = 0; i < size; ++i)
        m_vectors[i] -= rhs.m_vectors[i];
    return *this;
}

template <typename VecType>
DCRTPolyImpl<VecType>& DCRTPolyImpl<VecType>::operator-=(const Integer& rhs) {
    NativeInteger val{rhs};
    uint32_t size(m_vectors.size());
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(size))
    for (uint32_t i = 0; i < size; ++i)
        m_vectors[i] -= val;
    return *this;
}

template <typename VecType>
DCRTPolyImpl<VecType>& DCRTPolyImpl<VecType>::operator-=(const NativeInteger& rhs) {
    uint32_t size(m_vectors.size());
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(size))
    for (uint32_t i = 0; i < size; ++i)
        m_vectors[i] -= rhs;
    return *this;
}

template <typename VecType>
bool DCRTPolyImpl<VecType>::operator==(const DCRTPolyImpl& rhs) const {
    return ((m_format == rhs.m_format) && (m_params->GetCyclotomicOrder() == rhs.m_params->GetCyclotomicOrder()) &&
            (m_params->GetModulus() == rhs.m_params->GetModulus()) && (m_vectors.size() == rhs.m_vectors.size()) &&
            (m_vectors == rhs.m_vectors));
}

template <typename VecType>
DCRTPolyImpl<VecType>& DCRTPolyImpl<VecType>::operator=(std::initializer_list<uint64_t> rhs) noexcept {
    static constexpr DCRTPolyImpl::PolyType::Integer ZERO(0);
    const uint32_t llen = rhs.size();
    const uint32_t vlen = m_params->GetRingDimension();
    for (auto& v : m_vectors) {
        if (v.IsEmpty()) {
            NativeVector temp(vlen);
            temp.SetModulus(v.GetModulus());
            v.SetValues(std::move(temp), m_format);
        }
        for (uint32_t j = 0; j < vlen; ++j)
            v[j] = (j < llen) ? *(rhs.begin() + j) : ZERO;
    }
    return *this;
}

template <typename VecType>
DCRTPolyImpl<VecType>& DCRTPolyImpl<VecType>::operator=(std::initializer_list<std::string> rhs) noexcept {
    static constexpr DCRTPolyImpl::PolyType::Integer ZERO(0);
    const uint32_t llen = rhs.size();
    const uint32_t vlen = m_params->GetRingDimension();
    for (auto& v : m_vectors) {
        if (v.IsEmpty()) {
            NativeVector temp(vlen);
            temp.SetModulus(v.GetModulus());
            v.SetValues(std::move(temp), m_format);
        }
        for (uint32_t j = 0; j < vlen; ++j)
            v[j] = (j < llen) ? *(rhs.begin() + j) : ZERO;
    }
    return *this;
}

// Used only inside a Matrix object; so an allocator already initializes the values
template <typename VecType>
DCRTPolyImpl<VecType>& DCRTPolyImpl<VecType>::operator=(uint64_t val) noexcept {
    for (auto& v : m_vectors)
        v = val;
    m_format = Format::EVALUATION;
    return *this;
}

// Used only inside a Matrix object; so an allocator already initializes the values
template <typename VecType>
DCRTPolyImpl<VecType>& DCRTPolyImpl<VecType>::operator=(const std::vector<int64_t>& val) noexcept {
    for (auto& v : m_vectors) {
        if (v.IsEmpty()) {
            NativeVector temp(m_params->GetRingDimension());
            temp.SetModulus(v.GetModulus());
            v.SetValues(std::move(temp), m_format);
        }
        v = val;
    }
    m_format = Format::COEFFICIENT;
    return *this;
}

// Used only inside a Matrix object; so an allocator already initializes the values
template <typename VecType>
DCRTPolyImpl<VecType>& DCRTPolyImpl<VecType>::operator=(const std::vector<int32_t>& val) noexcept {
    for (auto& v : m_vectors) {
        if (v.IsEmpty()) {
            NativeVector temp(m_params->GetRingDimension());
            temp.SetModulus(v.GetModulus());
            v.SetValues(std::move(temp), m_format);
        }
        v = val;
    }
    m_format = Format::COEFFICIENT;
    return *this;
}

template <typename VecType>
DCRTPolyImpl<VecType> DCRTPolyImpl<VecType>::Plus(const Integer& rhs) const {
    NativeInteger val{rhs};
    DCRTPolyImpl<VecType> tmp(m_params, m_format);
    uint32_t size(m_vectors.size());
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(size))
    for (uint32_t i = 0; i < size; ++i)
        tmp.m_vectors[i] = m_vectors[i].Plus(val);
    return tmp;
}

template <typename VecType>
DCRTPolyImpl<VecType> DCRTPolyImpl<VecType>::Plus(const std::vector<Integer>& crtElement) const {
    DCRTPolyImpl<VecType> tmp(m_params, m_format);
    uint32_t size(m_vectors.size());
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(size))
    for (uint32_t i = 0; i < size; ++i)
        tmp.m_vectors[i] = m_vectors[i].Plus(NativeInteger(crtElement[i]));
    return tmp;
}

template <typename VecType>
DCRTPolyImpl<VecType> DCRTPolyImpl<VecType>::Minus(const Integer& rhs) const {
    NativeInteger val{rhs};
    DCRTPolyImpl<VecType> tmp(m_params, m_format);
    uint32_t size(m_vectors.size());
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(size))
    for (uint32_t i = 0; i < size; ++i)
        tmp.m_vectors[i] = m_vectors[i].Minus(val);
    return tmp;
}

template <typename VecType>
DCRTPolyImpl<VecType> DCRTPolyImpl<VecType>::Minus(const std::vector<Integer>& crtElement) const {
    DCRTPolyImpl<VecType> tmp(m_params, m_format);
    uint32_t size(m_vectors.size());
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(size))
    for (uint32_t i = 0; i < size; ++i)
        tmp.m_vectors[i] = m_vectors[i].Minus(NativeInteger(crtElement[i]));
    return tmp;
}

template <typename VecType>
DCRTPolyImpl<VecType> DCRTPolyImpl<VecType>::Times(const Integer& rhs) const {
    NativeInteger val{rhs};
    DCRTPolyImpl<VecType> tmp(m_params, m_format);
    uint32_t size(m_vectors.size());
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(size))
    for (uint32_t i = 0; i < size; ++i)
        tmp.m_vectors[i] = m_vectors[i].Times(val);
    return tmp;
}

template <typename VecType>
DCRTPolyImpl<VecType> DCRTPolyImpl<VecType>::Times(NativeInteger::SignedNativeInt rhs) const {
    DCRTPolyImpl<VecType> tmp(m_params, m_format);
    uint32_t size(m_vectors.size());
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(size))
    for (uint32_t i = 0; i < size; ++i)
        tmp.m_vectors[i] = m_vectors[i].Times(rhs);
    return tmp;
}

template <typename VecType>
DCRTPolyImpl<VecType> DCRTPolyImpl<VecType>::Times(const std::vector<Integer>& crtElement) const {
    DCRTPolyImpl<VecType> tmp(m_params, m_format);
    uint32_t size(m_vectors.size());
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(size))
    for (uint32_t i = 0; i < size; ++i)
        tmp.m_vectors[i] = m_vectors[i].Times(NativeInteger(crtElement[i]));
    return tmp;
}

template <typename VecType>
DCRTPolyImpl<VecType> DCRTPolyImpl<VecType>::Times(const std::vector<NativeInteger>& rhs) const {
    if (m_vectors.size() != rhs.size())
        OPENFHE_THROW("tower size mismatch; cannot multiply");
    DCRTPolyImpl<VecType> tmp(m_params, m_format);
    uint32_t size(m_vectors.size());
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(size))
    for (uint32_t i = 0; i < size; ++i)
        tmp.m_vectors[i] = m_vectors[i].Times(rhs[i]);
    return tmp;
}

template <typename VecType>
DCRTPolyImpl<VecType> DCRTPolyImpl<VecType>::TimesNoCheck(const std::vector<NativeInteger>& rhs) const {
    uint32_t vecSize = m_vectors.size() < rhs.size() ? m_vectors.size() : rhs.size();
    DCRTPolyImpl<VecType> tmp(m_params, m_format);
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(vecSize))
    for (uint32_t i = 0; i < vecSize; ++i)
        tmp.m_vectors[i] = m_vectors[i].Times(rhs[i]);
    return tmp;
}

template <typename VecType>
DCRTPolyImpl<VecType>& DCRTPolyImpl<VecType>::operator*=(const Integer& rhs) {
    NativeInteger val{rhs};
    uint32_t size(m_vectors.size());
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(size))
    for (uint32_t i = 0; i < size; ++i)
        m_vectors[i] *= val;
    return *this;
}

template <typename VecType>
DCRTPolyImpl<VecType>& DCRTPolyImpl<VecType>::operator*=(const NativeInteger& rhs) {
    uint32_t size(m_vectors.size());
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(size))
    for (uint32_t i = 0; i < size; ++i)
        m_vectors[i] *= rhs;
    return *this;
}

template <typename VecType>
void DCRTPolyImpl<VecType>::SetValuesToZero() {
    uint32_t size(m_vectors.size());
    for (uint32_t i = 0; i < size; ++i)
        m_vectors[i].SetValuesToZero();
}

template <typename VecType>
void DCRTPolyImpl<VecType>::SetValuesModSwitch(const DCRTPolyImpl& element, const NativeInteger& modulus) {
    uint32_t N(m_params->GetRingDimension());
    if (N != element.GetRingDimension())
        OPENFHE_THROW("Ring dimension mismatch.");
    if (element.m_vectors.size() != 1 || m_vectors.size() != 1)
        OPENFHE_THROW("Only implemented for DCRTPoly with one tower.");

    auto input{element.m_vectors[0]};
    input.SetFormat(Format::COEFFICIENT);
    NativeVector tmp(N);
    tmp.SetModulus(modulus);
    const NativeInteger Q{input.GetModulus()};
    for (uint32_t j = 0; j < N; ++j)
        tmp[j] = input[j].MultiplyAndRound(modulus, Q).Mod(modulus);
    m_vectors[0].SetValues(std::move(tmp), Format::COEFFICIENT);
}

template <typename VecType>
void DCRTPolyImpl<VecType>::AddILElementOne() {
    if (m_format != Format::EVALUATION)
        OPENFHE_THROW("Only available in EVALUATION format.");
    uint32_t size(m_vectors.size());
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(size))
    for (uint32_t i = 0; i < size; ++i)
        m_vectors[i].AddILElementOne();
}

template <typename VecType>
bool DCRTPolyImpl<VecType>::IsEmpty() const {
    for (auto& v : m_vectors) {
        if (!v.IsEmpty())
            return false;
    }
    return true;
}

template <typename VecType>
void DCRTPolyImpl<VecType>::DropLastElement() {
    if (m_vectors.size() == 0)
        OPENFHE_THROW("Input has no elements to drop.");
    if (m_vectors.size() == 1)
        OPENFHE_THROW("Removing last element of DCRTPoly renders it invalid.");
    m_vectors.resize(m_vectors.size() - 1);
    m_params = std::make_shared<Params>(*m_params, static_cast<uint32_t>(m_params->GetParams().size()) - 1);
}

template <typename VecType>
void DCRTPolyImpl<VecType>::DropLastElements(size_t i) {
    if (m_vectors.size() <= i)
        OPENFHE_THROW("Too few towers in input.");
    m_vectors.resize(m_vectors.size() - i);
    m_params = std::make_shared<Params>(*m_params, static_cast<uint32_t>(m_params->GetParams().size() - i));
}

// used for CKKS rescaling
// Computes round(x/q_l) as (x - [x]_{q_l}) * [q_l^{-1}]_{q_i}, where [x]_{q_l} is the
// centered representative produced by SwitchModulus (see RS(ct) in Sec. 3.2 of
// https://eprint.iacr.org/2018/931). The subtraction makes (x - [x]_{q_l}) exactly
// divisible by q_l, so one scalar multiplication per tower suffices.
template <typename VecType>
void DCRTPolyImpl<VecType>::DropLastElementAndScale(const std::vector<NativeInteger>& qlInvModq) {
    auto lastPoly(std::move(m_vectors.back()));
    lastPoly.SetFormat(Format::COEFFICIENT);
    this->DropLastElement();
    uint32_t size(m_vectors.size());

#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(size))
    for (uint32_t i = 0; i < size; ++i) {
        PolyType tmp(m_vectors[i].GetParams(), Format::COEFFICIENT);
        tmp.SetValues(NativeVector(lastPoly.GetValues(), m_vectors[i].GetModulus()), Format::COEFFICIENT);
        if (m_format == Format::EVALUATION)
            tmp.SwitchFormat();
        m_vectors[i] -= tmp;
        m_vectors[i] *= qlInvModq[i];
        if (m_format == Format::COEFFICIENT)
            m_vectors[i].SwitchFormat();
    }
    this->OverrideFormat(Format::EVALUATION);
}

template <typename VecType>
void DCRTPolyImpl<VecType>::DropLastElementsAndScale(const std::vector<std::vector<NativeInteger>>& qlInvModq,
                                                     uint32_t firstDropIdx, uint32_t levels) {
    if (levels == 0)
        return;
    if (levels == 1) {
        DropLastElementAndScale(qlInvModq.at(firstDropIdx));
        return;
    }
    const uint32_t sizeQl = m_vectors.size();
    if (levels >= sizeQl)
        OPENFHE_THROW("the number of towers to drop must be smaller than the number of towers.");
    if (qlInvModq.size() < firstDropIdx + levels)
        OPENFHE_THROW("too few modulus switching rows.");
    const uint32_t sizeQr = sizeQl - levels;

    // the k-th dropped tower is t = sizeQl - 1 - k; for every tower i below it, mul[k][i] = q_{t+1} ... q_{sizeQl-1}
    // mod q_i; scal[i] is the product of [q_t^{-1}]_{q_i} over the dropped towers above i
    std::vector<NativeInteger> moduli(sizeQl);
    for (uint32_t i = 0; i < sizeQl; ++i)
        moduli[i] = m_vectors[i].GetModulus();
    std::vector<NativeInteger> mul(levels * sizeQl);
    std::vector<NativeInteger> scal(sizeQl, NativeInteger(1));
    for (uint32_t k = 0; k < levels; ++k) {
        const uint32_t t = sizeQl - 1 - k;
        const auto& qlInv = qlInvModq[firstDropIdx + k];
        for (uint32_t i = 0; i < t; ++i) {
            const auto& qi = moduli[i];
            mul[k * sizeQl + i] =
                    (k == 0) ? NativeInteger(1) : mul[(k - 1) * sizeQl + i].ModMul(moduli[t + 1].Mod(qi), qi);
            scal[i].ModMulEq(qlInv[i], qi);
        }
    }

    std::vector<PolyType> xDropped(levels);
    for (uint32_t k = 0; k < levels; ++k)
        xDropped[k] = std::move(m_vectors[sizeQl - 1 - k]);
    this->DropLastElements(levels);
    std::vector<PolyType> num(sizeQl - 1);

#pragma omp parallel num_threads(OpenFHEParallelControls.GetThreadLimit(sizeQl - 1))
    {
#pragma omp for
        for (uint32_t k = 0; k < levels; ++k)
            xDropped[k].SetFormat(Format::COEFFICIENT);

        // the value of the k-th dropped tower is d = (x - n) * s mod q; its centered lift times mul[k][i] is
        // accumulated into the numerators of the towers below it
        for (uint32_t k = 0; k < levels; ++k) {
            const uint32_t t = sizeQl - 1 - k;
            PolyType& d = xDropped[k];
            if (k > 0) {
#pragma omp single
                {
                    d -= num[t];
                    d *= scal[t];
                }
            }
#pragma omp for
            for (uint32_t i = 0; i < t; ++i) {
                const auto& params = (i < sizeQr) ? m_vectors[i].GetParams() : xDropped[sizeQl - 1 - i].GetParams();
                PolyType lift(params, Format::COEFFICIENT);
                lift.SetValues(NativeVector(d.GetValues(), moduli[i]), Format::COEFFICIENT);
                if (k == 0)
                    num[i] = std::move(lift);
                else
                    num[i].MultAccEqNoCheck(lift, mul[k * sizeQl + i]);
            }
        }

        // one NTT per kept tower; (x_i - n_i) * s_i is computed as (n_i - x_i) * (q_i - s_i)
#pragma omp for
        for (uint32_t i = 0; i < sizeQr; ++i) {
            PolyType& n = num[i];
            n.SetFormat(Format::EVALUATION);
            m_vectors[i].SetFormat(Format::EVALUATION);
            n -= m_vectors[i];
            n *= (moduli[i] - scal[i]);
            m_vectors[i] = std::move(n);
        }
    }
    m_format = Format::EVALUATION;
}

/**
* Used for BGVrns modulus switching
* This function performs ModReduce on ciphertext element and private key
element. The algorithm computes ct' <- round( ct/qt ).

* Modulus reduction reduces a ciphertext from modulus q to a smaller modulus
q/qt where qt is generally the last moduli of the tower.
* ModReduce is written for DCRTPolyImpl and it drops the last tower while
updating the necessary parameters.

* The rounding is actually computed as a flooring by computing delta such that
delta = -ct mod qt and delta = 0 [t]

* The steps taken here are as follows:
* 1. compute delta <- -ct/ptm mod qt
* 2. compute delta <- ptm*delta in Z. E.g., all of delta's integer coefficients
can be in the range [-ptm*qt/2, ptm*qt/2).
* 3. let d' = c + delta mod q/qt. By construction, d' is divisible by qt and
congruent to 0 mod ptm.
* 4. output (d'/q') in R(q/q').
*
* @param t the plaintext modulus.
* @param tModqPrecon NTL-specific precomputations for [t]_{q_i}; not used by this implementation.
* @param negtInvModq precomputed value for [-t^{-1}]_{q_l}.
* @param negtInvModqPrecon NTL-specific precomputation for negtInvModq; not used by this implementation.
* @param qlInvModq precomputed values for [q_l^{-1}]_{q_i}.
* @param qlInvModqPrecon NTL-specific precomputations for qlInvModq; not used by this implementation.
*/
template <typename VecType>
void DCRTPolyImpl<VecType>::ModReduce(const NativeInteger& t, const std::vector<NativeInteger>& tModqPrecon,
                                      const NativeInteger& negtInvModq, const NativeInteger& negtInvModqPrecon,
                                      const std::vector<NativeInteger>& qlInvModq,
                                      const std::vector<NativeInteger>& qlInvModqPrecon) {
    DCRTPolyImpl::PolyType delta(m_vectors.back());
    delta.SetFormat(Format::COEFFICIENT);
    delta *= negtInvModq;
    this->DropLastElement();
    uint32_t size(m_vectors.size());

#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(size))
    for (uint32_t i = 0; i < size; ++i) {
        PolyType tmp(m_vectors[i].GetParams(), Format::COEFFICIENT);
        tmp.SetValues(NativeVector(delta.GetValues(), m_vectors[i].GetModulus()), Format::COEFFICIENT);
        if (m_format == Format::EVALUATION)
            tmp.SwitchFormat();
        m_vectors[i].MultAccEqNoCheck(tmp, t);
        m_vectors[i] *= qlInvModq[i];
    }
}

/*
 * This method applies Chinese Remainder Interpolation on a DCRTPoly
 * How the Algorithm works:
 * View the DCRTPoly as a (t = Number of Towers) x (r = ring Dimension) Matrix M.
 * Let qt denote the bigModulus (product of each tower moduli), qi denote the
 * modulus of a particular tower, and V be a BigVector of length r.
 * For j = 0 --> r-1, calculate
 * V[j] = Sigma(i = 0 --> t-1) { M(i,j) * qt/qi * [(qt/qi)^(-1) mod qi] } mod qt
 */
template <typename VecType>
typename DCRTPolyImpl<VecType>::PolyLargeType DCRTPolyImpl<VecType>::CRTInterpolate() const {
    if (m_format != Format::COEFFICIENT)
        OPENFHE_THROW("Only available in COEFFICIENT format.");

    const uint32_t t(m_vectors.size());
    const uint32_t r{m_params->GetRingDimension()};
    const Integer qt{m_params->GetModulus()};

#if defined(HAVE_INT128) && NATIVEINT == 64
    {
        // V[j] = Sigma_i y(i,j) * qt/qi - v(j) * qt, where y(i,j) = M(i,j) * [(qt/qi)^(-1) mod qi] mod qi
        // and v(j) = floor(Sigma_i y(i,j) / qi). The sum is assembled in 64-bit limbs; the
        // floating-point estimate of v(j) is corrected exactly, so V[j] ends in [0, qt).
        const std::vector<uint64_t> qtLimbs{qt.GetLimbs()};
        const size_t L{qtLimbs.size()};
        std::vector<uint64_t> qHat(L * t, 0);
        std::vector<NativeInteger> qHatInv(t), qHatInvPrecon(t);
        std::vector<double> qInv(t);
        std::vector<const NativeVector*> M(t);
        for (uint32_t i = 0; i < t; ++i) {
            const NativeInteger& qi{m_vectors[i].GetModulus()};
            const Integer qiBig{qi.ConvertToInt()};
            const Integer h{qt / qiBig};
            qHatInv[i] = NativeInteger(h.Mod(qiBig).template ConvertToInt<uint64_t>()).ModInverse(qi);
            qHatInvPrecon[i] = qHatInv[i].PrepModMulConst(qi);
            qInv[i] = 1.0 / qi.ConvertToDouble();
            const std::vector<uint64_t> hLimbs{h.GetLimbs()};
            for (size_t k = 0; k < hLimbs.size(); ++k)
                qHat[k * t + i] = hLimbs[k];
            M[i] = &m_vectors[i].GetValues();
        }
        const uint64_t* const qtl{qtLimbs.data()};

        VecType V(r, qt);
    #pragma omp parallel num_threads(OpenFHEParallelControls.GetThreadLimit(THREADS_CRT_BASIS_SWITCH))
        {
            std::vector<uint64_t> accv(L + 1), yv(t);
            uint64_t* const acc{accv.data()};
            uint64_t* const y{yv.data()};
    #pragma omp for
            for (uint32_t j = 0; j < r; ++j) {
                double f{0.0};
                for (uint32_t i = 0; i < t; ++i) {
                    const NativeInteger& qi{M[i]->GetModulus()};
                    y[i] = (*M[i])[j].ModMulFastConst(qHatInv[i], qi, qHatInvPrecon[i]).ConvertToInt();
                    f += static_cast<double>(static_cast<int64_t>(y[i])) * qInv[i];
                }
                uint128_t col{0};
                for (size_t k = 0; k < L; ++k) {
                    const uint64_t* const h{&qHat[k * t]};
                    uint64_t top{0};
                    for (uint32_t i = 0; i < t; ++i)
                        top += __builtin_add_overflow(col, static_cast<uint128_t>(y[i]) * h[i], &col);
                    acc[k] = static_cast<uint64_t>(col);
                    col = (col >> 64) | (static_cast<uint128_t>(top) << 64);
                }
                acc[L] = static_cast<uint64_t>(col);
                // acc -= v * qt; the top limb holds the sign afterwards
                const uint64_t v{static_cast<uint64_t>(f)};
                uint64_t carry{0}, borrow{0};
                for (size_t k = 0; k < L; ++k) {
                    const uint128_t p{static_cast<uint128_t>(v) * qtl[k] + carry};
                    carry = static_cast<uint64_t>(p >> 64);
                    const uint64_t s{static_cast<uint64_t>(p)};
                    const uint64_t d{acc[k] - s};
                    const uint64_t nb{static_cast<uint64_t>(acc[k] < s) | static_cast<uint64_t>(d < borrow)};
                    acc[k] = d - borrow;
                    borrow = nb;
                }
                acc[L] -= carry + borrow;
                while (static_cast<int64_t>(acc[L]) < 0) {
                    uint64_t c{0};
                    for (size_t k = 0; k < L; ++k) {
                        const uint128_t s{static_cast<uint128_t>(acc[k]) + qtl[k] + c};
                        acc[k] = static_cast<uint64_t>(s);
                        c = static_cast<uint64_t>(s >> 64);
                    }
                    acc[L] += c;
                }
                while (true) {
                    bool ge{acc[L] != 0};
                    if (!ge) {
                        size_t k{L};
                        while (k > 0 && acc[k - 1] == qtl[k - 1])
                            --k;
                        ge = (k == 0) || acc[k - 1] > qtl[k - 1];
                    }
                    if (!ge)
                        break;
                    uint64_t b{0};
                    for (size_t k = 0; k < L; ++k) {
                        const uint64_t d{acc[k] - qtl[k]};
                        const uint64_t nb{static_cast<uint64_t>(acc[k] < qtl[k]) | static_cast<uint64_t>(d < b)};
                        acc[k] = d - b;
                        b = nb;
                    }
                    acc[L] -= b;
                }
                V[j].SetLimbs(acc, L);
            }
        }

        // Setting the root of unity to ONE as the calculation is expensive and not required.
        DCRTPolyImpl<VecType>::PolyLargeType poly(std::make_shared<ILParamsImpl<Integer>>(2 * r, qt, 1));
        poly.SetValues(std::move(V), Format::COEFFICIENT);
        return poly;
    }
#endif

    Integer tmp1, tmp2;

    std::vector<Integer> multiplier;
    multiplier.reserve(t);
    for (uint32_t i = 0; i < t; ++i) {
        tmp1 = m_vectors[i].GetModulus().ConvertToInt();  // qi
        tmp2 = qt / tmp1;
        multiplier.emplace_back(tmp2.ModInverse(tmp1) * tmp2);  // qt/qi * [(qt/qi)^(-1) mod qi]
    }

    VecType V(r, qt);

#pragma omp parallel for private(tmp1) num_threads(OpenFHEParallelControls.GetThreadLimit(THREADS_CRT_BASIS_SWITCH))
    for (uint32_t j = 0; j < r; ++j) {
        for (uint32_t i = 0; i < t; ++i)
            V[j] += (tmp1 = m_vectors[i].GetValues()[j].ConvertToInt()) * multiplier[i];
        V[j].ModEq(qt);
    }

    // Setting the root of unity to ONE as the calculation is expensive and not required.
    DCRTPolyImpl<VecType>::PolyLargeType poly(std::make_shared<ILParamsImpl<Integer>>(2 * r, qt, 1));
    poly.SetValues(std::move(V), Format::COEFFICIENT);
    return poly;
}

/*
 * This method applies Chinese Remainder Interpolation on a
 * single element across all towers of a DCRTPolyImpl and produces
 * an Poly with zeros except at that single element
 */
template <typename VecType>
typename DCRTPolyImpl<VecType>::PolyLargeType DCRTPolyImpl<VecType>::CRTInterpolateIndex(uint32_t i) const {
    if (m_format != Format::COEFFICIENT)
        OPENFHE_THROW("Only available in COEFFICIENT format.");

    uint32_t r{m_params->GetRingDimension()};
    const Integer qt{m_params->GetModulus()};
    Integer tmp1, tmp2;
    VecType V(r, qt, 0);
    for (const auto& npoly : m_vectors) {
        tmp1 = npoly.GetModulus().ConvertToInt();  // qi
        tmp2 = qt / tmp1;
        tmp1 = tmp2.ModInverse(tmp1) * tmp2;  // qt/qi * [(qt/qi)^(-1) mod qi]
        const auto& Mi = npoly.GetValues();
        V[i] += tmp1 * (tmp2 = Mi[i].ConvertToInt());
    }

    V[i].ModEq(qt, qt.ComputeMu());

    // Setting the root of unity to ONE as the calculation is expensive and not required.
    DCRTPolyImpl<VecType>::PolyLargeType poly(std::make_shared<ILParamsImpl<Integer>>(2 * r, qt, 1));
    poly.SetValues(std::move(V), Format::COEFFICIENT);
    return poly;
}

template <typename VecType>
typename DCRTPolyImpl<VecType>::PolyType DCRTPolyImpl<VecType>::DecryptionCRTInterpolate(PlaintextModulus ptm) const {
    return this->CRTInterpolate().DecryptionCRTInterpolate(ptm);
}

template <typename VecType>
typename DCRTPolyImpl<VecType>::PolyType DCRTPolyImpl<VecType>::ToNativePoly() const {
    return this->CRTInterpolate().ToNativePoly();
}

template <typename VecType>
typename VecType::Integer DCRTPolyImpl<VecType>::GetWorkingModulus() const {
    typename VecType::Integer modulusQ = 1;
    for (const auto& p : m_params->GetParams())
        modulusQ.MulEq(p->GetModulus());
    return modulusQ;
}

template <typename VecType>
std::shared_ptr<typename DCRTPolyImpl<VecType>::Params> DCRTPolyImpl<VecType>::GetExtendedCRTBasis(
        const std::shared_ptr<Params>& paramsP) const {
    return std::make_shared<Params>(*m_params, static_cast<uint32_t>(m_vectors.size()), *paramsP,
                                    static_cast<uint32_t>(paramsP->GetParams().size()));
}

template <typename VecType>
void DCRTPolyImpl<VecType>::TimesQovert(const PolyType& m, const std::vector<NativeInteger>& tInvModq,
                                        const NativeInteger& t, const NativeInteger& NegQModt,
                                        const NativeInteger& NegQModtPrecon) {
    if (tInvModq.size() < m_vectors.size())
        OPENFHE_THROW("Sizes of vectors do not match.");
    uint32_t size(m_vectors.size());
    uint32_t ringDim(m_params->GetRingDimension());
    using NInt = NativeInteger::Integer;
    constexpr uint32_t top{NativeInteger::MaxBits() - 1};
    const NInt halfq{m.GetModulus().ConvertToInt() >> 1};
    NativeVector r(ringDim, t, lbcrypto::UninitializedTag{});
#if defined(__clang__) && defined(__x86_64__) && defined(__AVX2__)
    // clang with AVX2 takes the high half of the product in general registers, straight from memory; centring the
    // operand first would move it into a vector and back, so the product of the stored value is corrected instead
    const NInt tv{t.ConvertToInt()};
    const NInt qNegQModt{m.GetModulus().Mod(t).ModMul(NegQModt, t).ConvertToInt()};
    for (uint32_t ri = 0; ri < ringDim; ++ri) {
        const NInt neg{static_cast<NInt>(0) - ((halfq - m[ri].ConvertToInt()) >> top)};
        const NInt x{m[ri].ModMulFastConst(NegQModt, t, NegQModtPrecon).ConvertToInt() - (qNegQModt & neg)};
        r[ri] = NativeInteger(x + (tv & (static_cast<NInt>(0) - (x >> top))));
    }
#else
    const NInt diff{(m.GetModulus() - t).ConvertToInt()};
    for (uint32_t ri = 0; ri < ringDim; ++ri) {
        const NInt v{m[ri].ConvertToInt()};
        const NInt neg{static_cast<NInt>(0) - ((halfq - v) >> top)};
        r[ri] = NativeInteger(v - (diff & neg)).ModMulFastConst(NegQModt, t, NegQModtPrecon);
    }
#endif
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(size))
    for (uint32_t i = 0; i < size; ++i) {
        const NativeInteger q{m_vectors[i].GetModulus()};
        const NativeInteger tInvPrecon{tInvModq[i].PrepModMulConst(q)};
        for (uint32_t ri = 0; ri < ringDim; ++ri)
            m_vectors[i][ri] = r[ri].ModMulFastConst(tInvModq[i], q, tInvPrecon);
    }
}

template <typename VecType>
DCRTPolyImpl<VecType> DCRTPolyImpl<VecType>::ApproxSwitchCRTBasis(
        const std::shared_ptr<Params>& paramsQ, const std::shared_ptr<Params>& paramsP,
        const std::vector<NativeInteger>& QHatInvModq, const std::vector<NativeInteger>& QHatInvModqPrecon,
        const std::vector<std::vector<NativeInteger>>& QHatModp,
        const std::vector<DoubleNativeInt>& modpBarrettMu) const {
    DCRTPolyImpl<VecType> ans(paramsP, m_format, lbcrypto::UninitializedTag{});
    uint32_t sizeQ = (m_vectors.size() > paramsQ->GetParams().size()) ? paramsQ->GetParams().size() : m_vectors.size();
    uint32_t sizeP = ans.m_vectors.size();
    uint32_t ringDim = m_params->GetRingDimension();

    // every term y_i = [x_i * QHatInvModq[i]]_{q_i} is switched as its signed remainder in (-q_i/2, q_i/2],
    // written as [y_i + h_i]_{q_i} - h_i with h_i = floor(q_i/2);
    std::vector<NativeInteger> offset(sizeP, NativeInteger(0));
    for (uint32_t i = 0; i < sizeQ; ++i) {
        const NativeInteger hi(m_vectors[i].GetModulus() >> 1);
        for (uint32_t j = 0; j < sizeP; ++j) {
            const NativeInteger pj(ans.m_vectors[j].GetModulus());
            offset[j].ModAddEq(hi.Mod(pj).ModMul(QHatModp[i][j].Mod(pj), pj), pj);
        }
    }
#if defined(HAVE_INT128) && (NATIVEINT == 64)
    // the 128-bit sums run in parallel over the coefficients and serve teams of more than two threads; on one or two
    // threads the tower loops are faster up to this many source towers (measured; clang vectorizes them)
    #if defined(__clang__) && defined(__AVX512DQ__)
    static constexpr uint32_t towerPathMaxQ[2]{std::numeric_limits<uint32_t>::max(),
                                               std::numeric_limits<uint32_t>::max()};
    #elif defined(__clang__) && defined(__AVX2__)
    static constexpr uint32_t towerPathMaxQ[2]{16, 8};
    #else
    static constexpr uint32_t towerPathMaxQ[2]{5, 2};
    #endif
    const uint32_t threads =
            OpenFHEParallelControls.InParallelRegion() ?
                    1 :
                    OpenFHEParallelControls.ClampToThreadLimit(ApproxSwitchCRTBasisThreads(ringDim, sizeQ, sizeP));
    if (threads > 2 || sizeQ > towerPathMaxQ[threads - 1]) {
        // the shift by h_i is applied to x_i, before the multiplication by QHatInvModq[i]
        std::vector<uint64_t> shift(sizeQ);
        for (uint32_t i = 0; i < sizeQ; ++i) {
            const NativeInteger qi(m_vectors[i].GetModulus());
            shift[i] = (qi >> 1).ModMul(QHatInvModq[i].ModInverse(qi), qi).ConvertToInt<uint64_t>();
        }
        std::vector<DoubleNativeInt> sum0(sizeP);
        for (uint32_t j = 0; j < sizeP; ++j)
            sum0[j] = (NativeInteger(ans.m_vectors[j].GetModulus()) - offset[j]).ConvertToInt<uint64_t>();
        std::vector<DoubleNativeInt> sum(sizeP);
    #pragma omp parallel for firstprivate(sum) \
            num_threads(OpenFHEParallelControls.GetThreadLimit(ApproxSwitchCRTBasisThreads(ringDim, sizeQ, sizeP)))
        for (uint32_t ri = 0; ri < ringDim; ++ri) {
            for (uint32_t i = 0; i < sizeQ; ++i) {
                const auto& QHatModpi = QHatModp[i];
                const auto& qi = m_vectors[i].GetModulus();
                const auto xQHatInvModqi = NativeInteger(m_vectors[i][ri].template ConvertToInt<uint64_t>() + shift[i])
                                                   .ModMulFastConst(QHatInvModq[i], qi, QHatInvModqPrecon[i])
                                                   .ConvertToInt<uint64_t>();
                if (i == 0) {
                    for (uint32_t j = 0; j < sizeP; ++j)
                        sum[j] = sum0[j] + Mul128(xQHatInvModqi, QHatModpi[j].ConvertToInt<uint64_t>());
                } else {
                    for (uint32_t j = 0; j < sizeP; ++j)
                        sum[j] += Mul128(xQHatInvModqi, QHatModpi[j].ConvertToInt<uint64_t>());
                }
            }
            for (uint32_t j = 0; j < sizeP; ++j) {
                auto&& pj = ans.m_vectors[j].GetModulus().template ConvertToInt<uint64_t>();
                ans.m_vectors[j][ri] = BarrettUint128ModUint64(sum[j], pj, modpBarrettMu[j]);
            }
        }
        return ans;
    }
#endif
    for (uint32_t j = 0; j < sizeP; ++j) {
        const NativeInteger pj(ans.m_vectors[j].GetModulus());
        ans.m_vectors[j].SetValues(NativeVector(ringDim, pj, NativeInteger(0).ModSub(offset[j], pj)), m_format);
    }
    for (uint32_t i = 0; i < sizeQ; ++i) {
        NativeVector y(m_vectors[i].GetValues().ModMul(QHatInvModq[i]));
        y.ModAddEq(NativeInteger(m_vectors[i].GetModulus() >> 1));
        NativePoly xQHatInvModqi(m_vectors[i].GetParams(), m_format);
        xQHatInvModqi.SetValues(std::move(y), m_format);
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(sizeP))
        for (uint32_t j = 0; j < sizeP; ++j)
            ans.m_vectors[j].MultAccEqNoCheck(xQHatInvModqi, QHatModp[i][j]);
    }
    return ans;
}

template <typename VecType>
void DCRTPolyImpl<VecType>::ApproxModUp(const std::shared_ptr<Params>& paramsQ, const std::shared_ptr<Params>& paramsP,
                                        const std::shared_ptr<Params>& paramsQP,
                                        const std::vector<NativeInteger>& QHatInvModq,
                                        const std::vector<NativeInteger>& QHatInvModqPrecon,
                                        const std::vector<std::vector<NativeInteger>>& QHatModp,
                                        const std::vector<DoubleNativeInt>& modpBarrettMu) {
    // if input polynomial in evaluation representation, store for later use to reduce number of NTTs
    std::vector<DCRTPolyImpl::PolyType> polyInNTT;
    if (m_format == Format::EVALUATION) {
        polyInNTT = m_vectors;
        const uint32_t sizeQ = std::min<uint32_t>(m_vectors.size(), paramsQ->GetParams().size());
        this->SetFormat(Format::COEFFICIENT,
                        ApproxSwitchCRTBasisThreads(m_params->GetRingDimension(), sizeQ, paramsP->GetParams().size()));
    }

    auto partP = this->ApproxSwitchCRTBasis(paramsQ, paramsP, QHatInvModq, QHatInvModqPrecon, QHatModp, modpBarrettMu);

    if (polyInNTT.size() > 0)
        m_vectors = std::move(polyInNTT);

    uint32_t sizeQP = paramsQP->GetParams().size();
    m_vectors.reserve(sizeQP);
    m_vectors.insert(m_vectors.end(), std::make_move_iterator(partP.m_vectors.begin()),
                     std::make_move_iterator(partP.m_vectors.end()));

#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(sizeQP))
    for (uint32_t i = 0; i < sizeQP; ++i)
        m_vectors[i].SetFormat(Format::EVALUATION);
    m_format = Format::EVALUATION;
    m_params = paramsQP;
}

template <typename VecType>
DCRTPolyImpl<VecType> DCRTPolyImpl<VecType>::ApproxModDown(
        const std::shared_ptr<Params>& paramsQ, const std::shared_ptr<Params>& paramsP,
        const std::vector<NativeInteger>& PInvModq, const std::vector<NativeInteger>& PInvModqPrecon,
        const std::vector<NativeInteger>& PHatInvModp, const std::vector<NativeInteger>& PHatInvModpPrecon,
        const std::vector<std::vector<NativeInteger>>& PHatModq, const std::vector<DoubleNativeInt>& modqBarrettMu,
        const std::vector<NativeInteger>& tInvModp, const std::vector<NativeInteger>& tInvModpPrecon,
        const NativeInteger& t, const std::vector<NativeInteger>& tModqPrecon) const {
    DCRTPolyImpl<VecType> partP(paramsP, m_format);
    uint32_t sizeP = paramsP->GetParams().size();
    uint32_t sizeQ = m_vectors.size() - sizeP;

#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(sizeP))
    for (uint32_t j = 0; j < sizeP; ++j) {
        partP.m_vectors[j] = m_vectors[sizeQ + j];
        partP.m_vectors[j].SetFormat(Format::COEFFICIENT);
        // Multiply everything by -t^(-1) mod P (BGVrns only)
        if (t > 0)
            partP.m_vectors[j] *= tInvModp[j];
    }
    partP.OverrideFormat(Format::COEFFICIENT);
    partP = partP.ApproxSwitchCRTBasis(paramsP, paramsQ, PHatInvModp, PHatInvModpPrecon, PHatModq, modqBarrettMu);

    DCRTPolyImpl<VecType> ans(paramsQ, Format::EVALUATION);
    if (uint32_t diffQ = paramsQ->GetParams().size() - sizeQ; diffQ != 0)
        ans.DropLastElements(diffQ);

    // (x_i - X'_i) * P^{-1} is computed as (X'_i - x_i) * (q_i - [P^{-1}]_{q_i}), which is the same residue and
    // runs in place on the extended P part, so no temporary is allocated per tower. [P^{-1}]_{q_i} is a modular
    // inverse and so is never zero, which keeps q_i - [P^{-1}]_{q_i} a reduced residue.
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(sizeQ))
    for (uint32_t i = 0; i < sizeQ; ++i) {
        PolyType& x = partP.m_vectors[i];
        // Multiply everything by t mod Q (BGVrns only)
        if (t > 0)
            x *= t;
        x.SetFormat(Format::EVALUATION);
        x -= m_vectors[i];
        x *= (m_vectors[i].GetModulus() - PInvModq[i]);
        ans.m_vectors[i] = std::move(x);
    }
    return ans;
}

// The unfused result is (x_i - (X'_i + sum_k c_{k,i} [d_k]_{q_i})) * s_i, with c_{k,i} = P q_l ... q_{l-k+1}
// mod q_i and s_i = (P q_l ... q_{l-levels+1})^{-1} mod q_i; the numbered steps below assemble it in COEFFICIENT
// format. See DCRTPolyInterface::ApproxModDownAndScale for why this is bit-identical and what it costs.
template <typename VecType>
DCRTPolyImpl<VecType> DCRTPolyImpl<VecType>::ApproxModDownAndScale(
        const std::shared_ptr<Params>& paramsQl, const std::shared_ptr<Params>& paramsQlReduced,
        const std::shared_ptr<Params>& paramsP, const std::vector<NativeInteger>& PInvModq,
        const std::vector<NativeInteger>& PModq, const std::vector<NativeInteger>& PHatInvModp,
        const std::vector<NativeInteger>& PHatInvModpPrecon, const std::vector<std::vector<NativeInteger>>& PHatModq,
        const std::vector<DoubleNativeInt>& modqBarrettMu, const std::vector<std::vector<NativeInteger>>& qlInvModq,
        uint32_t firstDropIdx, uint32_t levels) const {
    if (m_format != Format::EVALUATION)
        OPENFHE_THROW("the input must be in EVALUATION format.");
    const uint32_t sizeP = paramsP->GetParams().size();
    const uint32_t sizeQl = m_vectors.size() - sizeP;
    if (levels == 0 || levels >= sizeQl)
        OPENFHE_THROW("the number of towers to drop must be between 1 and sizeQl - 1.");
    const uint32_t sizeQr = sizeQl - levels;
    if (paramsQl->GetParams().size() != sizeQl || paramsQlReduced->GetParams().size() != sizeQr)
        OPENFHE_THROW("inconsistent basis parameters.");
    if (qlInvModq.size() < firstDropIdx + levels)
        OPENFHE_THROW("too few modulus switching rows.");

    // 1. the P part and the towers to be dropped in COEFFICIENT format. Both are inverse transforms of input
    //    towers and neither feeds the other, so they share one parallel region; the INTT of a dropped tower
    //    replaces the NTT of X'_i that ApproxModDown would do.
    DCRTPolyImpl<VecType> num(paramsP, Format::COEFFICIENT);
    std::vector<PolyType> xDropped(levels);
    const uint32_t sizeIntt = sizeP + levels;
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(sizeIntt))
    for (uint32_t j = 0; j < sizeIntt; ++j) {
        PolyType& dst = (j < sizeP) ? num.m_vectors[j] : xDropped[j - sizeP];
        dst = m_vectors[(j < sizeP) ? (sizeQl + j) : (sizeQr + j - sizeP)];
        dst.SetFormat(Format::COEFFICIENT);
    }

    // 2. num.m_vectors[i] now holds the numerator n_i = X'_i (COEFFICIENT) for every tower of Q_l
    num = num.ApproxSwitchCRTBasis(paramsP, paramsQl, PHatInvModp, PHatInvModpPrecon, PHatModq, modqBarrettMu);

    // 3. sequential modulus switching: the value of the k-th dropped tower is d = (x - n) * s mod q; its centered
    //    lift is multiply-accumulated into the numerators of the lower towers with c_{k,i} (liftMul), and their
    //    scalars s_i (scal) absorb the inverse of the dropped modulus
    std::vector<NativeInteger> scal(PInvModq.begin(), PInvModq.begin() + sizeQl);
    std::vector<NativeInteger> liftMul(PModq.begin(), PModq.begin() + sizeQl);
    for (uint32_t k = 0; k < levels; ++k) {
        const uint32_t l = sizeQl - 1 - k;
        const auto& qlInv = qlInvModq[firstDropIdx + k];
        PolyType dropped(std::move(xDropped[l - sizeQr]));
        dropped -= num.m_vectors[l];
        dropped *= scal[l];
        // the modulus dropped at the previous step, which enters c_{k,i} for k > 0
        const NativeInteger qPrev = (k > 0) ? m_vectors[l + 1].GetModulus() : NativeInteger(0);
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(l))
        for (uint32_t i = 0; i < l; ++i) {
            const auto& qi = m_vectors[i].GetModulus();
            if (k > 0)
                liftMul[i].ModMulEq(qPrev.Mod(qi), qi);
            PolyType lift(m_vectors[i].GetParams(), Format::COEFFICIENT);
            lift.SetValues(NativeVector(dropped.GetValues(), qi), Format::COEFFICIENT);
            num.m_vectors[i].MultAccEqNoCheck(lift, liftMul[i]);
            scal[i].ModMulEq(qlInv[i], qi);
        }
    }

    // 4. one NTT per kept tower. (x_i - n_i) * s_i is computed as (n_i - x_i) * (q_i - s_i), which is the same
    //    residue and runs in place on the numerator, so no temporary is allocated per tower. s_i is a product of
    //    modular inverses and so is never zero, which keeps q_i - s_i a reduced residue.
    DCRTPolyImpl<VecType> ans(paramsQlReduced, Format::EVALUATION);
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(sizeQr))
    for (uint32_t i = 0; i < sizeQr; ++i) {
        PolyType& n = num.m_vectors[i];
        n.SetFormat(Format::EVALUATION);
        n -= m_vectors[i];
        n *= (m_vectors[i].GetModulus() - scal[i]);
        ans.m_vectors[i] = std::move(n);
    }
    return ans;
}

template <typename VecType>
DCRTPolyImpl<VecType> DCRTPolyImpl<VecType>::SwitchCRTBasis(const std::shared_ptr<Params>& paramsP,
                                                            const std::vector<NativeInteger>& QHatInvModq,
                                                            const std::vector<NativeInteger>& QHatInvModqPrecon,
                                                            const std::vector<std::vector<NativeInteger>>& QHatModp,
                                                            const std::vector<std::vector<NativeInteger>>& alphaQModp,
                                                            const std::vector<DoubleNativeInt>& modpBarrettMu,
                                                            const std::vector<double>& qInv) const {
    uint32_t sizeQ = m_vectors.size();
    uint32_t sizeP = paramsP->GetParams().size();

    std::vector<NativeInteger> xQHatInvModq(sizeQ);
    [[maybe_unused]] std::vector<NativeInteger> mu;
    mu.reserve(sizeP);
    for (const auto& p : paramsP->GetParams())
        mu.push_back(p->GetModulus().ComputeMu());

#if defined(HAVE_INT128) && NATIVEINT == 64
    DCRTPolyImpl<VecType> ans(paramsP, m_format, lbcrypto::UninitializedTag{});
#else
    DCRTPolyImpl<VecType> ans(paramsP, m_format, true);
#endif
    uint32_t ringDim = m_params->GetRingDimension();

#pragma omp parallel for firstprivate(xQHatInvModq) \
        num_threads(OpenFHEParallelControls.GetThreadLimit(THREADS_CRT_BASIS_SWITCH))
    for (uint32_t ri = 0; ri < ringDim; ++ri) {
        double nu{0.5};
        for (uint32_t i = 0; i < sizeQ; ++i) {
            const auto& qi = m_vectors[i].GetModulus();
            // computes [x_i (Q/q_i)^{-1}]_{q_i}
            xQHatInvModq[i] = m_vectors[i][ri].ModMulFastConst(QHatInvModq[i], qi, QHatInvModqPrecon[i]);
            // to keep track of the number of q-overflows
            nu += xQHatInvModq[i].ConvertToDouble() * qInv[i];
        }
        // alpha corresponds to the number of overflows, 0 <= static_cast<size_t>(nu) <= sizeQ
        const auto& alphaQModpri = alphaQModp[static_cast<size_t>(nu)];

        for (uint32_t j = 0; j < sizeP; ++j) {
            const auto& pj = ans.m_vectors[j].GetModulus();
            const auto& QHatModpj = QHatModp[j];
#if defined(HAVE_INT128) && NATIVEINT == 64
            DoubleNativeInt curValue = 0;
            for (uint32_t i = 0; i < sizeQ; ++i)
                curValue += Mul128(xQHatInvModq[i].ConvertToInt(), QHatModpj[i].ConvertToInt());
            const auto& curNativeValue =
                    NativeInteger(BarrettUint128ModUint64(curValue, pj.ConvertToInt(), modpBarrettMu[j]));
            ans.m_vectors[j][ri] = curNativeValue.ModSubFast(alphaQModpri[j], pj);
#else
            for (uint32_t i = 0; i < sizeQ; ++i)
                ans.m_vectors[j][ri].ModAddFastEq(xQHatInvModq[i].Mod(pj).ModMulFast(QHatModpj[i], pj, mu[j]), pj);
            ans.m_vectors[j][ri].ModSubFastEq(alphaQModpri[j], pj);
#endif
        }
    }
    return ans;
}

template <typename VecType>
void DCRTPolyImpl<VecType>::ExpandCRTBasis(const std::shared_ptr<Params>& paramsQP,
                                           const std::shared_ptr<Params>& paramsP,
                                           const std::vector<NativeInteger>& QHatInvModq,
                                           const std::vector<NativeInteger>& QHatInvModqPrecon,
                                           const std::vector<std::vector<NativeInteger>>& QHatModp,
                                           const std::vector<std::vector<NativeInteger>>& alphaQModp,
                                           const std::vector<DoubleNativeInt>& modpBarrettMu,
                                           const std::vector<double>& qInv, Format resultFormat) {
    // if input polynomial in evaluation representation, store for later use to reduce number of NTTs
    std::vector<DCRTPolyImpl::PolyType> polyInNTT;
    if (m_format == Format::EVALUATION) {
        polyInNTT = m_vectors;
        this->SetFormat(Format::COEFFICIENT, THREADS_CRT_BASIS_SWITCH);
    }

    auto partP =
            this->SwitchCRTBasis(paramsP, QHatInvModq, QHatInvModqPrecon, QHatModp, alphaQModp, modpBarrettMu, qInv);

    if ((resultFormat == Format::EVALUATION) && (polyInNTT.size() > 0))
        m_vectors = std::move(polyInNTT);

    uint32_t sizeQP = paramsQP->GetParams().size();
    m_vectors.reserve(sizeQP);
    m_vectors.insert(m_vectors.end(), std::make_move_iterator(partP.m_vectors.begin()),
                     std::make_move_iterator(partP.m_vectors.end()));

#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(sizeQP))
    for (uint32_t i = 0; i < sizeQP; ++i)
        m_vectors[i].SetFormat(resultFormat);
    m_format = resultFormat;
    m_params = paramsQP;
}

template <typename VecType>
void DCRTPolyImpl<VecType>::ExpandCRTBasisReverseOrder(const std::shared_ptr<Params>& paramsQP,
                                                       const std::shared_ptr<Params>& paramsP,
                                                       const std::vector<NativeInteger>& QHatInvModq,
                                                       const std::vector<NativeInteger>& QHatInvModqPrecon,
                                                       const std::vector<std::vector<NativeInteger>>& QHatModp,
                                                       const std::vector<std::vector<NativeInteger>>& alphaQModp,
                                                       const std::vector<DoubleNativeInt>& modpBarrettMu,
                                                       const std::vector<double>& qInv, Format resultFormat) {
    // if input polynomial in evaluation representation, store for later use to reduce number of NTTs
    std::vector<DCRTPolyImpl::PolyType> polyInNTT;
    if (m_format == Format::EVALUATION) {
        polyInNTT = m_vectors;
        this->SetFormat(Format::COEFFICIENT, THREADS_CRT_BASIS_SWITCH);
    }

    auto partP =
            this->SwitchCRTBasis(paramsP, QHatInvModq, QHatInvModqPrecon, QHatModp, alphaQModp, modpBarrettMu, qInv);

    if ((resultFormat == Format::EVALUATION) && (polyInNTT.size() > 0))
        m_vectors = std::move(polyInNTT);

    uint32_t sizeQP = paramsQP->GetParams().size();
    partP.m_vectors.reserve(sizeQP);
    partP.m_vectors.insert(partP.m_vectors.end(), std::make_move_iterator(m_vectors.begin()),
                           std::make_move_iterator(m_vectors.end()));
    m_vectors = std::move(partP.m_vectors);

#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(sizeQP))
    for (uint32_t i = 0; i < sizeQP; ++i)
        m_vectors[i].SetFormat(resultFormat);
    m_format = resultFormat;
    m_params = paramsQP;
}

template <typename VecType>
void DCRTPolyImpl<VecType>::FastExpandCRTBasisPloverQ(const Precomputations& precomputed) {
    auto partPl = this->ApproxSwitchCRTBasis(m_params, precomputed.paramsPl, precomputed.mPlQHatInvModq,
                                             precomputed.mPlQHatInvModqPrecon, precomputed.qInvModp,
                                             precomputed.modpBarrettMu);
    auto partQl = partPl.SwitchCRTBasis(precomputed.paramsQl, precomputed.PlHatInvModp, precomputed.PlHatInvModpPrecon,
                                        precomputed.PlHatModq, precomputed.alphaPlModq, precomputed.modqBarrettMu,
                                        precomputed.pInv);

    m_vectors = std::move(partQl.m_vectors);
    m_vectors.reserve(partQl.m_vectors.size() + partPl.m_vectors.size());
    m_vectors.insert(m_vectors.end(), std::make_move_iterator(partPl.m_vectors.begin()),
                     std::make_move_iterator(partPl.m_vectors.end()));
    m_params = precomputed.paramsQlPl;
}

template <typename VecType>
void DCRTPolyImpl<VecType>::ExpandCRTBasisQlHat(const std::shared_ptr<Params>& paramsQ,
                                                const std::vector<NativeInteger>& QlHatModq,
                                                const std::vector<NativeInteger>& QlHatModqPrecon,
                                                const uint32_t sizeQ) {
    uint32_t sizeQl(m_vectors.size());
    uint32_t ringDim(m_params->GetRingDimension());
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(sizeQl))
    for (uint32_t i = 0; i < sizeQl; ++i) {
        const NativeInteger& qi = m_vectors[i].GetModulus();
        const NativeInteger& QlHatModqi = QlHatModq[i];
        const NativeInteger& QlHatModqiPrecon = QlHatModqPrecon[i];
        for (uint32_t ri = 0; ri < ringDim; ++ri)
            m_vectors[i][ri].ModMulFastConstEq(QlHatModqi, qi, QlHatModqiPrecon);
    }
    m_vectors.resize(sizeQ);
    for (uint32_t i = sizeQl; i < sizeQ; ++i) {
        typename DCRTPolyImpl<VecType>::PolyType newvec(paramsQ->GetParams()[i], m_format, true);
        m_vectors[i] = std::move(newvec);
    }
    m_params = paramsQ;
}

template <typename VecType>
typename DCRTPolyImpl<VecType>::PolyType DCRTPolyImpl<VecType>::ScaleAndRound(
        const NativeInteger& t, const std::vector<NativeInteger>& tQHatInvModqDivqModt,
        const std::vector<NativeInteger>& tQHatInvModqDivqModtPrecon,
        const std::vector<NativeInteger>& tQHatInvModqBDivqModt,
        const std::vector<NativeInteger>& tQHatInvModqBDivqModtPrecon, const std::vector<double>& tQHatInvModqDivqFrac,
        const std::vector<double>& tQHatInvModqDivqBFrac) const {
    uint32_t ringDim = m_params->GetRingDimension();
    uint32_t sizeQ = m_vectors.size();
    // MSB of q_i
    auto qtmp = m_vectors[0].GetModulus();
    for (uint32_t i = 1; i < sizeQ; ++i) {
        if (m_vectors[i].GetModulus() > qtmp)
            qtmp = m_vectors[i].GetModulus();
    }
    uint32_t qMSB = qtmp.GetMSB();
    // MSB of t
    uint32_t tMSB = t.GetMSB();
    // MSB of sizeQ
    uint32_t sizeQMSB = GetMSB(sizeQ);

    DCRTPolyImpl::PolyType::Vector coefficients(ringDim, t.ConvertToInt());
    // For power of two t we can do modulo reduction easily
    if (IsPowerOfTwo(t.ConvertToInt())) {
        uint64_t tMinus1 = t.ConvertToInt() - 1;
        // The floating point error of \sum x_i*tQHatInvModqDivqFrac[i] has to stay
        // below 1/4. The message is encoded as round(Q*m/t), for which decryption is
        // correct for noise below Q/(2t) - 1/2 (Eq. (8) in https://eprint.iacr.org/2021/204).
        // Parameter generation keeps the noise below Q/(4t), half of that, as in Eq. (10)
        // of https://eprint.iacr.org/2018/117, so t*x/Q is within 1/4 of an integer.
        if (qMSB + 2 * sizeQMSB < 52) {
            // Here x_i < q_i < 2^{qMSB}, the fractions are in [0, 1), and every
            // product and every partial sum is rounded to a double with a relative
            // error of at most 2^{-53}. The partial sums grow up to sizeQ * q_i, so
            // the floating point error is bounded by
            // (2 * sizeQ + sizeQ * (sizeQ + 1) / 2) * q_i * 2^{-53}
            // < 2^{qMSB + 2 * sizeQMSB - 53} <= 1/4, and the rounding will be correct.
            // The bound is about one bit conservative on purpose: counting half-ulps, the
            // error is at most 1/8, half of the 1/4 that is needed, for every t.
            if ((qMSB + sizeQMSB + tMSB) < 63) {
                // No intermediate modulo reductions are needed in this case
                // we fit in 63 bits, so we can do multiplications and
                // additions without modulo reduction, and do modulo reduction
                // only once
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(THREADS_SCALE_TO_POLY))
                for (uint32_t ri = 0; ri < ringDim; ++ri) {
                    double floatSum = 0.5;
                    NativeInteger intSum = 0, tmp;
                    for (uint32_t i = 0; i < sizeQ; ++i) {
                        tmp = m_vectors[i][ri];

                        floatSum += tmp.ConvertToDouble() * tQHatInvModqDivqFrac[i];

                        // No intermediate modulo reductions are needed in this case
                        tmp.MulEqFast(tQHatInvModqDivqModt[i]);
                        intSum.AddEqFast(tmp);
                    }
                    intSum += static_cast<uint64_t>(floatSum);
                    // mod a power of two
                    coefficients[ri] = intSum.ConvertToInt() & tMinus1;
                }
            } else {
                // In case of qMSB + 2 * sizeQMSB >= 52 we decompose x_i in the basis
                // B=2^{qMSB/2} And split the sum \sum x_i*tQHatInvModqDivqFrac[i] to
                // the sum \sum xLo_i*tQHatInvModqDivqFrac[i] +
                // xHi_i*tQHatInvModqBDivqFrac[i] with also precomputed
                // tQHatInvModqBDivqFrac = Frac{t*QHatInv_i*B/q_i} In our settings q_i <
                // 2^60, so xLo_i, xHi_i < 2^30, and the same bound over the 2 * sizeQ
                // terms gives a floating point error below 2^{2 * sizeQMSB - 21}.
                // For sizeQ < 2^9 the error is below 1/4, and the rounding will be correct.
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(THREADS_SCALE_TO_POLY))
                for (uint32_t ri = 0; ri < ringDim; ++ri) {
                    double floatSum = 0.5;
                    NativeInteger intSum = 0, tmp;
                    for (uint32_t i = 0; i < sizeQ; ++i) {
                        tmp = m_vectors[i][ri];

                        floatSum += tmp.ConvertToDouble() * tQHatInvModqDivqFrac[i];

                        tmp.ModMulFastConstEq(tQHatInvModqDivqModt[i], t, tQHatInvModqDivqModtPrecon[i]);
                        intSum.AddEqFast(tmp);
                    }
                    intSum += static_cast<uint64_t>(floatSum);
                    // mod a power of two
                    coefficients[ri] = intSum.ConvertToInt() & tMinus1;
                }
            }
        } else {
            uint32_t qMSBHf = qMSB >> 1;
            if ((qMSBHf + tMSB + sizeQMSB) < 62) {
                // No intermediate modulo reductions are needed in this case
                // we fit in 62 bits, so we can do multiplications and
                // additions without modulo reduction, and do modulo reduction
                // only once
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(THREADS_SCALE_TO_POLY))
                for (uint32_t ri = 0; ri < ringDim; ++ri) {
                    double floatSum = 0.5;
                    NativeInteger intSum = 0;
                    NativeInteger tmpHi, tmpLo;
                    for (uint32_t i = 0; i < sizeQ; ++i) {
                        tmpLo = m_vectors[i][ri];
                        tmpHi = tmpLo.RShift(qMSBHf);
                        tmpLo.SubEqFast(tmpHi.LShift(qMSBHf));

                        floatSum += tmpLo.ConvertToDouble() * tQHatInvModqDivqFrac[i];
                        floatSum += tmpHi.ConvertToDouble() * tQHatInvModqDivqBFrac[i];

                        // No intermediate modulo reductions are needed in this case
                        tmpLo.MulEqFast(tQHatInvModqDivqModt[i]);
                        tmpHi.MulEqFast(tQHatInvModqBDivqModt[i]);
                        intSum.AddEqFast(tmpLo);
                        intSum.AddEqFast(tmpHi);
                    }
                    intSum += static_cast<uint64_t>(floatSum);
                    // mod a power of two
                    coefficients[ri] = intSum.ConvertToInt() & tMinus1;
                }
            } else {
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(THREADS_SCALE_TO_POLY))
                for (uint32_t ri = 0; ri < ringDim; ++ri) {
                    double floatSum = 0.5;
                    NativeInteger intSum = 0;
                    NativeInteger tmpHi, tmpLo;
                    for (uint32_t i = 0; i < sizeQ; ++i) {
                        tmpLo = m_vectors[i][ri];
                        tmpHi = tmpLo.RShift(qMSBHf);
                        tmpLo.SubEqFast(tmpHi.LShift(qMSBHf));

                        floatSum += tmpLo.ConvertToDouble() * tQHatInvModqDivqFrac[i];
                        floatSum += tmpHi.ConvertToDouble() * tQHatInvModqDivqBFrac[i];

                        tmpLo.ModMulFastConstEq(tQHatInvModqDivqModt[i], t, tQHatInvModqDivqModtPrecon[i]);
                        tmpHi.ModMulFastConstEq(tQHatInvModqBDivqModt[i], t, tQHatInvModqBDivqModtPrecon[i]);
                        intSum.AddEqFast(tmpLo);
                        intSum.AddEqFast(tmpHi);
                    }
                    intSum += static_cast<uint64_t>(floatSum);
                    // mod a power of two
                    coefficients[ri] = intSum.ConvertToInt() & tMinus1;
                }
            }
        }
    } else {
        // non-power of two: modular reduction is more expensive
        // the reduced terms are summed without reduction when the sum fits in 63 bits
        const bool lazySum = (tMSB + sizeQMSB) < 63;
        // The floating point error of \sum x_i*tQHatInvModqDivqFrac[i] has to stay
        // below 1/4. The message is encoded as round(Q*m/t), for which decryption is
        // correct for noise below Q/(2t) - 1/2 (Eq. (8) in https://eprint.iacr.org/2021/204).
        // Parameter generation keeps the noise below Q/(4t), half of that, as in Eq. (10)
        // of https://eprint.iacr.org/2018/117, so t*x/Q is within 1/4 of an integer.
        if (qMSB + 2 * sizeQMSB < 52) {
            // Here x_i < q_i < 2^{qMSB}, the fractions are in [0, 1), and every
            // product and every partial sum is rounded to a double with a relative
            // error of at most 2^{-53}. The partial sums grow up to sizeQ * q_i, so
            // the floating point error is bounded by
            // (2 * sizeQ + sizeQ * (sizeQ + 1) / 2) * q_i * 2^{-53}
            // < 2^{qMSB + 2 * sizeQMSB - 53} <= 1/4, and the rounding will be correct.
            // The bound is about one bit conservative on purpose: counting half-ulps, the
            // error is at most 1/8, half of the 1/4 that is needed, for every t.
            if ((qMSB + tMSB + sizeQMSB) < 52) {
                // No intermediate modulo reductions are needed in this case
                // we fit in 52 bits, so we can do multiplications and
                // additions without modulo reduction, and do modulo reduction
                // only once
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(THREADS_SCALE_TO_POLY))
                for (uint32_t ri = 0; ri < ringDim; ++ri) {
                    double floatSum = 0.0;
                    NativeInteger intSum = 0, tmp;
                    for (uint32_t i = 0; i < sizeQ; ++i) {
                        tmp = m_vectors[i][ri];

                        floatSum += tmp.ConvertToDouble() * tQHatInvModqDivqFrac[i];

                        // No intermediate modulo reductions are needed in this case
                        tmp.MulEqFast(tQHatInvModqDivqModt[i]);
                        intSum.AddEqFast(tmp);
                    }
                    // rounding
                    intSum += static_cast<uint64_t>(floatSum + 0.5);
                    coefficients[ri] = intSum.Mod(t);
                }
            } else {
                // In case of qMSB + 2 * sizeQMSB >= 52 we decompose x_i in the basis
                // B=2^{qMSB/2} And split the sum \sum x_i*tQHatInvModqDivqFrac[i] to
                // the sum \sum xLo_i*tQHatInvModqDivqFrac[i] +
                // xHi_i*tQHatInvModqBDivqFrac[i] with also precomputed
                // tQHatInvModqBDivqFrac = Frac{t*QHatInv_i*B/q_i} In our settings q_i <
                // 2^60, so xLo_i, xHi_i < 2^30, and the same bound over the 2 * sizeQ
                // terms gives a floating point error below 2^{2 * sizeQMSB - 21}.
                // For sizeQ < 2^9 the error is below 1/4, and the rounding will be correct.
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(THREADS_SCALE_TO_POLY))
                for (uint32_t ri = 0; ri < ringDim; ++ri) {
                    double floatSum{0.0};
                    NativeInteger intSum{0};
                    for (uint32_t i = 0; i < sizeQ; ++i) {
                        const auto& tmp = m_vectors[i][ri];
                        floatSum += tmp.ConvertToDouble() * tQHatInvModqDivqFrac[i];
                        const NativeInteger term =
                                tmp.ModMulFastConst(tQHatInvModqDivqModt[i], t, tQHatInvModqDivqModtPrecon[i]);
                        if (lazySum)
                            intSum.AddEqFast(term);
                        else
                            intSum.ModAddFastEq(term, t);
                    }
                    // rounding
                    intSum += static_cast<uint64_t>(floatSum + 0.5);
                    coefficients[ri] = intSum.Mod(t);
                }
            }
        } else {
            uint32_t qMSBHf = qMSB >> 1;
            if ((qMSBHf + tMSB + sizeQMSB) < 52) {
                // No intermediate modulo reductions are needed in this case
                // we fit in 52 bits, so we can do multiplications and
                // additions without modulo reduction, and do modulo reduction
                // only once
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(THREADS_SCALE_TO_POLY))
                for (uint32_t ri = 0; ri < ringDim; ++ri) {
                    double floatSum = 0.0;
                    NativeInteger intSum = 0;
                    NativeInteger tmpHi, tmpLo;
                    for (uint32_t i = 0; i < sizeQ; ++i) {
                        tmpLo = m_vectors[i][ri];
                        tmpHi = tmpLo.RShift(qMSBHf);
                        tmpLo.SubEqFast(tmpHi.LShift(qMSBHf));

                        floatSum += tmpLo.ConvertToDouble() * tQHatInvModqDivqFrac[i];
                        floatSum += tmpHi.ConvertToDouble() * tQHatInvModqDivqBFrac[i];

                        // No intermediate modulo reductions are needed in this case
                        tmpLo.MulEqFast(tQHatInvModqDivqModt[i]);
                        tmpHi.MulEqFast(tQHatInvModqBDivqModt[i]);
                        intSum.AddEqFast(tmpLo);
                        intSum.AddEqFast(tmpHi);
                    }
                    // rounding
                    intSum += static_cast<uint64_t>(floatSum + 0.5);
                    coefficients[ri] = intSum.Mod(t);
                }
            } else {
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(THREADS_SCALE_TO_POLY))
                for (uint32_t ri = 0; ri < ringDim; ++ri) {
                    double floatSum = 0.0;
                    NativeInteger intSum = 0;
                    NativeInteger tmpHi, tmpLo;
                    for (uint32_t i = 0; i < sizeQ; ++i) {
                        tmpLo = m_vectors[i][ri];
                        tmpHi = tmpLo.RShift(qMSBHf);
                        tmpLo.SubEqFast(tmpHi.LShift(qMSBHf));

                        floatSum += tmpLo.ConvertToDouble() * tQHatInvModqDivqFrac[i];
                        floatSum += tmpHi.ConvertToDouble() * tQHatInvModqDivqBFrac[i];

                        tmpLo.ModMulFastConstEq(tQHatInvModqDivqModt[i], t, tQHatInvModqDivqModtPrecon[i]);
                        tmpHi.ModMulFastConstEq(tQHatInvModqBDivqModt[i], t, tQHatInvModqBDivqModtPrecon[i]);
                        if (lazySum) {
                            intSum.AddEqFast(tmpLo);
                            intSum.AddEqFast(tmpHi);
                        } else {
                            intSum.ModAddFastEq(tmpLo, t);
                            intSum.ModAddFastEq(tmpHi, t);
                        }
                    }
                    // rounding
                    intSum += static_cast<uint64_t>(floatSum + 0.5);
                    coefficients[ri] = intSum.Mod(t);
                }
            }
        }
    }

    // Setting the root of unity to ONE as the calculation is expensive
    // It is assumed that no polynomial multiplications in evaluation
    // representation are performed after this
    DCRTPolyImpl::PolyType result(
            std::make_shared<DCRTPolyImpl::PolyType::Params>(m_params->GetCyclotomicOrder(), t.ConvertToInt(), 1));
    result.SetValues(std::move(coefficients), Format::COEFFICIENT);

    return result;
}

template <typename VecType>
DCRTPolyImpl<VecType> DCRTPolyImpl<VecType>::ApproxScaleAndRound(
        const std::shared_ptr<Params>& paramsP, const std::vector<std::vector<NativeInteger>>& tPSHatInvModsDivsModp,
        const std::vector<DoubleNativeInt>& modpBarretMu) const {
    DCRTPolyImpl<VecType> ans(paramsP, m_format, true);
    uint32_t sizeQP = m_vectors.size();
    uint32_t sizeP = ans.m_vectors.size();
    uint32_t sizeQ = sizeQP - sizeP;

    [[maybe_unused]] std::vector<NativeInteger> mu;
    mu.reserve(sizeP);
    for (const auto& p : paramsP->GetParams())
        mu.push_back(p->GetModulus().ComputeMu());

    // the residues of Q are taken as signed remainders, written as [x_i + h_i]_{q_i} - h_i with h_i = floor(q_i/2)
    std::vector<NativeInteger> half(sizeQ);
    std::vector<NativeInteger> offset(sizeP, NativeInteger(0));
    for (uint32_t i = 0; i < sizeQ; ++i) {
        half[i] = m_vectors[i].GetModulus() >> 1;
        for (uint32_t j = 0; j < sizeP; ++j) {
            const NativeInteger pj(ans.m_vectors[j].GetModulus());
            offset[j].ModAddEq(half[i].Mod(pj).ModMul(tPSHatInvModsDivsModp[j][i].Mod(pj), pj), pj);
        }
    }

    uint32_t ringDim = m_params->GetRingDimension();
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(THREADS_CRT_BASIS_SWITCH))
    for (uint32_t ri = 0; ri < ringDim; ++ri) {
        for (uint32_t j = 0; j < sizeP; ++j) {
            const auto& pj = ans.m_vectors[j].GetModulus();
            const auto& tPSHatInvModsDivsModpj = tPSHatInvModsDivsModp[j];
            const NativeInteger start(NativeInteger(0).ModSub(offset[j], pj));
#if defined(HAVE_INT128) && NATIVEINT == 64
            DoubleNativeInt curValue = start.ConvertToInt<uint64_t>();
            for (uint32_t i = 0; i < sizeQ; ++i) {
                const NativeInteger xi(m_vectors[i][ri].ModAddFast(half[i], m_vectors[i].GetModulus()));
                curValue += Mul128(xi.ConvertToInt(), tPSHatInvModsDivsModpj[i].ConvertToInt());
            }
            const NativeInteger& xi = m_vectors[sizeQ + j][ri];
            curValue += Mul128(xi.ConvertToInt(), tPSHatInvModsDivsModpj[sizeQ].ConvertToInt());

            ans.m_vectors[j][ri] = BarrettUint128ModUint64(curValue, pj.ConvertToInt(), modpBarretMu[j]);
#else
            ans.m_vectors[j][ri] = start;
            for (uint32_t i = 0; i < sizeQ; ++i) {
                const NativeInteger xi(m_vectors[i][ri].ModAddFast(half[i], m_vectors[i].GetModulus()));
                ans.m_vectors[j][ri].ModAddFastEq(xi.ModMul(tPSHatInvModsDivsModpj[i], pj, mu[j]), pj);
            }
            const NativeInteger& xi = m_vectors[sizeQ + j][ri];
            ans.m_vectors[j][ri].ModAddFastEq(xi.ModMul(tPSHatInvModsDivsModpj[sizeQ], pj, mu[j]), pj);
#endif
        }
    }
    return ans;
}

template <typename VecType>
DCRTPolyImpl<VecType> DCRTPolyImpl<VecType>::ScaleAndRound(
        const std::shared_ptr<Params>& paramsOutput,
        const std::vector<std::vector<NativeInteger>>& tOSHatInvModsDivsModo,
        const std::vector<double>& tOSHatInvModsDivsFrac, const std::vector<DoubleNativeInt>& modoBarretMu) const {
    if constexpr (NATIVEINT == 32)
        OPENFHE_THROW("Use of ScaleAndRound with NATIVEINT == 32 may lead to overflow");

#if defined(HAVE_INT128) && NATIVEINT == 64
    DCRTPolyImpl<VecType> ans(paramsOutput, m_format, lbcrypto::UninitializedTag{});
#else
    DCRTPolyImpl<VecType> ans(paramsOutput, m_format, true);
#endif
    uint32_t ringDim = m_params->GetRingDimension();
    uint32_t sizeQP = m_vectors.size();
    uint32_t sizeO = ans.m_vectors.size();
    uint32_t sizeI = sizeQP - sizeO;
    uint32_t inputIndex = 0;
    uint32_t outputIndex = 0;

    if (paramsOutput->GetParams()[0]->GetModulus() == m_params->GetParams()[0]->GetModulus()) {
        // If the output modulus is Q, then the input index refers to the values (mod p_j), shifted by sizeQ.
        inputIndex = sizeO;
    } else {
        // If the output modulus is P, then the output index refers to the values (mod p_j), shifted by sizeQ.
        outputIndex = sizeI;
    }

    std::vector<NativeInteger> mu;
    mu.reserve(sizeO);
    for (const auto& p : paramsOutput->GetParams())
        mu.push_back(p->GetModulus().ComputeMu());

#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(THREADS_CRT_BASIS_SWITCH))
    for (uint32_t ri = 0; ri < ringDim; ++ri) {
        double nu = 0.5;
        for (uint32_t i = 0; i < sizeI; ++i) {
            // possible loss of precision if modulus greater than 2^53 + 1
            const NativeInteger& xi = m_vectors[i + inputIndex][ri];
            nu += tOSHatInvModsDivsFrac[i] * xi.ConvertToDouble();
        }
#if defined(HAVE_INT128) && NATIVEINT == 64
        if (isConvertableToNativeInt(nu)) {
            NativeInteger alpha = static_cast<BasicInteger>(nu);
            for (uint32_t j = 0; j < sizeO; ++j) {
                const auto& tOSHatInvModsDivsModoj = tOSHatInvModsDivsModo[j];
                DoubleNativeInt curValue{0};
                for (uint32_t i = 0; i < sizeI; ++i) {
                    const NativeInteger& xi = m_vectors[i + inputIndex][ri];
                    curValue += Mul128(xi.ConvertToInt(), tOSHatInvModsDivsModoj[i].ConvertToInt());
                }
                const NativeInteger& xi = m_vectors[outputIndex + j][ri];
                curValue += Mul128(xi.ConvertToInt(), tOSHatInvModsDivsModoj[sizeI].ConvertToInt());

                const NativeInteger& oj = paramsOutput->GetParams()[j]->GetModulus();
                auto&& curNativeValue = BarrettUint128ModUint64(curValue, oj.ConvertToInt(), modoBarretMu[j]);

                auto curAlpha{alpha};
                if (alpha >= oj)
                    curAlpha = alpha.Mod(oj, mu[j]);
                ans.m_vectors[j][ri] = NativeInteger(curNativeValue).ModAddFast(curAlpha, oj);
            }
        } else {
            auto alpha = static_cast<DoubleNativeInt>(nu);
            for (uint32_t j = 0; j < sizeO; ++j) {
                const auto& tOSHatInvModsDivsModoj = tOSHatInvModsDivsModo[j];
                DoubleNativeInt curValue{0};
                for (uint32_t i = 0; i < sizeI; ++i) {
                    const NativeInteger& xi = m_vectors[i + inputIndex][ri];
                    curValue += Mul128(xi.ConvertToInt(), tOSHatInvModsDivsModoj[i].ConvertToInt());
                }
                const NativeInteger& xi = m_vectors[outputIndex + j][ri];
                curValue += Mul128(xi.ConvertToInt(), tOSHatInvModsDivsModoj[sizeI].ConvertToInt());

                const NativeInteger& oj = paramsOutput->GetParams()[j]->GetModulus();
                auto&& curNativeValue = BarrettUint128ModUint64(curValue, oj.ConvertToInt(), modoBarretMu[j]);

                ans.m_vectors[j][ri] =
                        NativeInteger(curNativeValue)
                                .ModAddFast(BarrettUint128ModUint64(alpha, oj.ConvertToInt(), modoBarretMu[j]), oj);
            }
        }
#else
        if (isConvertableToNativeInt(nu)) {
            NativeInteger alpha = static_cast<BasicInteger>(nu);
            for (uint32_t j = 0; j < sizeO; ++j) {
                const auto& tOSHatInvModsDivsModoj = tOSHatInvModsDivsModo[j];
                const auto& oj = ans.m_vectors[j].GetModulus();
                auto& curValue = ans.m_vectors[j][ri];
                for (uint32_t i = 0; i < sizeI; i++) {
                    const auto& xi = m_vectors[i + inputIndex][ri];
                    curValue.ModAddFastEq(xi.ModMul(tOSHatInvModsDivsModoj[i], oj, mu[j]), oj);
                }
                const auto& xi = m_vectors[outputIndex + j][ri];
                curValue.ModAddFastEq(xi.ModMul(tOSHatInvModsDivsModoj[sizeI], oj, mu[j]), oj);
                curValue.ModAddFastEq(alpha >= oj ? alpha.Mod(oj, mu[j]) : alpha, oj);
            }
        } else {
            int exp;
            double mant = std::frexp(nu, &exp);
            NativeInteger mantissa = static_cast<BasicInteger>(mant * (1ULL << 53));
            NativeInteger exponent = static_cast<BasicInteger>(1ULL << (exp - 53));
            for (uint32_t j = 0; j < sizeO; j++) {
                const auto& tOSHatInvModsDivsModoj = tOSHatInvModsDivsModo[j];
                const auto& oj = ans.m_vectors[j].GetModulus();
                auto& curValue = ans.m_vectors[j][ri];
                for (uint32_t i = 0; i < sizeI; i++) {
                    const auto& xi = m_vectors[i + inputIndex][ri];
                    curValue.ModAddFastEq(xi.ModMul(tOSHatInvModsDivsModoj[i], oj, mu[j]), oj);
                }
                const auto& xi = m_vectors[outputIndex + j][ri];
                curValue.ModAddFastEq(xi.ModMul(tOSHatInvModsDivsModoj[sizeI], oj, mu[j]), oj);
                curValue.ModAddFastEq(exponent.ModMul(mantissa, oj, mu[j]), oj);
            }
        }
#endif
    }
    return ans;
}

template <typename VecType>
typename DCRTPolyImpl<VecType>::PolyType DCRTPolyImpl<VecType>::ScaleAndRound(
        const std::vector<NativeInteger>& moduliQ, const NativeInteger& t, const NativeInteger& tgamma,
        const std::vector<NativeInteger>& tgammaQHatModq, const std::vector<NativeInteger>& tgammaQHatModqPrecon,
        const std::vector<NativeInteger>& negInvqModtgamma,
        const std::vector<NativeInteger>& negInvqModtgammaPrecon) const {
    constexpr uint64_t gammaHalf = 1 << 25;

    uint32_t ringDim = m_params->GetRingDimension();
    uint32_t sizeQ = m_vectors.size();
    DCRTPolyImpl::PolyType::Vector coefficients(ringDim, t.ConvertToInt());

#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(THREADS_CRT_BASIS_SWITCH))
    for (uint32_t k = 0; k < ringDim; ++k) {
        // tgamma = t*2^26 has to have fewer bits than NativeInteger; CryptoParametersBFVRNS rejects larger t
        NativeInteger s = gammaHalf;
        for (uint32_t i = 0; i < sizeQ; ++i) {
            // xi*t*gamma*(q/qi)^-1 mod qi
            // -tmp/qi mod gamma*t
            const NativeInteger& qi = moduliQ[i];
            s.ModAddFastEq(m_vectors[i][k]
                                   .ModMulFastConst(tgammaQHatModq[i], qi, tgammaQHatModqPrecon[i])
                                   .ModMulFastConst(negInvqModtgamma[i], tgamma, negInvqModtgammaPrecon[i]),
                           tgamma);
        }

        // shift by log(gamma) to get the result
        coefficients[k] = s >> 26;
    }

    DCRTPolyImpl::PolyType result(
            std::make_shared<DCRTPolyImpl::PolyType::Params>(m_params->GetCyclotomicOrder(), t.ConvertToInt(), 1));
    result.SetValues(std::move(coefficients), Format::COEFFICIENT);

    return result;
}

template <typename VecType>
void DCRTPolyImpl<VecType>::ScaleAndRoundPOverQ(const std::shared_ptr<Params>& paramsQ,
                                                const std::vector<NativeInteger>& pInvModq) {
    m_params = paramsQ;

    const uint32_t sizeQ = m_vectors.size() - 1;
    const auto& lastPoly = m_vectors.back();

#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(sizeQ))
    for (uint32_t i = 0; i < sizeQ; ++i) {
        auto tmp = lastPoly;
        tmp.SwitchModulus(m_vectors[i].GetModulus(), m_vectors[i].GetRootOfUnity(), 0, 0);
        m_vectors[i] -= tmp;
        m_vectors[i] *= pInvModq[i];
    }
    m_vectors.resize(sizeQ);
}

// Input: dcrtpoly in basis Q
// Output: dcrtpoly in base QBsk = {B U msk}
template <typename VecType>
void DCRTPolyImpl<VecType>::FastBaseConvqToBskMontgomery(
        const std::shared_ptr<Params>& paramsQBsk, const std::vector<NativeInteger>& moduliQ,
        const std::vector<NativeInteger>& moduliBsk, const std::vector<DoubleNativeInt>& modbskBarrettMu,
        const std::vector<NativeInteger>& mtildeQHatInvModq, const std::vector<NativeInteger>& mtildeQHatInvModqPrecon,
        const std::vector<std::vector<NativeInteger>>& QHatModbsk, const std::vector<uint64_t>& QHatModmtilde,
        const std::vector<NativeInteger>& QModbsk, const std::vector<NativeInteger>& QModbskPrecon,
        uint64_t negQInvModmtilde, const std::vector<NativeInteger>& mtildeInvModbsk,
        const std::vector<NativeInteger>& mtildeInvModbskPrecon) {
    constexpr uint64_t mtilde = (uint64_t)1 << 16;
    constexpr uint64_t mtilde_half = mtilde >> 1;
    constexpr uint64_t mtilde_minus_1 = mtilde - 1;

    // if input polynomial in evaluation representation, store for later use to reduce number of NTTs
    std::vector<DCRTPolyImpl::PolyType> polyInNTT;
    if (m_format == Format::EVALUATION) {
        polyInNTT = m_vectors;
        this->SetFormat(Format::COEFFICIENT);
    }

    m_params = paramsQBsk;
    uint32_t numQ(moduliQ.size());
    uint32_t numBsk(moduliBsk.size());
    uint32_t numQBsk(m_params->GetParams().size());
    uint32_t n(m_params->GetRingDimension());

    m_vectors.reserve(numQBsk);
    for (uint32_t j = 0; j < numBsk; ++j)
        m_vectors.emplace_back(m_params->GetParams()[numQ + j], m_format, true);

    [[maybe_unused]] std::vector<NativeInteger> mu;
    mu.reserve(numBsk);
    for (const auto& q : moduliBsk)
        mu.push_back(q.ComputeMu());

    // first we twist xi by mtilde*(q/qi)^-1 mod qi
    std::vector<NativeInteger> ximtildeQHatModqi(n * numQ);
    std::vector<uint64_t> result_mtilde(n, 0);
    for (uint32_t i = 0; i < numQ; ++i) {
        const auto& mtildeQHatInvModqi = mtildeQHatInvModq[i];
        const auto& mtildeQHatInvModqPreconi = mtildeQHatInvModqPrecon[i];
        const auto& qHatModmtildei = QHatModmtilde[i];
        for (uint32_t k = 0; k < n; ++k) {
            ximtildeQHatModqi[i * n + k] =
                    m_vectors[i][k].ModMulFastConst(mtildeQHatInvModqi, moduliQ[i], mtildeQHatInvModqPreconi);
            result_mtilde[k] += ximtildeQHatModqi[i * n + k].ConvertToInt<uint64_t>() * qHatModmtildei;
        }
    }
    for (uint32_t k = 0; k < n; ++k) {
        result_mtilde[k] &= mtilde_minus_1;
        result_mtilde[k] *= negQInvModmtilde;
        result_mtilde[k] &= mtilde_minus_1;
    }

#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(numBsk))
    for (uint32_t j = 0; j < numBsk; ++j) {
        const auto& moduliBskj = moduliBsk[j];
        const auto& mtildeInvModbskj = mtildeInvModbsk[j];
        const auto& mtildeInvModbskPreconj = mtildeInvModbskPrecon[j];
        const auto& qModBskj = QModbsk[j];
        const auto& qModBskjPrecon = QModbskPrecon[j];
        for (uint32_t k = 0; k < n; ++k) {
#if defined(HAVE_INT128) && NATIVEINT == 64
            DoubleNativeInt result = 0;
            for (uint32_t i = 0; i < numQ; ++i)
                result += Mul128(ximtildeQHatModqi[i * n + k].ConvertToInt<uint64_t>(),
                                 QHatModbsk[i][j].ConvertToInt<uint64_t>());
            m_vectors[numQ + j][k] = BarrettUint128ModUint64(result, moduliBskj.ConvertToInt(), modbskBarrettMu[j]);
#else
            for (uint32_t i = 0; i < numQ; ++i)
                m_vectors[numQ + j][k].ModAddFastEq(
                        ximtildeQHatModqi[i * n + k].ModMul(QHatModbsk[i][j], moduliBskj, mu[j]), moduliBskj);
#endif
            NativeInteger r_m_tilde(result_mtilde[k]);  // mtilde = 2^16 < all moduli of Bsk
            if (result_mtilde[k] >= mtilde_half)
                r_m_tilde += moduliBskj - mtilde;                               // centred remainder
            r_m_tilde.ModMulFastConstEq(qModBskj, moduliBskj, qModBskjPrecon);  // (r_mtilde) * q mod Bski
            r_m_tilde.ModAddFastEq(m_vectors[numQ + j][k], moduliBskj);         // (c``_m + (r_mtilde* q)) mod Bski
            m_vectors[numQ + j][k] = r_m_tilde.ModMulFastConst(mtildeInvModbskj, moduliBskj, mtildeInvModbskPreconj);
        }
        m_vectors[numQ + j].SetFormat(Format::EVALUATION);
    }

    m_format = Format::EVALUATION;
    if (polyInNTT.size() > 0) {
        // if input polynomial was in evaluation representation, use towers for Q from it
        std::move(polyInNTT.begin(), polyInNTT.end(), m_vectors.begin());
    } else {
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(numQ))
        for (uint32_t i = 0; i < numQ; ++i)
            m_vectors[i].SetFormat(Format::EVALUATION);
    }
}

// Input: poly in basis {q U Bsk}
// Output: approximateFloor(t/q*poly) in basis Bsk
template <typename VecType>
void DCRTPolyImpl<VecType>::FastRNSFloorq(
        const NativeInteger& t, const std::vector<NativeInteger>& moduliQ, const std::vector<NativeInteger>& moduliBsk,
        const std::vector<DoubleNativeInt>& modbskBarrettMu, const std::vector<NativeInteger>& tQHatInvModq,
        const std::vector<NativeInteger>& tQHatInvModqPrecon, const std::vector<std::vector<NativeInteger>>& QHatModbsk,
        const std::vector<std::vector<NativeInteger>>& qInvModbsk, const std::vector<NativeInteger>& tQInvModbsk,
        const std::vector<NativeInteger>& tQInvModbskPrecon) {
    uint32_t numQ(moduliQ.size());
    uint32_t numBsk(moduliBsk.size());
    uint32_t n(m_params->GetRingDimension());

    [[maybe_unused]] std::vector<NativeInteger> mu;
    mu.reserve(numBsk);
    for (const auto& q : moduliBsk)
        mu.push_back(q.ComputeMu());

    // Twist xi by t*(q/qi)^-1 mod qi; the base conversion below takes every twisted value y_i as its signed
    // remainder, written as [y_i + h_i]_{q_i} - h_i with h_i = floor(q_i/2)
    std::vector<NativeInteger> offset(numBsk, NativeInteger(0));
    for (uint32_t i = 0; i < numQ; ++i) {
        const auto& tqDivqiModqi = tQHatInvModq[i];
        const auto& tqDivqiModqiPrecon = tQHatInvModqPrecon[i];
        const auto& moduliQi = moduliQ[i];
        const NativeInteger hi(moduliQi >> 1);
        for (uint32_t k = 0; k < n; ++k) {
            m_vectors[i][k].ModMulFastConstEq(tqDivqiModqi, moduliQi, tqDivqiModqiPrecon);
            m_vectors[i][k].ModAddFastEq(hi, moduliQi);
        }
        for (uint32_t j = 0; j < numBsk; ++j) {
            const auto& moduliBskj = moduliBsk[j];
            offset[j].ModAddEq(hi.Mod(moduliBskj).ModMul(qInvModbsk[i][j].Mod(moduliBskj), moduliBskj), moduliBskj);
        }
    }

    std::vector<NativeInteger> txiqiDivqModqi(n * numBsk);
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(numBsk))
    for (uint32_t j = 0; j < numBsk; ++j) {
        const auto& moduliBskj = moduliBsk[j];
        const auto& tDivqModBskj = tQInvModbsk[j];
        const auto& tDivqModBskjPrecon = tQInvModbskPrecon[j];
        const NativeInteger start(NativeInteger(0).ModSub(offset[j], moduliBskj));
        for (uint32_t k = 0; k < n; ++k) {
#if defined(HAVE_INT128) && NATIVEINT == 64
            DoubleNativeInt aq = start.ConvertToInt<uint64_t>();
            for (uint32_t i = 0; i < numQ; ++i) {
                const auto& xi = m_vectors[i][k];
                aq += Mul128(xi.template ConvertToInt<uint64_t>(), qInvModbsk[i][j].ConvertToInt<uint64_t>());
            }
            txiqiDivqModqi[j * n + k] = BarrettUint128ModUint64(aq, moduliBskj.ConvertToInt(), modbskBarrettMu[j]);
#else
            txiqiDivqModqi[j * n + k] = start;
            for (uint32_t i = 0; i < numQ; ++i) {
                const auto& xi = m_vectors[i][k];
                txiqiDivqModqi[j * n + k].ModAddFastEq(xi.ModMul(qInvModbsk[i][j], moduliBskj, mu[j]), moduliBskj);
            }
#endif
            // now we have FastBaseConv( |t*ct|q, q, Bsk ) in txiqiDivqModqi
            m_vectors[numQ + j][k].ModMulFastConstEq(tDivqModBskj, moduliBskj, tDivqModBskjPrecon);
            m_vectors[numQ + j][k].ModSubFastEq(txiqiDivqModqi[j * n + k], moduliBskj);
        }
    }
}

// Input: poly in basis Bsk
// Output: poly in basis q
template <typename VecType>
void DCRTPolyImpl<VecType>::FastBaseConvSK(
        const std::shared_ptr<Params>& paramsQ, const std::vector<DoubleNativeInt>& modqBarrettMu,
        const std::vector<NativeInteger>& moduliBsk, const std::vector<DoubleNativeInt>& modbskBarrettMu,
        const std::vector<NativeInteger>& BHatInvModb, const std::vector<NativeInteger>& BHatInvModbPrecon,
        const std::vector<NativeInteger>& BHatModmsk, const NativeInteger& BInvModmsk,
        const NativeInteger& BInvModmskPrecon, const std::vector<std::vector<NativeInteger>>& BHatModq,
        const std::vector<NativeInteger>& BModq, const std::vector<NativeInteger>& BModqPrecon) {
    uint32_t sizeQ(paramsQ->GetParams().size());

    std::vector<NativeInteger> moduliQ;
    moduliQ.reserve(sizeQ);

    [[maybe_unused]] std::vector<NativeInteger> mu;
    mu.reserve(sizeQ);

    for (const auto& p : paramsQ->GetParams()) {
        moduliQ.push_back(p->GetModulus());
        mu.push_back(p->GetModulus().ComputeMu());
    }

    uint32_t sizeBsk(moduliBsk.size());
    uint32_t sizeBskm1(sizeBsk - 1);
    uint32_t n(m_params->GetRingDimension());

    std::vector<NativeInteger> alphaskxVector(n, 0);
    [[maybe_unused]] NativeInteger muBsk(moduliBsk[sizeBskm1].ComputeMu());
    NativeInteger mskDivTwo(moduliBsk[sizeBskm1] >> 1);

    for (uint32_t i = 0; i < sizeBskm1; i++) {  // exclude msk residue
        const auto& moduliBski = moduliBsk[i];
        const auto& bHatModmski = BHatModmsk[i];
        const auto& bDivBiModBi = BHatInvModb[i];
        const auto& bDivBiModBiPrecon = BHatInvModbPrecon[i];
        for (uint32_t k = 0; k < n; ++k) {
            m_vectors[sizeQ + i][k].ModMulFastConstEq(bDivBiModBi, moduliBski, bDivBiModBiPrecon);
            alphaskxVector[k].ModAddFastEq(m_vectors[sizeQ + i][k].ModMul(bHatModmski, moduliBsk[sizeBskm1], muBsk),
                                           moduliBsk[sizeBskm1]);
        }
    }
    for (uint32_t k = 0; k < n; ++k) {
        alphaskxVector[k] = alphaskxVector[k].ModSubFast(m_vectors[sizeQ + sizeBskm1][k], moduliBsk[sizeBskm1]);
        alphaskxVector[k].ModMulFastConstEq(BInvModmsk, moduliBsk[sizeBskm1], BInvModmskPrecon);
    }

#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(sizeQ))
    for (uint32_t j = 0; j < sizeQ; ++j) {
        const auto& moduliQj = moduliQ[j];
        const auto& bModqj = BModq[j];
        const auto& bModqjPrecon = BModqPrecon[j];
        const NativeInteger negMskModqj = moduliQj - moduliBsk[sizeBskm1].Mod(moduliQj);
        for (uint32_t k = 0; k < n; ++k) {
#if defined(HAVE_INT128) && NATIVEINT == 64
            DoubleNativeInt result = 0;
            for (uint32_t i = 0; i < sizeBskm1; ++i) {  // exclude msk residue
                const auto& xi = m_vectors[sizeQ + i][k];
                result += Mul128(xi.template ConvertToInt<uint64_t>(), BHatModq[i][j].ConvertToInt<uint64_t>());
            }
            m_vectors[j][k] = BarrettUint128ModUint64(result, moduliQj.ConvertToInt(), modqBarrettMu[j]);
#else
            NativeInteger result(0);
            for (uint32_t i = 0; i < sizeBskm1; ++i) {  // exclude msk residue
                const auto& xi = m_vectors[sizeQ + i][k];
                result.ModAddFastEq(xi.ModMul(BHatModq[i][j], moduliQj, mu[j]), moduliQ[j]);
            }
            m_vectors[j][k] = result;
#endif
            // do (m_vector - alphaskx*M) mod q
            NativeInteger alphaskBModqj = alphaskxVector[k];
            if (alphaskBModqj > mskDivTwo)
                alphaskBModqj.AddEqFast(negMskModqj);
            alphaskBModqj.ModMulFastConstEq(bModqj, moduliQ[j], bModqjPrecon);
            m_vectors[j][k] = m_vectors[j][k].ModSubFast(alphaskBModqj, moduliQ[j]);
        }
    }

    m_params = paramsQ;

    // drop extra vectors
    if (sizeQ < m_vectors.size()) {
        auto starti = m_vectors.begin() + sizeQ;
        if (starti + sizeBsk >= m_vectors.end())
            m_vectors.erase(starti, m_vectors.end());
        else
            m_vectors.erase(starti, starti + sizeBsk);
    }
}

template <typename VecType>
void DCRTPolyImpl<VecType>::SwitchFormat(uint32_t thread_limit) {
    m_format = (m_format == Format::COEFFICIENT) ? Format::EVALUATION : Format::COEFFICIENT;

    const uint32_t size = m_vectors.size();
    if (ParallelControls::InParallelRegion()) {
        for (uint32_t i = 0; i < size; ++i)
            m_vectors[i].SwitchFormat();
        return;
    }
    [[maybe_unused]] const uint32_t limit = thread_limit ? thread_limit : size;
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(limit))
    for (uint32_t i = 0; i < size; ++i)
        m_vectors[i].SwitchFormat();
}

template <typename VecType>
void DCRTPolyImpl<VecType>::SwitchModulusAtIndex(size_t index, const Integer& modulus, const Integer& rootOfUnity) {
    if (index >= m_vectors.size())
        OPENFHE_THROW("Index out of range");
    m_vectors[index].SwitchModulus(PolyType::Integer(modulus.ConvertToInt()),
                                   PolyType::Integer(rootOfUnity.ConvertToInt()), 0, 0);
    // m_params may be shared with other elements, so the updated tower goes into a copy
    auto newP = std::make_shared<Params>(*m_params);
    (*newP)[index] = m_vectors[index].GetParams();
    newP->RecalculateModulus();
    m_params = std::move(newP);
}

template <typename VecType>
bool DCRTPolyImpl<VecType>::InverseExists() const {
    for (const auto& v : m_vectors) {
        if (!v.InverseExists())
            return false;
    }
    return true;
}

/**
 * @brief Writes every tower of a double-CRT polynomial to an output stream, one after another.
 *
 * @param os the output stream.
 * @param p the double-CRT polynomial to print.
 * @return the output stream.
 */
template <typename VecType>
std::ostream& operator<<(std::ostream& os, const DCRTPolyImpl<VecType>& p) {
    // TODO(gryan): Standardize this printing so it is like other poly's
    os << "---START PRINT DOUBLE CRT-- WITH SIZE" << p.m_vectors.size() << std::endl;
    for (uint32_t i = 0; i < p.m_vectors.size(); i++) {
        os << "VECTOR " << i << std::endl;
        os << p.m_vectors[i];
    }
    os << "---END PRINT DOUBLE CRT--" << std::endl;
    return os;
}

}  // namespace lbcrypto

#endif  // SRC_CORE_INCLUDE_LATTICE_HAL_DEFAULT_DCRTPOLY_IMPL_H_
