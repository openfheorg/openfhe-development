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
  This file contains the functionality for parallel operation
 */

#ifndef SRC_CORE_INCLUDE_UTILS_PARALLEL_H_
#define SRC_CORE_INCLUDE_UTILS_PARALLEL_H_

#ifdef PARALLEL
    #include <omp.h>

    #include <atomic>
#endif
#include <cstddef>

namespace lbcrypto {

/**
 * @brief Runtime control of the number of OpenMP threads OpenFHE uses. Holds the thread count reported by the
 * system at construction (machine threads) and a current thread limit in [1, machine threads] that the library's
 * parallel regions consult through GetThreadLimit(). The limit starts at the default thread count: on Linux the
 * number of distinct cores among the processors the process may run on, read from the CPU topology, when that is
 * below the machine thread count and OMP_NUM_THREADS is not set; the number of machine threads otherwise. Without
 * the PARALLEL build option every query returns 1 and the setters are no-ops. A single global instance,
 * OpenFHEParallelControls, is used throughout the library.
 */
class ParallelControls {
  public:
    /**
     * @brief Constructor; latches the number of machine threads the system reports (can be overridden by the
     * OpenMP environment variables) and sets the thread limit to the default thread count.
     */
    ParallelControls() {
#ifdef PARALLEL
        m_machineThreads = omp_get_max_threads();
        m_defaultThreads = DefaultThreads(m_machineThreads);
        m_threadLimit.store(m_defaultThreads, std::memory_order_relaxed);
#endif
    }

    /**
     * @brief Enables parallel operation: the thread limit returns to the default thread count and OpenMP's thread
     * count to the number of machine threads, the state at construction.
     */
    void Enable() {
#ifdef PARALLEL
        m_threadLimit.store(m_defaultThreads, std::memory_order_relaxed);
        omp_set_num_threads(m_machineThreads);
#endif
    }

    /**
     * @brief Disables parallel operation by setting the thread limit to 1.
     */
    void Disable() {
        SetNumThreads(1);
    }

    /**
     * @brief Returns the number of machine threads latched at construction.
     * @return number of machine threads (1 without PARALLEL)
     */
    int GetMachineThreads() const {
        return m_machineThreads;
    }

    /**
     * @brief Returns the number of processors available to the process, as reported by OpenMP.
     * @return number of processors (1 without PARALLEL)
     */
    static int GetNumProcs() {
#ifdef PARALLEL
        return omp_get_num_procs();
#else
        return 1;
#endif
    }

    /**
     * @brief Returns the default thread count the thread limit starts at and Enable() restores.
     * @return the default thread count (1 without PARALLEL)
     */
    int GetDefaultThreads() const {
        return m_defaultThreads;
    }

#ifdef PARALLEL
    /**
     * @brief Default thread count for a machine thread count of `machineThreads`: on Linux the number of distinct
     * cores among the processors the process may run on, read from the CPU topology, when that is below
     * `machineThreads` and OMP_NUM_THREADS is not set; otherwise `machineThreads`.
     * @param machineThreads the number of machine threads
     * @return the default thread count
     */
    static int DefaultThreads(int machineThreads);
#endif

    /**
     * @brief Returns the current thread limit.
     * @return number of threads the library may currently use (1 without PARALLEL)
     */
    int GetNumThreads() const {
#ifdef PARALLEL
        return m_threadLimit.load(std::memory_order_relaxed);
#else
        return 1;
#endif
    }

    /**
     * @brief Reports whether the caller is inside an active OpenMP parallel region, where a nested region would
     * get one thread.
     * @return true inside an active parallel region; false otherwise and without PARALLEL
     */
    static bool InParallelRegion() {
#ifdef PARALLEL
        return omp_in_parallel() != 0;
#else
        return false;
#endif
    }

    /**
     * @brief Team width for a parallel region that requests n threads; used as the num_threads value of the
     * library's parallel regions. The request is clamped to [1, current thread limit]. When the library is built
     * with libgomp, a top-level region that requests fewer threads than the calling thread's current team keeps
     * that team's width; after a run of consecutive narrower requests (TEAM_SHRINK_REGIONS in parallel.cpp) the
     * team shrinks to the widest of them. A narrower region runs on the kept team: a loop with more iterations
     * than it requested is split across the whole team, so under libgomp a request is the team's minimum width
     * while a wider team is kept, and only threads without an iteration wait at the region's closing barrier.
     * @param n requested number of threads (typically the amount of independent work available)
     * @return the team width (1 without PARALLEL)
     */
    int GetThreadLimit(int n) const;

    /**
     * @brief Chooses between two nested levels of parallelism: an outer loop over count items, or the loop that each
     * item runs in parallel over its towers. With t threads the first takes ceil(count / t) * towers steps and the
     * second count * ceil(towers / t). Defined in the library because templates compiled in applications, which do
     * not define PARALLEL, call it.
     * @param count number of items
     * @param towers number of towers of each item; 1 for items without an inner parallel loop
     * @param minGain how many times fewer steps the inner loops have to take to be chosen
     * @return true to run the outer loop in parallel; false to run it serially, which is also the answer for fewer
     * than two items or threads, inside an active parallel region and without PARALLEL
     */
    bool UseOuterLoop(size_t count, size_t towers, size_t minGain) const;

    /**
     * @brief Clamps a requested thread count to [1, current thread limit]; used where the thread count sizes the
     * work split or selects an algorithm, and as the width of regions that must run with exactly that count.
     * @param n requested number of threads
     * @return n clamped to [1, current thread limit] (1 without PARALLEL)
     */
    int ClampToThreadLimit(int n) const {
#ifdef PARALLEL
        int lim = m_threadLimit.load(std::memory_order_relaxed);
        return n > lim ? lim : (n < 1 ? 1 : n);
#else
        return 1;
#endif
    }

    /**
     * @brief Sets the thread limit, clamped to [1, machine threads], and passes it to omp_set_num_threads().
     * @param nthreads requested number of threads
     */
    void SetNumThreads(int nthreads) {
#ifdef PARALLEL
        if (nthreads < 1)
            nthreads = 1;
        else if (nthreads > m_machineThreads)
            nthreads = m_machineThreads;
        m_threadLimit.store(nthreads, std::memory_order_relaxed);
        omp_set_num_threads(nthreads);
#endif
    }

    /**
     * @brief Saves the current thread limit and caps it at half the processors for the duration of unit tests;
     * the saved value is restored by UnitTestStop().
     */
    void UnitTestStart() {
#ifdef PARALLEL
        m_savedLimit = m_threadLimit.load(std::memory_order_relaxed);
        SetNumThreads(GetNumProcs() / 2);
#endif
    }

    /**
     * @brief Restores the thread limit saved by UnitTestStart().
     */
    void UnitTestStop() {
#ifdef PARALLEL
        SetNumThreads(m_savedLimit);
#endif
    }

  private:
#ifdef PARALLEL
    std::atomic<int> m_threadLimit{1};
    int m_savedLimit{1};
#endif
    int m_machineThreads{1};
    int m_defaultThreads{1};
};

/** the global instance consulted by all parallel regions in the library */
extern ParallelControls OpenFHEParallelControls;

}  // namespace lbcrypto

#endif  // SRC_CORE_INCLUDE_UTILS_PARALLEL_H_
