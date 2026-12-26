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
  This code provide a templated matrix implementation
 */

#ifndef SRC_CORE_INCLUDE_MATH_MATRIX_H_
#define SRC_CORE_INCLUDE_MATH_MATRIX_H_

#include <cmath>
#include <cstdint>
#include <functional>
#include <memory>
#include <ostream>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

#include "lattice/lat-hal.h"
#include "math/distrgen.h"
#include "math/math-hal.h"
#include "math/nbtheory.h"
#include "utils/exception.h"
#include "utils/inttypes.h"
#include "utils/memory.h"
#include "utils/parallel.h"
#include "utils/serializable.h"
#include "utils/utilities.h"

namespace lbcrypto {

// Forward declaration
class Field2n;

template <typename T>
struct IsDCRTPoly : std::false_type {};

template <typename VecType>
struct IsDCRTPoly<DCRTPolyImpl<VecType>> : std::true_type {};

/**
 * @brief Dense row-major matrix of Element values. Elements are created through a
 * caller-supplied zero allocator so that ring elements carrying parameters can be
 * constructed; arithmetic is element-wise or the usual matrix product, and the class
 * provides the gadget, rotation, stacking, and decomposition helpers of the lattice
 * trapdoor code.
 * @tparam Element the element type (integer, floating point, or ring element)
 */
template <class Element>
class Matrix : public Serializable {
  public:
    /// storage: a vector of rows
    typedef std::vector<std::vector<Element>> data_t;
    /// one row of the matrix
    typedef std::vector<Element> data_row_t;
    /// function returning a freshly allocated element (typically zero)
    typedef std::function<Element(void)> alloc_func;

    /**
     * Constructor that initializes matrix values using a zero allocator
     *
     * @param allocZero lambda function for zero initialization.
     * @param rows number of rows.
     * @param cols number of columns.
     */
    Matrix(alloc_func allocZero, size_t rows, size_t cols)
        : m_data(), m_rows(rows), m_cols(cols), m_allocZero(allocZero) {
        m_data.resize(rows);
        for (auto row = m_data.begin(); row != m_data.end(); ++row) {
            row->reserve(cols);
            for (size_t col = 0; col < cols; ++col) {
                row->push_back(allocZero());
            }
        }
    }

    // TODO: add Clear();

    /**
     * Constructor that initializes matrix values using a distribution generation
     * allocator
     *
     * @param allocZero lambda function for zero initialization (used for
     * initializing derived matrix objects)
     * @param rows number of rows.
     * @param cols number of columns.
     * @param allocGen lambda function for initialization using a distribution
     * generator.
     */
    Matrix(alloc_func allocZero, size_t rows, size_t cols, alloc_func allocGen);

    /**
     * Constructor of an empty matrix.
     * SetSize must be called on this matrix to use it
     * SetAlloc needs to be called if 0 passed to constructor
     * This mostly exists to support deserializing
     *
     * @param allocZero lambda function for zero initialization.
     */
    explicit Matrix(alloc_func allocZero = 0) : m_data(), m_rows(0), m_cols(0), m_allocZero(allocZero) {}

    /**
     * Set the size of a matrix, elements are zeroed out
     *
     * @param rows number of rows
     * @param cols number of columns
     */

    void SetSize(size_t rows, size_t cols) {
        if (m_rows != 0 || m_cols != 0) {
            OPENFHE_THROW("You cannot SetSize on a non-empty matrix");
        }

        m_rows = rows;
        m_cols = cols;

        m_data.resize(rows);
        for (auto row = m_data.begin(); row != m_data.end(); ++row) {
            row->reserve(cols);
            for (size_t col = 0; col < cols; ++col) {
                row->push_back(m_allocZero());
            }
        }
    }

    /**
     * SetAllocator - set the function to allocate a zero;
     * basically only required for deserializer
     *
     * @param allocZero lambda function for zero initialization
     */
    void SetAllocator(alloc_func allocZero) {
        m_allocZero = allocZero;
    }

    /**
     * Copy constructor
     *
     * @param other the matrix object to be copied
     */
    Matrix(const Matrix<Element>& other)
        : m_data(), m_rows(other.m_rows), m_cols(other.m_cols), m_allocZero(other.m_allocZero) {
        deepCopyData(other.m_data);
    }

    /**
     * Move constructor
     *
     * @param other the matrix object to be moved; it is left empty (0 x 0) and without a zero allocator
     */
    Matrix(Matrix<Element>&& other) noexcept
        : m_data(std::move(other.m_data)),
          m_rows(std::exchange(other.m_rows, 0)),
          m_cols(std::exchange(other.m_cols, 0)),
          m_allocZero(std::move(other.m_allocZero)) {}

    /**
     * Assignment operator; the zero allocator of this matrix is kept
     *
     * @param other the matrix object whose values are to be copied
     * @return the resulting matrix
     */
    Matrix<Element>& operator=(const Matrix<Element>& other);

    /**
     * Move assignment operator; the zero allocator of this matrix is kept
     *
     * @param other the matrix object whose values are to be moved; it is left empty (0 x 0)
     * @return the resulting matrix
     */
    Matrix<Element>& operator=(Matrix<Element>&& other) noexcept {
        if (this != &other) {
            m_data = std::move(other.m_data);
            m_rows = std::exchange(other.m_rows, 0);
            m_cols = std::exchange(other.m_cols, 0);
        }
        return *this;
    }

    /**
     * In-place change of the current matrix to a matrix of all ones
     *
     * @return the resulting matrix
     */
    Matrix<Element>& Ones() {
        for (size_t row = 0; row < m_rows; ++row) {
            for (size_t col = 0; col < m_cols; ++col) {
                m_data[row][col] = 1;
            }
        }
        return *this;
    }

    /**
     * In-place modulo reduction
     *
     * @param modulus the modulus to reduce by
     * @return the resulting matrix (same object)
     */
    Matrix<Element>& ModEq(const Element& modulus);

    /**
     * In-place modular subtraction
     *
     * @param b the matrix to be subtracted
     * @param modulus the modulus to reduce by
     * @return the resulting matrix (same object)
     */
    Matrix<Element>& ModSubEq(Matrix<Element> const& b, const Element& modulus);

    /**
     * Fill matrix using the same element
     *
     * @param val the element the matrix is filled by
     *
     * @return the resulting matrix
     */
    Matrix<Element>& Fill(const Element& val);

    /**
     * In-place change of the current matrix to Identity matrix
     *
     * @return the resulting matrix
     */
    Matrix<Element>& Identity() {
        for (size_t row = 0; row < m_rows; ++row) {
            for (size_t col = 0; col < m_cols; ++col) {
                if (row == col) {
                    m_data[row][col] = 1;
                } else {
                    m_data[row][col] = 0;
                }
            }
        }
        return *this;
    }

    /**
     * Sets the first row to be powers of two for when the base is two
     *
     * @param base is the base the digits of the matrix are represented in
     * @return the resulting matrix
     */
    template <typename T = Element,
              typename std::enable_if<!std::is_same<T, M2DCRTPoly>::value && !std::is_same<T, M4DCRTPoly>::value &&
                                              !std::is_same<T, M6DCRTPoly>::value,
                                      bool>::type = true>
    Matrix<T> GadgetVector(int64_t base = 2) const {
        Matrix<T> g(m_allocZero, m_rows, m_cols);
        auto base_matrix = m_allocZero();
        size_t k = m_cols / m_rows;
        base_matrix = base;
        g(0, 0) = 1;
        for (size_t i = 1; i < k; i++) {
            g(0, i) = g(0, i - 1) * base_matrix;
        }
        for (size_t row = 1; row < m_rows; row++) {
            for (size_t i = 0; i < k; i++) {
                g(row, i + row * k) = g(0, i);
            }
        }
        return g;
    }

    /**
     * Gadget matrix for DCRTPoly elements: the digits of every CRT modulus are handled
     * separately, so the first row holds, for each tower i, the powers of the base embedded
     * in tower i only; the other rows are shifted copies of the first row.
     *
     * @param base is the base the digits of the matrix are represented in
     * @return the resulting matrix
     */
    template <typename T = Element,
              typename std::enable_if<std::is_same<T, M2DCRTPoly>::value || std::is_same<T, M4DCRTPoly>::value ||
                                              std::is_same<T, M6DCRTPoly>::value,
                                      bool>::type = true>
    Matrix<T> GadgetVector(int64_t base = 2) const {
        Matrix<T> g(m_allocZero, m_rows, m_cols);
        auto base_matrix = m_allocZero();
        base_matrix = base;
        size_t bk = 1;

        auto params = g(0, 0).GetParams()->GetParams();

        uint64_t digitCount = GetDigitCount(params[0]->GetModulus().ConvertToInt(), static_cast<uint64_t>(base));

        for (size_t k = 0; k < digitCount; k++) {
            for (size_t i = 0; i < params.size(); i++) {
                NativePoly temp(params[i]);
                temp = bk;
                g(0, k + i * digitCount).SetElementAtIndex(i, std::move(temp));
            }
            bk *= base;
        }

        size_t kCols = m_cols / m_rows;
        for (size_t row = 1; row < m_rows; row++) {
            for (size_t i = 0; i < kCols; i++) {
                g(row, i + row * kCols) = g(0, i);
            }
        }
        return g;
    }

    /**
     * Computes the infinity norm; not defined for scalar (double, int, int64_t) and Field2n
     * element types, for which this overload always throws.
     *
     * @return never returns; throws.
     */
    template <typename T = Element,
              typename std::enable_if<std::is_same<T, double>::value || std::is_same<T, int>::value ||
                                              std::is_same<T, int64_t>::value || std::is_same<T, Field2n>::value,
                                      bool>::type = true>
    double Norm() const {
        OPENFHE_THROW("Norm not defined for this type");
    }

    /**
     * Computes the infinity norm: the largest Norm() over all elements
     *
     * @return the norm in double format
     */
    template <typename T = Element,
              typename std::enable_if<!std::is_same<T, double>::value && !std::is_same<T, int>::value &&
                                              !std::is_same<T, int64_t>::value && !std::is_same<T, Field2n>::value,
                                      bool>::type = true>
    double Norm() const {
        double retVal = 0.0;
        double locVal = 0.0;
        for (size_t row = 0; row < m_rows; ++row) {
            for (size_t col = 0; col < m_cols; ++col) {
                locVal = m_data[row][col].Norm();
                if (locVal > retVal) {
                    retVal = locVal;
                }
            }
        }
        return retVal;
    }

    /**
     * Matrix multiplication
     *
     * @param other the multiplier matrix
     * @return the result of multiplication
     */
    Matrix<Element> Mult(Matrix<Element> const& other) const;

    /**
     * Operator for matrix multiplication
     *
     * @param other the multiplier matrix
     * @return the result of multiplication
     */
    Matrix<Element> operator*(Matrix<Element> const& other) const {
        return Mult(other);
    }

    /**
     * Multiplication of matrix by a scalar
     *
     * @param other the multiplier element
     * @return the result of multiplication
     */
    Matrix<Element> ScalarMult(Element const& other) const {
        Matrix<Element> result(*this);
        ParallelFor(result.m_cols, [&](size_t col) {
            for (size_t row = 0; row < result.m_rows; ++row) {
                result.m_data[row][col] = result.m_data[row][col] * other;
            }
        });

        return result;
    }

    /**
     * Operator for scalar multiplication
     *
     * @param other the multiplier element
     * @return the result of multiplication
     */
    Matrix<Element> operator*(Element const& other) const {
        return ScalarMult(other);
    }

    /**
     * Equality check
     *
     * @param other the matrix object to compare to
     * @return the boolean result
     */
    bool Equal(Matrix<Element> const& other) const {
        if (m_rows != other.m_rows || m_cols != other.m_cols) {
            return false;
        }

        for (size_t i = 0; i < m_rows; ++i) {
            for (size_t j = 0; j < m_cols; ++j) {
                if (m_data[i][j] != other.m_data[i][j]) {
                    return false;
                }
            }
        }
        return true;
    }

    /**
     * Operator for equality check
     *
     * @param other the matrix object to compare to
     * @return the boolean result
     */
    bool operator==(Matrix<Element> const& other) const {
        return Equal(other);
    }

    /**
     * Operator for non-equality check
     *
     * @param other the matrix object to compare to
     * @return the boolean result
     */
    bool operator!=(Matrix<Element> const& other) const {
        return !Equal(other);
    }

    /**
     * Get property to access the data as a vector of vectors
     *
     * @return the data as vector of vectors
     */
    const data_t& GetData() const {
        return m_data;
    }

    /**
     * Get property to access the number of rows in the matrix
     *
     * @return the number of rows
     */
    size_t GetRows() const {
        return m_rows;
    }

    /**
     * Get property to access the number of columns in the matrix
     *
     * @return the number of columns
     */
    size_t GetCols() const {
        return m_cols;
    }

    /**
     * Get property to access the zero allocator for the matrix
     *
     * @return the lambda function corresponding to the element zero allocator
     */
    alloc_func GetAllocator() const {
        return m_allocZero;
    }

    /**
     * Sets the evaluation or coefficient representation for all ring elements
     * that support the SetFormat method
     *
     * @param format the enum value corresponding to coefficient or evaluation
     * representation
     */
    void SetFormat(Format format);

    /**
     * Matrix addition
     *
     * @param other the matrix to be added
     * @return the resulting matrix
     */
    Matrix<Element> Add(Matrix<Element> const& other) const {
        if (m_rows != other.m_rows || m_cols != other.m_cols) {
            OPENFHE_THROW("Addition operands have incompatible dimensions");
        }
        Matrix<Element> result(*this);
        ParallelFor(m_cols, [&](size_t j) {
            for (size_t i = 0; i < m_rows; ++i) {
                result.m_data[i][j] += other.m_data[i][j];
            }
        });
        return result;
    }

    /**
     * Operator for matrix addition
     *
     * @param other the matrix to be added
     * @return the resulting matrix
     */
    Matrix<Element> operator+(Matrix<Element> const& other) const {
        return this->Add(other);
    }

    /**
     * Operator for in-place addition
     *
     * @param other the matrix to be added
     * @return the resulting matrix (same object)
     */
    Matrix<Element>& operator+=(Matrix<Element> const& other);

    /**
     * Matrix subtraction
     *
     * @param other the matrix to be subtracted
     * @return the resulting matrix
     */
    Matrix<Element> Sub(Matrix<Element> const& other) const {
        if (m_rows != other.m_rows || m_cols != other.m_cols) {
            OPENFHE_THROW("Subtraction operands have incompatible dimensions");
        }
        Matrix<Element> result(m_allocZero, m_rows, other.m_cols);
        ParallelFor(m_cols, [&](size_t j) {
            for (size_t i = 0; i < m_rows; ++i) {
                result.m_data[i][j] = m_data[i][j] - other.m_data[i][j];
            }
        });

        return result;
    }

    /**
     * Operator for matrix subtraction
     *
     * @param other the matrix to be subtracted
     * @return the resulting matrix
     */
    Matrix<Element> operator-(Matrix<Element> const& other) const {
        return this->Sub(other);
    }

    /**
     * Operator for in-place matrix subtraction
     *
     * @param other the matrix to be subtracted
     * @return the resulting matrix (same object)
     */
    Matrix<Element>& operator-=(Matrix<Element> const& other);

    /**
     * Matrix transposition
     *
     * @return the resulting matrix
     */
    Matrix<Element> Transpose() const;

    // YSP The signature of this method needs to be changed in the future
    /**
     * Matrix determinant - found using Laplace formula with complexity O(d!),
     * where d is the dimension
     *
     * @param result where the result is stored
     */
    void Determinant(Element* result) const;
    // Element Determinant() const;

    /**
     * Cofactor matrix - the matrix of determinants of the minors A_{ij}
     * multiplied by -1^{i+j}
     *
     * @return the cofactor matrix for the given matrix
     */
    Matrix<Element> CofactorMatrix() const;

    /**
     * Add rows to bottom of the matrix
     *
     * @param other the matrix to be added to the bottom of current matrix
     * @return the resulting matrix
     */
    Matrix<Element>& VStack(Matrix<Element> const& other);

    /**
     * Add columns the right of the matrix
     *
     * @param other the matrix to be added to the right of current matrix
     * @return the resulting matrix
     */
    Matrix<Element>& HStack(Matrix<Element> const& other);

    /**
     * Matrix indexing operator - writeable instance of the element
     *
     * @param row row index
     * @param col column index
     * @return the element at the index
     */
    Element& operator()(size_t row, size_t col) {
        return m_data[row][col];
    }

    /**
     * Matrix indexing operator - read-only instance of the element
     *
     * @param row row index
     * @param col column index
     * @return the element at the index
     */
    Element const& operator()(size_t row, size_t col) const {
        return m_data[row][col];
    }

    /**
     * Matrix row extractor
     *
     * @param row row index
     * @return the row at the index
     */
    Matrix<Element> ExtractRow(size_t row) const {
        Matrix<Element> result(m_allocZero, 1, m_cols);
        int i = 0;
        for (auto& elem : this->GetData()[row]) {
            result(0, i) = elem;
            i++;
        }
        return result;
        // return *this;
    }

    /**
     * Matrix column extractor
     *
     * @param col col index
     * @return the col at the index
     */
    Matrix<Element> ExtractCol(size_t col) const {
        Matrix<Element> result(m_allocZero, m_rows, 1);
        for (size_t i = 0; i < m_rows; i++) {
            result(i, 0) = m_data[i][col];
        }
        return result;
        // return *this;
    }

    /**
     * Matrix rows extractor in a range from row_start to row_end; inclusive
     *
     * @param row_start index of the first row to extract
     * @param row_end index of the last row to extract
     * @return the rows in the range delimited by indices inclusive
     */
    inline Matrix<Element> ExtractRows(size_t row_start, size_t row_end) const {
        Matrix<Element> result(m_allocZero, row_end - row_start + 1, m_cols);

        for (uint32_t row = row_start; row < row_end + 1; row++) {
            int i = 0;

            for (auto elem = this->GetData()[row].begin(); elem != this->GetData()[row].end(); ++elem) {
                result(row - row_start, i) = *elem;
                i++;
            }
        }

        return result;
    }

    friend std::ostream& operator<<(std::ostream& os, const Matrix<Element>& m) {
        os << "[ ";
        for (size_t row = 0; row < m.GetRows(); ++row) {
            os << "[ ";
            for (size_t col = 0; col < m.GetCols(); ++col) {
                os << m(row, col) << " ";
            }
            os << "]\n";
        }
        os << " ]\n";
        return os;
    }

    /**
     * Call switch format for each (ring) element
     *
     */
    void SwitchFormat();
#define NOT_AN_ELEMENT_MATRIX(T)                   \
    template <>                                    \
    void Matrix<T>::SwitchFormat() {               \
        OPENFHE_THROW("Not a matrix of Elements"); \
    }

    /**
     * Multiply the matrix by a vector whose elements are all 1's.  This causes
     * the elements of each row of the matrix to be added and placed into the
     * corresponding position in the output vector.
     *
     * @return the rows x 1 matrix of row sums
     */
    Matrix<Element> MultByUnityVector() const;

    /**
     * Multiply the matrix by a vector of random 1's and 0's, which is the same as
     * adding select elements in each row together. Return a vector that is a rows
     * x 1 matrix.
     *
     * @param ranvec the 0/1 vector of length cols selecting the columns to add
     * @return the rows x 1 matrix of selected row sums
     */
    Matrix<Element> MultByRandomVector(std::vector<int> ranvec) const;

    template <class Archive>
    void save(Archive& ar, std::uint32_t const version) const {
        ar(::cereal::make_nvp("d", m_data));
        ar(::cereal::make_nvp("r", m_rows));
        ar(::cereal::make_nvp("c", m_cols));
    }

    template <class Archive>
    void load(Archive& ar, std::uint32_t const version) {
        if (version > SerializedVersion()) {
            OPENFHE_THROW("serialized object version " + std::to_string(version) +
                          " is from a later version of the library");
        }
        ar(::cereal::make_nvp("d", m_data));
        ar(::cereal::make_nvp("r", m_rows));
        ar(::cereal::make_nvp("c", m_cols));

        // users will need to SetAllocator for any newly deserialized matrix
    }

    std::string SerializedObjectName() const override {
        return "Matrix";
    }
    static uint32_t SerializedVersion() {
        return 1;
    }

  private:
    /**
     * Calls body(i) for every i in [0, count), in parallel over i or, when DCRTPoly elements make better use of
     * the threads for their towers, in a plain loop. An exception thrown by body is rethrown to the caller.
     *
     * @param count number of independent iterations
     * @param body function called with the iteration index
     * @param minGain see ParallelControls::UseOuterLoop; above 1 for cheap bodies, where starting one parallel
     * region per element costs more than the steps saved
     */
    template <typename Body>
    void ParallelFor(size_t count, const Body& body, size_t minGain = 2) const {
        size_t towers = 1;
        if constexpr (IsDCRTPoly<Element>::value) {
            if (m_rows > 0 && m_cols > 0)
                towers = m_data[0][0].GetNumOfElements();
        }
        if (!OpenFHEParallelControls.UseOuterLoop(count, towers, minGain)) {
            for (size_t i = 0; i < count; ++i)
                body(i);
            return;
        }
        ThreadException e;
#pragma omp parallel for num_threads(OpenFHEParallelControls.GetThreadLimit(count))
        for (size_t i = 0; i < count; ++i) {
            try {
                body(i);
            } catch (...) {
                e.CaptureException();
            }
        }
        e.Rethrow();
    }

    data_t m_data;
    uint32_t m_rows;
    uint32_t m_cols;
    alloc_func m_allocZero;
    // mutable int NUM_THREADS = 1;

    // deep copy of data - used for copy constructor
    void deepCopyData(data_t const& src) {
        m_data = src;
    }
};

/**
 * Operator for scalar multiplication of matrix
 *
 * @param e element
 * @param M matrix
 * @return the resulting matrix
 */
template <class Element>
Matrix<Element> operator*(Element const& e, Matrix<Element> const& M) {
    return M.ScalarMult(e);
}

/**
 * Generates a matrix of rotations. See pages 7-8 of
 * https://eprint.iacr.org/2013/297
 *
 * @param inMat the matrix of power-of-2 cyclotomic ring elements to be rotated
 * @return the resulting matrix of big binary integers
 */
template <typename Element>
Matrix<typename Element::Integer> Rotate(Matrix<Element> const& inMat);

/**
 *  Each element becomes a square matrix with columns of that element's
 *  rotations in coefficient form. See pages 7-8 of
 * https://eprint.iacr.org/2013/297
 *
 * @param inMat the matrix of power-of-2 cyclotomic ring elements to be rotated
 * @return the resulting matrix of big binary vectors
 */
template <typename Element>
Matrix<typename Element::Vector> RotateVecResult(Matrix<Element> const& inMat);

/**
 *  Stream output operator
 *
 * @param os stream
 * @param m matrix to be outputted
 * @return the chained stream
 */
template <class Element>
std::ostream& operator<<(std::ostream& os, const Matrix<Element>& m);

/**
 * Gives the Cholesky decomposition of the input matrix.
 * The assumption is that covariance matrix does not have large coefficients
 * because it is formed by discrete gaussians e and s; this implies int32_t can
 * be used This algorithm can be further improved - see the Darmstadt paper
 * section 4.4 http://eprint.iacr.org/2013/297.pdf
 *
 * @param input the matrix for which the Cholesky decomposition is to be
 * computed
 * @return the resulting matrix of floating-point numbers
 */
Matrix<double> Cholesky(const Matrix<int32_t>& input);

/**
 * Gives the Cholesky decomposition of the input matrix, writing the lower-triangular factor
 * into a caller-provided matrix of the same size (the upper triangle is zeroed). See the
 * single-argument overload for the assumptions.
 *
 * @param input the square matrix for which the Cholesky decomposition is to be computed
 * @param result the preallocated rows x rows matrix receiving the factor
 */
void Cholesky(const Matrix<int32_t>& input, Matrix<double>& result);

/**
 * Convert a matrix of integers from BigInteger to int32_t
 * Convert from Z_q to (-q/2, q/2]
 *
 * @param input the input matrix
 * @param modulus the ring modulus
 * @return the resulting matrix of int32_t
 * @throws OpenFHEException if a centered value cannot be represented as int32_t
 */
Matrix<int32_t> ConvertToInt32(const Matrix<BigInteger>& input, const BigInteger& modulus);

/**
 * Convert a matrix of BigVector to int32_t
 * Convert from Z_q to (-q/2, q/2]
 *
 * @param input the input matrix
 * @param modulus the ring modulus
 * @return the resulting matrix of int32_t
 * @throws OpenFHEException if a centered value cannot be represented as int32_t
 */
Matrix<int32_t> ConvertToInt32(const Matrix<BigVector>& input, const BigInteger& modulus);

/**
 * Split a vector of int64_t into a vector of ring elements with ring dimension
 * n
 *
 * @param other the input matrix
 * @param n the ring dimension
 * @param params Poly element params
 * @return the resulting matrix of Poly
 */
template <typename Element>
Matrix<Element> SplitInt64IntoElements(Matrix<int64_t> const& other, size_t n,
                                       const std::shared_ptr<typename Element::Params> params);

#define SPLIT64_FOR_TYPE(T)                                                              \
    template <>                                                                          \
    Matrix<T> SplitInt64IntoElements(Matrix<int64_t> const& other, size_t n,             \
                                     const std::shared_ptr<typename T::Params> params) { \
        auto zero_alloc = T::Allocator(params, Format::COEFFICIENT);                     \
        size_t rows = other.GetRows() / n;                                               \
        Matrix<T> result(zero_alloc, rows, 1);                                           \
        for (size_t row = 0; row < rows; ++row) {                                        \
            std::vector<int64_t> values(n);                                              \
            for (size_t i = 0; i < n; ++i)                                               \
                values[i] = other(row * n + i, 0);                                       \
            result(row, 0) = values;                                                     \
        }                                                                                \
        return result;                                                                   \
    }

/**
 * Another method for splitting a vector of int32_t into a vector of ring
 * elements with ring dimension n
 *
 * @param other the input matrix
 * @param n the ring dimension
 * @param params Poly element params
 * @return the resulting matrix of Poly
 */
template <typename Element>
Matrix<Element> SplitInt32AltIntoElements(Matrix<int32_t> const& other, size_t n,
                                          const std::shared_ptr<typename Element::Params> params);

#define SPLIT32ALT_FOR_TYPE(T)                                                              \
    template <>                                                                             \
    Matrix<T> SplitInt32AltIntoElements(Matrix<int32_t> const& other, size_t n,             \
                                        const std::shared_ptr<typename T::Params> params) { \
        auto zero_alloc = T::Allocator(params, Format::COEFFICIENT);                        \
        size_t rows = other.GetRows();                                                      \
        Matrix<T> result(zero_alloc, rows, 1);                                              \
        for (size_t row = 0; row < rows; ++row) {                                           \
            std::vector<int32_t> values(n);                                                 \
            for (size_t i = 0; i < n; ++i)                                                  \
                values[i] = other(row, i);                                                  \
            result(row, 0) = values;                                                        \
        }                                                                                   \
        return result;                                                                      \
    }

/**
 * Split a vector of int64_t into a vector of ring elements with ring dimension
 * n
 *
 * @param other the input matrix
 * @param n the ring dimension
 * @param params Poly element params
 * @return the resulting matrix of Poly
 */
template <typename Element>
Matrix<Element> SplitInt64AltIntoElements(Matrix<int64_t> const& other, size_t n,
                                          const std::shared_ptr<typename Element::Params> params);

#define SPLIT64ALT_FOR_TYPE(T)                                                              \
    template <>                                                                             \
    Matrix<T> SplitInt64AltIntoElements(Matrix<int64_t> const& other, size_t n,             \
                                        const std::shared_ptr<typename T::Params> params) { \
        auto zero_alloc = T::Allocator(params, Format::COEFFICIENT);                        \
        size_t rows = other.GetRows();                                                      \
        Matrix<T> result(zero_alloc, rows, 1);                                              \
        for (size_t row = 0; row < rows; ++row) {                                           \
            std::vector<int64_t> values(n);                                                 \
            for (size_t i = 0; i < n; ++i)                                                  \
                values[i] = other(row, i);                                                  \
            result(row, 0) = values;                                                        \
        }                                                                                   \
        return result;                                                                      \
    }

}  // namespace lbcrypto
#endif  // SRC_CORE_INCLUDE_MATH_MATRIX_H_
