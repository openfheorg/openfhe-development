# Resolve the budget when testall runs, including in an existing build tree.
# The environment variable overrides the value given to CMake.
set(jobs "$ENV{CTEST_PARALLEL_LEVEL}")
if(jobs STREQUAL "")
    set(jobs "${TEST_JOBS}")
endif()
if(jobs STREQUAL "")
    cmake_host_system_information(RESULT jobs QUERY NUMBER_OF_PHYSICAL_CORES)
    include(ProcessorCount)
    ProcessorCount(available)
    if(available GREATER 0 AND (NOT jobs OR available LESS jobs))
        set(jobs "${available}")
    endif()
    if(NOT jobs)
        set(jobs 1)
    endif()
elseif(NOT jobs MATCHES "^[1-9][0-9]*$")
    message(FATAL_ERROR "CTEST_PARALLEL_LEVEL must be a positive integer or empty")
endif()

# testall owns test selection and reporting. Inherited GoogleTest settings can
# otherwise select only part of the suite or make processes share an XML file.
unset(ENV{GTEST_FILTER})
unset(ENV{GTEST_REPEAT})
unset(ENV{GTEST_TOTAL_SHARDS})
unset(ENV{GTEST_SHARD_INDEX})
unset(ENV{GTEST_OUTPUT})

if(CMAKE_VERSION VERSION_GREATER_EQUAL 3.21)
    set(report_args --no-tests=error)
    if(NOT "$ENV{OPENFHE_TEST_JUNIT}" STREQUAL "")
        list(APPEND report_args --output-junit "$ENV{OPENFHE_TEST_JUNIT}")
    endif()
endif()
message(STATUS "testall: CTest parallel level ${jobs}")
execute_process(
    COMMAND "${CMAKE_CTEST_COMMAND}" -C "${TEST_CONFIG}" --parallel "${jobs}"
            --output-on-failure --output-log testall.log ${report_args}
    RESULT_VARIABLE status)
if(NOT status STREQUAL "0")
    message(FATAL_ERROR "CTest failed (${status}). See testall.log for details.")
endif()
