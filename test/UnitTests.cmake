# Older GoogleTest modules can silently drop cases when GoogleTest truncates a
# parameter description between '[' and ']'. NO_PRETTY_VALUES alone cannot fix it.
if(CMAKE_CROSSCOMPILING OR CMAKE_VERSION VERSION_LESS 3.23)
    message(STATUS "testall (CMake ${CMAKE_VERSION}): serial whole binaries "
                   "(per-case discovery requires a native build and CMake >= 3.23)")
elseif(NOT WITH_TEST_DISCOVERY)
    message(STATUS "testall (CMake ${CMAKE_VERSION}): serial whole binaries (WITH_TEST_DISCOVERY=OFF)")
else()
    include(GoogleTest)
    if(NATIVE_SIZE EQUAL 32)
        message(STATUS "testall (CMake ${CMAKE_VERSION}): parallel BinFHE cases only (NATIVE_SIZE=32)")
    else()
        message(STATUS "testall (CMake ${CMAKE_VERSION}): parallel PKE and BinFHE cases, whole core binary")
    endif()
endif()

add_custom_target(testall
    COMMAND "${CMAKE_COMMAND}" "-DTEST_CONFIG=$<CONFIG>" "-DTEST_JOBS=${CTEST_PARALLEL_LEVEL}"
            -P "${PROJECT_SOURCE_DIR}/test/RunTests.cmake"
    WORKING_DIRECTORY "${PROJECT_BINARY_DIR}"
    USES_TERMINAL
    VERBATIM)

# Call in the directory defining the executable so discovery and the
# TEST_INCLUDE_FILES hook share the same CTest directory scope.
function(openfhe_register_tests module)
    if(NATIVE_SIZE EQUAL 32 AND NOT module STREQUAL "binfhe")
        return() # Only BinFHE links test cases for 32-bit native integers.
    endif()

    set(target "${module}_tests")
    add_dependencies(testall ${target})
    # Direct CTest and IDE runs bypass RunTests.cmake. GoogleTest treats
    # both shard settings at -1 as unsharded and rejects empty values.
    set(gtest_environment GTEST_REPEAT=1 GTEST_TOTAL_SHARDS=-1 GTEST_SHARD_INDEX=-1)
    if(NOT WITH_TEST_DISCOVERY OR module STREQUAL "core")
        # Preserve OpenMP defaults, in particular for UTParallel and UTMatrix.
        add_test(NAME ${module}.all COMMAND ${target} WORKING_DIRECTORY "${PROJECT_BINARY_DIR}")
        set_tests_properties(${module}.all PROPERTIES LABELS "${module}" RUN_SERIAL TRUE TIMEOUT 7200
            ENVIRONMENT "${gtest_environment};GTEST_FILTER=*")
    else()
        # Main_TestAll.cpp rewrites "*" to omit *_VERY_LONG. Keep the
        # inventory check and discovery on the same default filter.
        gtest_discover_tests(${target}
            DISCOVERY_MODE PRE_TEST
            DISCOVERY_TIMEOUT 60
            WORKING_DIRECTORY "${PROJECT_BINARY_DIR}"
            TEST_PREFIX "${module}."
            TEST_FILTER "*"
            NO_PRETTY_TYPES NO_PRETTY_VALUES
            PROPERTIES LABELS "${module}" TIMEOUT 3600)
        get_target_property(test_dir ${target} RUNTIME_OUTPUT_DIRECTORY)
        if(CMAKE_CONFIGURATION_TYPES)
            string(APPEND test_dir "/\${CTEST_CONFIGURATION_TYPE}")
        endif()
        configure_file("${PROJECT_SOURCE_DIR}/test/CheckTests.cmake.in" "${target}_check.cmake" @ONLY)
        set_property(DIRECTORY APPEND PROPERTY TEST_INCLUDE_FILES
            "${CMAKE_CURRENT_BINARY_DIR}/${target}_check.cmake")
    endif()
endfunction()
