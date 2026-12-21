# test source files
set(TEST_SRCS test_vectors.cu prng.c)

# Dilithium 2 test vectors
add_executable(test_cuDilithium2 ${TEST_SRCS})
target_compile_definitions(test_cuDilithium2 PRIVATE DILITHIUM_MODE=2)
target_link_libraries(test_cuDilithium2 cuDilithium2)

# Dilithium 3 test vectors
add_executable(test_cuDilithium3 ${TEST_SRCS})
target_compile_definitions(test_cuDilithium3 PRIVATE DILITHIUM_MODE=3)
target_link_libraries(test_cuDilithium3 cuDilithium3)

# Dilithium 5 test vectors
add_executable(test_cuDilithium5 ${TEST_SRCS})
target_compile_definitions(test_cuDilithium5 PRIVATE DILITHIUM_MODE=5)
target_link_libraries(test_cuDilithium5 cuDilithium5)

# Randomized round trips. Official deterministic KATs live in PQHybrid/tests.
foreach(mode IN ITEMS 2 3 5)
    add_test(NAME roundtrip_${mode} COMMAND test_cuDilithium${mode})
endforeach()
