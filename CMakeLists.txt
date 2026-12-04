cmake_minimum_required(VERSION 3.16)
project(SecureOTA C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

find_package(OpenSSL REQUIRED)

add_library(secure_ota src/secure_boot.c)
target_include_directories(secure_ota PUBLIC include)
target_link_libraries(secure_ota PRIVATE OpenSSL::Crypto)

add_executable(ota_demo src/ota_demo.c)
target_link_libraries(ota_demo PRIVATE secure_ota)

enable_testing()
add_executable(test_secure_boot test/test_secure_boot.c)
target_link_libraries(test_secure_boot PRIVATE secure_ota)
add_test(NAME secure_boot_tests COMMAND test_secure_boot)
add_test(
    NAME ota_demo_integration
    COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/test/test_ota.sh
            ${CMAKE_BINARY_DIR}/ota_demo
)
