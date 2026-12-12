cmake_minimum_required(VERSION 3.20)
project(LMCP LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(MBEDTLS_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/.deps/mbedtls" CACHE PATH "Mbed TLS source directory")
if(NOT EXISTS "${MBEDTLS_ROOT}/CMakeLists.txt")
  message(FATAL_ERROR "Mbed TLS is missing. Run: git clone --branch mbedtls-3.6.8 --depth 1 --recurse-submodules https://github.com/Mbed-TLS/mbedtls.git .deps/mbedtls")
endif()

function(add_lmcp_mbedtls)
  set(CMAKE_POLICY_DEFAULT_CMP0077 NEW)
  set(ENABLE_PROGRAMS OFF)
  set(ENABLE_TESTING OFF)
  add_subdirectory("${MBEDTLS_ROOT}" "${CMAKE_CURRENT_BINARY_DIR}/mbedtls" EXCLUDE_FROM_ALL)
endfunction()
add_lmcp_mbedtls()

add_library(lmcp
  src/LMCP.cpp
  src/internal/Packet.cpp
  src/internal/Messages.cpp
  src/internal/Authentication.cpp
  src/internal/Security.cpp
  src/internal/PacketProcessor.cpp
  src/internal/monocypher/monocypher.c
  src/internal/monocypher/monocypher-ed25519.c
  src/internal/Routing.cpp
)
target_include_directories(lmcp PUBLIC src)
target_link_libraries(lmcp PUBLIC mbedcrypto)

include(CTest)
if(BUILD_TESTING AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration/fixtures/lmcp_packet_fixture.cpp")
  add_executable(lmcp_packet_fixture tests/integration/fixtures/lmcp_packet_fixture.cpp)
  target_link_libraries(lmcp_packet_fixture PRIVATE lmcp)
endif()
if(BUILD_TESTING AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration/fixtures/lmcp_authentication_fixture.cpp")
  add_executable(lmcp_authentication_fixture tests/integration/fixtures/lmcp_authentication_fixture.cpp)
  target_link_libraries(lmcp_authentication_fixture PRIVATE lmcp)
endif()
if(BUILD_TESTING AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/packet_test.cpp")
  set(UNITY_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/.deps/unity" CACHE PATH "Unity source directory")
  if(NOT EXISTS "${UNITY_ROOT}/src/unity.c")
    message(FATAL_ERROR "Unity is missing. Run: git clone --branch v2.7.0 --depth 1 https://github.com/ThrowTheSwitch/Unity.git .deps/unity")
  endif()
  enable_language(C)
  add_library(unity STATIC "${UNITY_ROOT}/src/unity.c")
  target_include_directories(unity PUBLIC "${UNITY_ROOT}/src")
  add_executable(packet_test tests/packet_test.cpp)
  target_link_libraries(packet_test PRIVATE lmcp unity)
  add_test(NAME packet_test COMMAND packet_test)

  if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/identity_test.cpp")
    add_executable(identity_test tests/identity_test.cpp)
    target_link_libraries(identity_test PRIVATE lmcp unity)
    add_test(NAME identity_test COMMAND identity_test)
  endif()
  if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/security_test.cpp")
    add_executable(security_test tests/security_test.cpp)
    target_link_libraries(security_test PRIVATE lmcp unity)
    add_test(NAME security_test COMMAND security_test)
  endif()
  if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/packet_processor_test.cpp")
    add_executable(packet_processor_test tests/packet_processor_test.cpp)
    target_link_libraries(packet_processor_test PRIVATE lmcp unity)
    add_test(NAME packet_processor_test COMMAND packet_processor_test)
  endif()
  if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration/authentication_test.cpp")
    add_executable(authentication_integration_test tests/integration/authentication_test.cpp)
    target_link_libraries(authentication_integration_test PRIVATE lmcp unity)
    add_test(NAME authentication_integration_test COMMAND authentication_integration_test)
  endif()
endif()
