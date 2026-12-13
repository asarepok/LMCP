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

set(LMCP_CXX_SOURCES
  src/LMCP.cpp
  src/Messaging.cpp
  src/Monitoring.cpp
  src/AppLink.cpp
  src/Stack.cpp
  src/Provisioning.cpp
  src/internal/KeystreamRandom.cpp
  src/internal/Packet.cpp
  src/internal/Messages.cpp
  src/internal/Authentication.cpp
  src/internal/Crypto.cpp
  src/internal/Security.cpp
  src/internal/PacketProcessor.cpp
  src/internal/Routing.cpp
)
set(LMCP_C_SOURCES
  src/internal/monocypher/monocypher.c
  src/internal/monocypher/monocypher-ed25519.c
  src/internal/mbedtls-hkdf/lmcp_hkdf.c
)

# The computer's Mbed TLS 3.6 offers both interfaces that boards use, so the
# library is built once per crypto backend and the crypto tests run on both.
# lmcp uses the Mbed TLS 2/3 functions, like Arduino-ESP32 2.x and 3.x.
# lmcp_psa uses PSA Crypto, like Arduino-ESP32 4.x. See src/internal/Crypto.h.
add_library(lmcp ${LMCP_CXX_SOURCES} ${LMCP_C_SOURCES})
target_include_directories(lmcp PUBLIC src)
target_link_libraries(lmcp PUBLIC mbedcrypto)
target_compile_definitions(lmcp PUBLIC LMCP_CRYPTO_MBEDTLS)

add_library(lmcp_psa ${LMCP_CXX_SOURCES} ${LMCP_C_SOURCES})
target_include_directories(lmcp_psa PUBLIC src)
target_link_libraries(lmcp_psa PUBLIC mbedcrypto)
target_compile_definitions(lmcp_psa PUBLIC LMCP_CRYPTO_PSA)

# Arduino-ESP32 2.x compiles libraries as C++11 and a sketch cannot change
# that, so the library code must not use newer language features. These
# targets only compile; the build fails if a newer feature is used.
foreach(backend MBEDTLS PSA)
  add_library(lmcp_cxx11_check_${backend} OBJECT ${LMCP_CXX_SOURCES})
  set_target_properties(lmcp_cxx11_check_${backend} PROPERTIES
    CXX_STANDARD 11 CXX_STANDARD_REQUIRED ON CXX_EXTENSIONS OFF)
  target_include_directories(lmcp_cxx11_check_${backend} PRIVATE src)
  target_link_libraries(lmcp_cxx11_check_${backend} PRIVATE mbedcrypto)
  target_compile_definitions(lmcp_cxx11_check_${backend} PRIVATE LMCP_CRYPTO_${backend})
  target_compile_options(lmcp_cxx11_check_${backend} PRIVATE -pedantic-errors)
endforeach()

include(CTest)
if(BUILD_TESTING AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration/fixtures/lmcp_packet_fixture.cpp")
  add_executable(lmcp_packet_fixture tests/integration/fixtures/lmcp_packet_fixture.cpp)
  target_link_libraries(lmcp_packet_fixture PRIVATE lmcp)
endif()
if(BUILD_TESTING AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration/fixtures/lmcp_authentication_fixture.cpp")
  add_executable(lmcp_authentication_fixture tests/integration/fixtures/lmcp_authentication_fixture.cpp)
  target_link_libraries(lmcp_authentication_fixture PRIVATE lmcp)
endif()
# A simulated four-node mesh in real time, for developing the lmcp app.
if(BUILD_TESTING AND NOT WIN32 AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration/fixtures/lmcp_mesh_fixture.cpp")
  add_executable(lmcp_mesh_fixture tests/integration/fixtures/lmcp_mesh_fixture.cpp)
  target_link_libraries(lmcp_mesh_fixture PRIVATE lmcp)
endif()
if(BUILD_TESTING AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration/fixtures/lmcp_board_fixture.cpp")
  add_executable(lmcp_board_fixture tests/integration/fixtures/lmcp_board_fixture.cpp)
  target_link_libraries(lmcp_board_fixture PRIVATE lmcp)
  # The provisioning tool's own tests, run against this fixture as a board.
  find_package(Python3 COMPONENTS Interpreter)
  if(Python3_FOUND)
    execute_process(COMMAND ${Python3_EXECUTABLE} -c "import serial, cryptography"
                    RESULT_VARIABLE LMCP_TOOL_MODULES OUTPUT_QUIET ERROR_QUIET)
  endif()
  if(Python3_FOUND AND NOT LMCP_TOOL_MODULES EQUAL 0)
    message(STATUS "lmcp_tool_test skipped: ${Python3_EXECUTABLE} lacks pyserial or cryptography "
                   "(set Python3_EXECUTABLE to a Python that has them)")
  elseif(Python3_FOUND)
    add_test(NAME lmcp_tool_test
             COMMAND ${Python3_EXECUTABLE} -m unittest discover -s tests
             WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/tools/lmcp")
    set_tests_properties(lmcp_tool_test PROPERTIES
                         ENVIRONMENT "LMCP_BOARD_FIXTURE=$<TARGET_FILE:lmcp_board_fixture>")
  endif()
endif()
if(BUILD_TESTING AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/packet_test.cpp")
  set(UNITY_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/.deps/unity" CACHE PATH "Unity source directory")
  if(NOT EXISTS "${UNITY_ROOT}/src/unity.c")
    message(FATAL_ERROR "Unity is missing. Run: git clone --branch v2.7.0 --depth 1 https://github.com/ThrowTheSwitch/Unity.git .deps/unity")
  endif()
  enable_language(C)
  add_library(unity STATIC "${UNITY_ROOT}/src/unity.c")
  target_include_directories(unity PUBLIC "${UNITY_ROOT}/src")
  # Tests that encrypt, decrypt or derive keys also run against lmcp_psa.
  function(lmcp_add_psa_test name source)
    add_executable(${name}_psa ${source})
    target_link_libraries(${name}_psa PRIVATE lmcp_psa unity)
    add_test(NAME ${name}_psa COMMAND ${name}_psa)
  endfunction()

  add_executable(crypto_test tests/crypto_test.cpp)
  target_link_libraries(crypto_test PRIVATE lmcp unity)
  add_test(NAME crypto_test COMMAND crypto_test)
  lmcp_add_psa_test(crypto_test tests/crypto_test.cpp)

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
    lmcp_add_psa_test(security_test tests/security_test.cpp)
  endif()
  if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/packet_processor_test.cpp")
    add_executable(packet_processor_test tests/packet_processor_test.cpp)
    target_link_libraries(packet_processor_test PRIVATE lmcp unity)
    add_test(NAME packet_processor_test COMMAND packet_processor_test)
  endif()
  if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/routing_test.cpp")
    add_executable(routing_test tests/routing_test.cpp)
    target_link_libraries(routing_test PRIVATE lmcp unity)
    add_test(NAME routing_test COMMAND routing_test)
  endif()
  if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration/authentication_test.cpp")
    add_executable(authentication_integration_test tests/integration/authentication_test.cpp)
    target_link_libraries(authentication_integration_test PRIVATE lmcp unity)
    add_test(NAME authentication_integration_test COMMAND authentication_integration_test)
    lmcp_add_psa_test(authentication_integration_test tests/integration/authentication_test.cpp)
  endif()
  if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration/node_routing_test.cpp")
    add_executable(node_routing_integration_test tests/integration/node_routing_test.cpp)
    target_link_libraries(node_routing_integration_test PRIVATE lmcp unity)
    add_test(NAME node_routing_integration_test COMMAND node_routing_integration_test)
  endif()
  if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration/node_exchange_test.cpp")
    add_executable(node_exchange_integration_test tests/integration/node_exchange_test.cpp)
    target_link_libraries(node_exchange_integration_test PRIVATE lmcp unity)
    add_test(NAME node_exchange_integration_test COMMAND node_exchange_integration_test)
    lmcp_add_psa_test(node_exchange_integration_test tests/integration/node_exchange_test.cpp)
  endif()
  add_executable(monitoring_test tests/monitoring_test.cpp)
  target_link_libraries(monitoring_test PRIVATE lmcp unity)
  add_test(NAME monitoring_test COMMAND monitoring_test)
  add_executable(messaging_test tests/messaging_test.cpp)
  target_link_libraries(messaging_test PRIVATE lmcp unity)
  add_test(NAME messaging_test COMMAND messaging_test)
  add_executable(messaging_integration_test tests/integration/messaging_test.cpp)
  target_link_libraries(messaging_integration_test PRIVATE lmcp unity)
  add_test(NAME messaging_integration_test COMMAND messaging_integration_test)
  add_executable(stack_integration_test tests/integration/stack_test.cpp)
  target_link_libraries(stack_integration_test PRIVATE lmcp unity)
  add_test(NAME stack_integration_test COMMAND stack_integration_test)
  add_executable(provisioning_test tests/provisioning_test.cpp)
  target_link_libraries(provisioning_test PRIVATE lmcp unity)
  add_test(NAME provisioning_test COMMAND provisioning_test)
  if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration/static_routes_test.cpp")
    add_executable(static_routes_integration_test tests/integration/static_routes_test.cpp)
    target_link_libraries(static_routes_integration_test PRIVATE lmcp unity)
    add_test(NAME static_routes_integration_test COMMAND static_routes_integration_test)
  endif()
endif()
