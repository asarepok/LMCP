cmake_minimum_required(VERSION 3.20)
project(LMCP LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(lmcp
  src/LMCP.cpp
  src/internal/Packet.cpp
  src/internal/AuthMessages.cpp
  src/internal/Security.cpp
  src/internal/monocypher/monocypher.c
  src/internal/monocypher/monocypher-ed25519.c
  src/internal/Routing.cpp
)
target_include_directories(lmcp PUBLIC src)

include(CTest)
if(BUILD_TESTING AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/environment_check.cpp")
  add_executable(environment_check tests/environment_check.cpp)
  add_test(NAME environment_check COMMAND environment_check)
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
endif()
