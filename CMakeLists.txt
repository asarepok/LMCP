cmake_minimum_required(VERSION 3.20)
project(LMCP LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(lmcp
  src/LMCP.cpp
  src/internal/Packet.cpp
  src/internal/Security.cpp
  src/internal/Routing.cpp
)
target_include_directories(lmcp PUBLIC src)

include(CTest)
if(BUILD_TESTING AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/environment_check.cpp")
  add_executable(environment_check tests/environment_check.cpp)
  add_test(NAME environment_check COMMAND environment_check)
endif()
