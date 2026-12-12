set(LMCP_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../../..")
get_filename_component(LMCP_ROOT "${LMCP_ROOT}" ABSOLUTE)

build_exec(
  EXECNAME live_routing
  EXECNAME_PREFIX scratch_
  SOURCE_FILES "${CMAKE_CURRENT_SOURCE_DIR}/live_routing.cc"
  LIBRARIES_TO_LINK
    "${ns3-libs}" "${ns3-contrib-libs}"
    "${LMCP_ROOT}/build/liblmcp.a"
    "${LMCP_ROOT}/build/mbedtls/library/libmbedcrypto.a"
    "${LMCP_ROOT}/build/mbedtls/3rdparty/p256-m/libp256m.a"
    "${LMCP_ROOT}/build/mbedtls/3rdparty/everest/libeverest.a"
  EXECUTABLE_DIRECTORY_PATH "${CMAKE_OUTPUT_DIRECTORY}/scratch/"
)
target_include_directories(scratch_live_routing PRIVATE "${LMCP_ROOT}/src")
