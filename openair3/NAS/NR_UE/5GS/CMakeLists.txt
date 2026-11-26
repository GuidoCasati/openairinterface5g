# SPDX-License-Identifier: LicenseRef-CSSL-1.0

add_subdirectory(5GMM)
add_subdirectory(5GSM/QoS)
add_subdirectory(5GSM/MSG)

if(ENABLE_TESTS)
  target_compile_definitions(fgs_5gmm_lib PRIVATE ENABLE_TESTS)
  target_compile_definitions(fgs_5gsm_lib PRIVATE ENABLE_TESTS)
  add_subdirectory(tests)
endif()
add_library(fgs_lib fgs_nas_lib.c fgs_common_ies.c)

target_link_libraries(fgs_lib PUBLIC
    fgs_5gmm_lib
    fgs_5gsm_lib
    packet_filter_lib
    ds
)

target_include_directories(fgs_lib PUBLIC . 5GMM 5GMM/MSG 5GSM 5GSM/MSG)

if(ENABLE_TESTS)
  target_compile_definitions(fgs_lib PRIVATE ENABLE_TESTS)
endif()
