# SPDX-License-Identifier: LicenseRef-CSSL-1.0

add_library(fgmm_ies_lib OBJECT fgmm_ies.c)
target_link_libraries(fgmm_ies_lib PUBLIC nas_utils)
target_include_directories(fgmm_ies_lib PUBLIC
  ${CMAKE_CURRENT_SOURCE_DIR}
  ${CMAKE_CURRENT_SOURCE_DIR}/..
)

add_subdirectory(MSG)

add_library(fgmm_lib STATIC)
target_link_libraries(fgmm_lib PUBLIC fgmm_ies_lib fgmm_msg_lib fgs_common_ies_lib)

if(ENABLE_TESTS)
  target_compile_definitions(fgmm_ies_lib PRIVATE ENABLE_TESTS)
  target_compile_definitions(fgmm_msg_lib PRIVATE ENABLE_TESTS)
endif()
