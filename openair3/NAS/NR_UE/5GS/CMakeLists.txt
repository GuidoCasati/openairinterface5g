# SPDX-License-Identifier: LicenseRef-CSSL-1.0

add_library(fgs_nas_lib OBJECT fgs_nas_lib.c)
target_link_libraries(fgs_nas_lib PUBLIC nas_utils)
target_include_directories(fgs_nas_lib PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

add_library(fgs_common_ies_lib STATIC fgs_common_ies.c)
target_link_libraries(fgs_common_ies_lib PUBLIC nas_utils ds)
target_include_directories(fgs_common_ies_lib PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

add_library(fgs_lib STATIC)
target_link_libraries(fgs_lib PUBLIC fgs_nas_lib fgs_common_ies_lib)

add_subdirectory(5GMM)
add_subdirectory(5GSM)

if(ENABLE_TESTS)
  add_subdirectory(tests)
  target_compile_definitions(fgs_nas_lib PRIVATE ENABLE_TESTS)
  target_compile_definitions(fgs_common_ies_lib PRIVATE ENABLE_TESTS)
endif()
