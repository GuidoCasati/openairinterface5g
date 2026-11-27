# SPDX-License-Identifier: LicenseRef-CSSL-1.0

add_subdirectory(QoS)

add_library(fgsm_ies_lib OBJECT fgsm_ies.c)
target_link_libraries(fgsm_ies_lib PUBLIC nas_utils packet_filter_lib)
target_include_directories(fgsm_ies_lib PUBLIC
  ${CMAKE_CURRENT_SOURCE_DIR}
  ${CMAKE_CURRENT_SOURCE_DIR}/..
)

add_subdirectory(MSG)

add_library(fgsm_lib STATIC)
target_link_libraries(fgsm_lib PUBLIC fgsm_ies_lib fgsm_msg_lib packet_filter_lib)

if(ENABLE_TESTS)
  target_compile_definitions(fgsm_ies_lib PRIVATE ENABLE_TESTS)
  target_compile_definitions(fgsm_msg_lib PRIVATE ENABLE_TESTS)
endif()
