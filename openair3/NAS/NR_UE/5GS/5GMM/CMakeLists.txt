# SPDX-License-Identifier: LicenseRef-CSSL-1.0

add_subdirectory(MSG)

target_sources(fgs_5gmm_lib PRIVATE fgmm_ies.c)
target_include_directories(fgs_5gmm_lib PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
