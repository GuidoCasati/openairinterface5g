# SPDX-License-Identifier: LicenseRef-CSSL-1.0

add_library(fgsm_msg_lib OBJECT
  fgsm_pdu_session_establishment_request.c
  fgsm_pdu_session_establishment_accept.c
  fgsm_pdu_session_modification_command.c
  fgsm_pdu_session_modification_complete.c
)

target_link_libraries(fgsm_msg_lib PUBLIC nas_utils log_headers fgsm_ies_lib)
target_include_directories(fgsm_msg_lib PUBLIC .)
