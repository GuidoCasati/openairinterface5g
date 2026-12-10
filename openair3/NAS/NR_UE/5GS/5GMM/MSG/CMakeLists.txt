# SPDX-License-Identifier: LicenseRef-CSSL-1.0

add_library(fgmm_msg_lib OBJECT
    fgmm_service_request.c
    fgmm_service_accept.c
    fgmm_service_reject.c
    fgmm_registration_reject.c
    fgmm_registration_request.c
    fgmm_registration_accept.c
    fgmm_identity_request.c
    fgmm_identity_response.c
    fgmm_authentication_response.c
    fgmm_security_mode_complete.c
    fgmm_security_mode_reject.c
    fgmm_registration_complete.c
    fgmm_ul_nas_transport.c
    fgmm_deregistration_request_ue_originating.c
    fgmm_authentication_failure.c
    fgmm_authentication_reject.c
    fgmm_configuration_update_command.c
)

target_link_libraries(fgmm_msg_lib PUBLIC nas_utils fgmm_ies_lib fgs_common_ies_lib)
target_include_directories(fgmm_msg_lib PUBLIC .)
