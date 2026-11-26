/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*
 * Shared 5GS NAS framing (9.1.1 of 3GPP TS 24.501).
 * Message type IE values: tables 9.7.1 (5GMM) and 9.7.2 (5GSM).
 */

#ifndef FGS_NAS_LIB_H
#define FGS_NAS_LIB_H

#include <stdint.h>
#include "fgs_nas_utils.h"

/* Message type definitions for:
 * (a) 5GS Mobility Management (5GMM) (IDs 0x41-0x68)
 *     Table 9.7.1 of 3GPP TS 24.501
 * (b) 5GS Session Management (5GSM) (IDs 0xc1-0xd6)
 *     Table 9.7.2 of 3GPP TS 24.501 */
#define FOREACH_TYPE(TYPE_DEF)                              \
  TYPE_DEF(FGS_REGISTRATION_REQUEST, 0x41)                  \
  TYPE_DEF(FGS_REGISTRATION_ACCEPT, 0x42)                   \
  TYPE_DEF(FGS_REGISTRATION_COMPLETE, 0x43)                 \
  TYPE_DEF(FGS_REGISTRATION_REJECT, 0x44)                   \
  TYPE_DEF(FGS_DEREGISTRATION_REQUEST_UE_ORIGINATING, 0x45) \
  TYPE_DEF(FGS_DEREGISTRATION_ACCEPT_UE_ORIGINATING, 0x46)  \
  TYPE_DEF(FGS_DEREGISTRATION_REQUEST_UE_TERMINATED, 0x47)  \
  TYPE_DEF(FGS_DEREGISTRATION_ACCEPT_UE_TERMINATED, 0x48)   \
  TYPE_DEF(FGS_SERVICE_REQUEST, 0x4c)                       \
  TYPE_DEF(FGS_SERVICE_REJECT, 0x4d)                        \
  TYPE_DEF(FGS_SERVICE_ACCEPT, 0x4e)                        \
  TYPE_DEF(FGS_CONTROL_PLANE_SERVICE_REQUEST, 0x4f)         \
  TYPE_DEF(FGS_NSS_AUTHENTICATION_COMMAND, 0x50)            \
  TYPE_DEF(FGS_NSS_AUTHENTICATION_COMPLETE, 0x51)           \
  TYPE_DEF(FGS_NSS_AUTHENTICATION_RESULT, 0x52)             \
  TYPE_DEF(FGS_CONFIGURATION_UPDATE_COMMAND, 0x54)          \
  TYPE_DEF(FGS_CONFIGURATION_UPDATE_COMPLETE, 0x55)         \
  TYPE_DEF(FGS_AUTHENTICATION_REQUEST, 0x56)                \
  TYPE_DEF(FGS_AUTHENTICATION_RESPONSE, 0x57)               \
  TYPE_DEF(FGS_AUTHENTICATION_REJECT, 0x58)                 \
  TYPE_DEF(FGS_AUTHENTICATION_FAILURE, 0x59)                \
  TYPE_DEF(FGS_AUTHENTICATION_RESULT, 0x5a)                 \
  TYPE_DEF(FGS_IDENTITY_REQUEST, 0x5b)                      \
  TYPE_DEF(FGS_IDENTITY_RESPONSE, 0x5c)                     \
  TYPE_DEF(FGS_SECURITY_MODE_COMMAND, 0x5d)                 \
  TYPE_DEF(FGS_SECURITY_MODE_COMPLETE, 0x5e)                \
  TYPE_DEF(FGS_SECURITY_MODE_REJECT, 0x5f)                  \
  TYPE_DEF(FGS_5GMM_STATUS, 0x64)                           \
  TYPE_DEF(FGS_NOTIFICATION, 0x65)                          \
  TYPE_DEF(FGS_NOTIFICATION_RESPONSE, 0x66)                 \
  TYPE_DEF(FGS_UPLINK_NAS_TRANSPORT, 0x67)                  \
  TYPE_DEF(FGS_DOWNLINK_NAS_TRANSPORT, 0x68)                \
  TYPE_DEF(FGS_PDU_SESSION_ESTABLISHMENT_REQ, 0xc1)         \
  TYPE_DEF(FGS_PDU_SESSION_ESTABLISHMENT_ACC, 0xc2)         \
  TYPE_DEF(FGS_PDU_SESSION_ESTABLISHMENT_REJ, 0xc3)         \
  TYPE_DEF(FGS_PDU_SESSION_AUTH_COMMAND, 0xc5)              \
  TYPE_DEF(FGS_PDU_SESSION_AUTH_COMPLETE, 0xc6)             \
  TYPE_DEF(FGS_PDU_SESSION_AUTH_RESULT, 0xc7)               \
  TYPE_DEF(FGS_PDU_SESSION_MODIFICATION_REQ, 0xc9)          \
  TYPE_DEF(FGS_PDU_SESSION_MODIFICATION_REJ, 0xca)          \
  TYPE_DEF(FGS_PDU_SESSION_MODIFICATION_COMMAND, 0xcb)      \
  TYPE_DEF(FGS_PDU_SESSION_MODIFICATION_COMPLETE, 0xcc)     \
  TYPE_DEF(FGS_PDU_SESSION_MODIFICATION_COMMAND_REJ, 0xcd)  \
  TYPE_DEF(FGS_PDU_SESSION_RELEASE_REQ, 0xd1)               \
  TYPE_DEF(FGS_PDU_SESSION_RELEASE_REJ, 0xd2)               \
  TYPE_DEF(FGS_PDU_SESSION_RELEASE_COMMAND, 0xd3)           \
  TYPE_DEF(FGS_PDU_SESSION_RELEASE_COMPLETE, 0xd4)          \
  TYPE_DEF(FGS_5GSM_STATUS, 0xd6)

// 5GS NAS message type identifiers (message type IE, 3GPP TS 24.501 tables 9.7.1 and 9.7.2)
typedef enum { FOREACH_TYPE(TO_ENUM) } fgs_nas_msg_t;

#define FOREACH_HEADER(TYPE_DEF)                     \
  TYPE_DEF(PLAIN_5GS_MSG, 0)                         \
  TYPE_DEF(INTEGRITY_PROTECTED, 1)                   \
  TYPE_DEF(INTEGRITY_PROTECTED_AND_CIPHERED, 2)      \
  TYPE_DEF(INTEGRITY_PROTECTED_WITH_NEW_SECU_CTX, 3) \
  TYPE_DEF(INTEGRITY_PROTECTED_AND_CIPHERED_WITH_NEW_SECU_CTX, 4)

typedef enum { FOREACH_HEADER(TO_ENUM) } Security_header_t;

static const text_info_t message_text_info[] = {FOREACH_TYPE(TO_TEXT)};
static const text_info_t security_header_type_s[] = {FOREACH_HEADER(TO_TEXT)};

// Table 9.11.4.2.1: 5GSM cause information element
#define FOREACH_CAUSE_SECU(CAUSE_SECU_DEF)                                                               \
  CAUSE_SECU_DEF(Security_Operator_determined_barring, 0x08)                                             \
  CAUSE_SECU_DEF(Security_Insufficient_resources, 0x1a)                                                  \
  CAUSE_SECU_DEF(Security_Missing_or_unknown_DNN, 0x1b)                                                  \
  CAUSE_SECU_DEF(Security_Unknown_PDU_session_type, 0x1c)                                                \
  CAUSE_SECU_DEF(Security_User_authentication_or_authorization_failed, 0x1d)                             \
  CAUSE_SECU_DEF(Security_Request_rejected_unspecified, 0x1f)                                            \
  CAUSE_SECU_DEF(Security_Service_option_not_supported, 0x20)                                            \
  CAUSE_SECU_DEF(Security_Requested_service_option_not_subscribed, 0x21)                                 \
  CAUSE_SECU_DEF(Security_Service_option_temporarily_out_of_order, 0x22)                                 \
  CAUSE_SECU_DEF(Security_PTI_already_in_use, 0x23)                                                      \
  CAUSE_SECU_DEF(Security_Regular_deactivation, 0x24)                                                    \
  CAUSE_SECU_DEF(Security_Network_failure, 0x26)                                                         \
  CAUSE_SECU_DEF(Security_Reactivation_requested, 0x27)                                                  \
  CAUSE_SECU_DEF(Security_Semantic_error_in_the_TFT_operation, 0x29)                                     \
  CAUSE_SECU_DEF(Security_Syntactical_error_in_the_TFT_operation, 0x2a)                                  \
  CAUSE_SECU_DEF(Security_Invalid_PDU_session_identity, 0x2b)                                            \
  CAUSE_SECU_DEF(Security_Semantic_errors_in_packet_filter, 0x2c)                                        \
  CAUSE_SECU_DEF(Security_Syntactical_error_in_packet_filter, 0x2d)                                      \
  CAUSE_SECU_DEF(Security_Out_of_LADN_service_area, 0x2e)                                                \
  CAUSE_SECU_DEF(Security_PTI_mismatch, 0x2f)                                                            \
  CAUSE_SECU_DEF(Security_PDU_session_type_IPv4_only_allowed, 0x32)                                      \
  CAUSE_SECU_DEF(Security_PDU_session_type_IPv6_only_allowed, 0x33)                                      \
  CAUSE_SECU_DEF(Security_PDU_session_does_not_exist, 0x36)                                              \
  CAUSE_SECU_DEF(Security_PDU_session_type_IPv4v6_only_allowed, 0x39)                                    \
  CAUSE_SECU_DEF(Security_PDU_session_type_Unstructured_only_allowed, 0x3a)                              \
  CAUSE_SECU_DEF(Security_PDU_session_type_Ethernet_only_allowed, 0x3d)                                  \
  CAUSE_SECU_DEF(Security_Insufficient_resources_for_specific_slice_and_DNN, 0x43)                       \
  CAUSE_SECU_DEF(Security_Not_supported_SSC_mode, 0x44)                                                  \
  CAUSE_SECU_DEF(Security_Insufficient_resources_for_specific_slice, 0x45)                               \
  CAUSE_SECU_DEF(Security_Missing_or_unknown_DNN_in_a_slice, 0x46)                                       \
  CAUSE_SECU_DEF(Security_Invalid_PTI_value, 0x51)                                                       \
  CAUSE_SECU_DEF(Security_Maximum_data_rate_per_UE_for_user_plane_integrity_protection_is_too_low, 0x52) \
  CAUSE_SECU_DEF(Security_Semantic_error_in_the_QoS_operation, 0x53)                                     \
  CAUSE_SECU_DEF(Security_Syntactical_error_in_the_QoS_operation, 0x54)                                  \
  CAUSE_SECU_DEF(Security_Invalid_mapped_EPS_bearer_identity, 0x55)                                      \
  CAUSE_SECU_DEF(Security_Semantically_incorrect_message, 0x5f)                                          \
  CAUSE_SECU_DEF(Security_Invalid_mandatory_information, 0x60)                                           \
  CAUSE_SECU_DEF(Security_Message_type_non_existent_or_not_implemented, 0x61)                            \
  CAUSE_SECU_DEF(Security_Message_type_not_compatible_with_the_protocol_state, 0x62)                     \
  CAUSE_SECU_DEF(Security_Information_element_non_existent_or_not_implemented, 0x63)                     \
  CAUSE_SECU_DEF(Security_Conditional_IE_error, 0x64)                                                    \
  CAUSE_SECU_DEF(Security_Message_not_compatible_with_the_protocol_state, 0x65)                          \
  CAUSE_SECU_DEF(Security_Protocol_error_unspecified, 0x6f)

static const text_info_t cause_secu_text_info[] = {FOREACH_CAUSE_SECU(TO_TEXT)};

typedef enum { FOREACH_CAUSE_SECU(TO_ENUM) } cause_secu_id_t;

/**
 * Security protected 5GS NAS message header (9.1.1 of 3GPP TS 24.501)
 * either 5GMM or 5GSM
 */
typedef struct {
  uint8_t protocol_discriminator;
  uint8_t security_header_type;
  uint32_t message_authentication_code;
  uint8_t sequence_number;
} __attribute__((packed)) fgs_nas_message_security_header_t;

typedef enum fgs_protocol_discriminator_e {
  FGS_MOBILITY_MANAGEMENT_MESSAGE = 0x7E,
  FGS_SESSION_MANAGEMENT_MESSAGE = 0x2E,
} fgs_protocol_discriminator_t;

/* Plain 5GMM header (TS 24.501 clause 9.1.1; L3 framing TS 24.007 clause 11.2.3.1) */
typedef struct {
  uint8_t ex_protocol_discriminator;
  uint8_t security_header_type;
  uint8_t message_type;
} fgmm_msg_header_t;

/* Plain 5GSM header (TS 24.501 clause 9.1.1) */
typedef struct {
  uint8_t ex_protocol_discriminator;
  uint8_t pdu_session_id;
  uint8_t pti;
  uint8_t message_type;
} fgsm_msg_header_t;

int nas_protected_security_header_encode(uint8_t *buffer, const fgs_nas_message_security_header_t *header, int length);
int decode_5gs_security_protected_header(fgs_nas_message_security_header_t *header, const uint8_t *buf, uint32_t len);
int _nas_mm_msg_encode_header(const fgmm_msg_header_t *header, uint8_t *buffer, uint32_t len);
int decode_5gmm_msg_header(fgmm_msg_header_t *mm_header, const uint8_t *buffer, uint32_t len);
int decode_5gsm_msg_header(fgsm_msg_header_t *sm_header, const uint8_t *buffer, uint32_t len);

#endif /* FGS_NAS_LIB_H */
