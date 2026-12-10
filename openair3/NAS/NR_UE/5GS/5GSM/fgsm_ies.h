/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*
 * 5GS session management (5GSM) information elements (9.11.4 of 3GPP TS 24.501)
 * that are shared across 5GSM messages. Structures, macros, and encode/decode
 * helpers intended for use within the 5GSM encode/decode library only.
 */

#ifndef FGSM_IES_H
#define FGSM_IES_H

#include <stdint.h>
#include <stdbool.h>
#include "common/5g_packet_filter.h"
#include "common/utils/ds/byte_array.h"
#include "common/utils/utils.h" /* text_info_t, TO_ENUM, TO_TEXT */

/* 5GSM cause (TS 24.501 clause 9.11.4.2 / Table 9.11.4.2.1) */
#define FOREACH_FGSM_CAUSE(CAUSE_DEF)                                                                 \
  CAUSE_DEF(FGSM_CAUSE_Operator_determined_barring, 0x08)                                             \
  CAUSE_DEF(FGSM_CAUSE_Insufficient_resources, 0x1a)                                                  \
  CAUSE_DEF(FGSM_CAUSE_Missing_or_unknown_DNN, 0x1b)                                                  \
  CAUSE_DEF(FGSM_CAUSE_Unknown_PDU_session_type, 0x1c)                                                \
  CAUSE_DEF(FGSM_CAUSE_User_authentication_or_authorization_failed, 0x1d)                             \
  CAUSE_DEF(FGSM_CAUSE_Request_rejected_unspecified, 0x1f)                                            \
  CAUSE_DEF(FGSM_CAUSE_Service_option_not_supported, 0x20)                                            \
  CAUSE_DEF(FGSM_CAUSE_Requested_service_option_not_subscribed, 0x21)                                 \
  CAUSE_DEF(FGSM_CAUSE_Service_option_temporarily_out_of_order, 0x22)                                 \
  CAUSE_DEF(FGSM_CAUSE_PTI_already_in_use, 0x23)                                                      \
  CAUSE_DEF(FGSM_CAUSE_Regular_deactivation, 0x24)                                                    \
  CAUSE_DEF(FGSM_CAUSE_5GS_QoS_not_accepted, 0x25)                                                    \
  CAUSE_DEF(FGSM_CAUSE_Network_failure, 0x26)                                                         \
  CAUSE_DEF(FGSM_CAUSE_Reactivation_requested, 0x27)                                                  \
  CAUSE_DEF(FGSM_CAUSE_Semantic_error_in_the_TFT_operation, 0x29)                                     \
  CAUSE_DEF(FGSM_CAUSE_Syntactical_error_in_the_TFT_operation, 0x2a)                                  \
  CAUSE_DEF(FGSM_CAUSE_Invalid_PDU_session_identity, 0x2b)                                            \
  CAUSE_DEF(FGSM_CAUSE_Semantic_errors_in_packet_filter, 0x2c)                                        \
  CAUSE_DEF(FGSM_CAUSE_Syntactical_error_in_packet_filter, 0x2d)                                      \
  CAUSE_DEF(FGSM_CAUSE_Out_of_LADN_service_area, 0x2e)                                                \
  CAUSE_DEF(FGSM_CAUSE_PTI_mismatch, 0x2f)                                                            \
  CAUSE_DEF(FGSM_CAUSE_PDU_session_type_IPv4_only_allowed, 0x32)                                      \
  CAUSE_DEF(FGSM_CAUSE_PDU_session_type_IPv6_only_allowed, 0x33)                                      \
  CAUSE_DEF(FGSM_CAUSE_PDU_session_does_not_exist, 0x36)                                              \
  CAUSE_DEF(FGSM_CAUSE_PDU_session_type_IPv4v6_only_allowed, 0x39)                                    \
  CAUSE_DEF(FGSM_CAUSE_PDU_session_type_Unstructured_only_allowed, 0x3a)                              \
  CAUSE_DEF(FGSM_CAUSE_Unsupported_5QI_value, 0x3b)                                                   \
  CAUSE_DEF(FGSM_CAUSE_PDU_session_type_Ethernet_only_allowed, 0x3d)                                  \
  CAUSE_DEF(FGSM_CAUSE_Insufficient_resources_for_specific_slice_and_DNN, 0x43)                       \
  CAUSE_DEF(FGSM_CAUSE_Not_supported_SSC_mode, 0x44)                                                  \
  CAUSE_DEF(FGSM_CAUSE_Insufficient_resources_for_specific_slice, 0x45)                               \
  CAUSE_DEF(FGSM_CAUSE_Missing_or_unknown_DNN_in_a_slice, 0x46)                                       \
  CAUSE_DEF(FGSM_CAUSE_Invalid_PTI_value, 0x51)                                                       \
  CAUSE_DEF(FGSM_CAUSE_Maximum_data_rate_per_UE_for_user_plane_integrity_protection_is_too_low, 0x52) \
  CAUSE_DEF(FGSM_CAUSE_Semantic_error_in_the_QoS_operation, 0x53)                                     \
  CAUSE_DEF(FGSM_CAUSE_Syntactical_error_in_the_QoS_operation, 0x54)                                  \
  CAUSE_DEF(FGSM_CAUSE_Invalid_mapped_EPS_bearer_identity, 0x55)                                      \
  CAUSE_DEF(FGSM_CAUSE_UAS_services_not_allowed, 0x56)                                                \
  CAUSE_DEF(FGSM_CAUSE_Semantically_incorrect_message, 0x5f)                                          \
  CAUSE_DEF(FGSM_CAUSE_Invalid_mandatory_information, 0x60)                                           \
  CAUSE_DEF(FGSM_CAUSE_Message_type_non_existent_or_not_implemented, 0x61)                            \
  CAUSE_DEF(FGSM_CAUSE_Message_type_not_compatible_with_the_protocol_state, 0x62)                     \
  CAUSE_DEF(FGSM_CAUSE_Information_element_non_existent_or_not_implemented, 0x63)                     \
  CAUSE_DEF(FGSM_CAUSE_Conditional_IE_error, 0x64)                                                    \
  CAUSE_DEF(FGSM_CAUSE_Message_not_compatible_with_the_protocol_state, 0x65)                          \
  CAUSE_DEF(FGSM_CAUSE_Protocol_error_unspecified, 0x6f)

typedef enum { FOREACH_FGSM_CAUSE(TO_ENUM) } fgsm_cause_t;

static const text_info_t fgsm_cause_s[] = {FOREACH_FGSM_CAUSE(TO_TEXT)};

int encode_fgsm_cause(byte_array_t *buffer, const fgsm_cause_t *cause);
int decode_fgsm_cause(fgsm_cause_t *cause, const byte_array_t *buffer);

/* Rule operation codes - TS 24.501 Table 9.11.4.13.1 */

// clang-format off
#define ROC_RESERVED_0                  0b000 /* Reserved */
#define ROC_CREATE_NEW_QOS_RULE         0b001 /* Create new QoS rule */
#define ROC_DELETE_QOS_RULE             0b010 /* Delete existing QoS rule */
#define ROC_MODIFY_QOS_RULE_ADD_PF      0b011 /* Modify existing QoS rule and add packet filters */
#define ROC_MODIFY_QOS_RULE_REPLACE_PF  0b100 /* Modify existing QoS rule and replace all packet filters */
#define ROC_MODIFY_QOS_RULE_DELETE_PF   0b101 /* Modify existing QoS rule and delete packet filters */
#define ROC_MODIFY_QOS_RULE_WITHOUT_PF  0b110 /* Modify existing QoS rule without modifying packet filters */
#define ROC_RESERVED_1                  0b111 /* Reserved */
// clang-format on

#define MAX_NUM_QOS_RULES 64

/* Max packet filters per QoS rule - TS 24.501 clause 9.11.4.13 */
#define MAX_PF_PER_QOS_RULE 15

/* QoS Rule structure - TS 24.501 9.11.4.13 */

typedef struct qos_rule_s {
  // QoS rule identifier
  uint8_t id;
  // Length of QoS Rule
  uint16_t length;
  // Rule operation code
  uint8_t oc;
  // Default QoS Rule
  bool dqr;
  // Number of packet filters
  uint8_t nb_pf;
  // QoS rule precedence
  uint8_t precedence;
  // QoS Flow Identifier
  uint8_t qfi;
  // Decoded packet filters
  packet_filter_decoded_t packet_filters[MAX_PF_PER_QOS_RULE];
  int num_packet_filters;
  // Packet filter IDs to delete
  uint8_t pf_delete_ids[MAX_PF_PER_QOS_RULE];
  int num_pf_delete;
} qos_rule_t;

typedef struct auth_qos_rules_s {
  uint16_t length; /* Length of QoS rules IE */
  int num_rules; /* Number of decoded rules */
  // QoS rules (M)
  qos_rule_t rule[MAX_NUM_QOS_RULES];
} auth_qos_rule_t; /* QoS Rule as defined in 24.501 Figure 9.11.4.13.2 */

typedef struct session_ambr_s {
  uint8_t length; /* Length of Session-AMBR contents */
  uint8_t unit_dl; /* Unit for Session-AMBR for downlink */
  uint16_t sess_dl; /* Session-AMBR for downlink */
  uint8_t unit_ul; /* Unit for Session-AMBR for uplink */
  uint16_t sess_ul; /* Session-AMBR for uplink */
} session_ambr_t; /* TS 24.501 Figure 9.11.4.14.1 */

typedef struct ext_pP_t {
  uint16_t length;
} ext_pP_t; /* TS 24.008 10.5.6.3A - Omitted, only length is processed*/

typedef struct qos_fd_s {
  uint16_t length;
} qos_fd_t; /* TS 24.501 9.11.4.12 - Omitted, only length is processed*/

/**
 * @brief Decode QoS Rule (9.11.4.13 of 3GPP TS 24.501)
 * @param buf Buffer containing the QoS rule
 * @return Decoded QoS rule structure
 */
qos_rule_t decode_qos_rule(uint8_t *buf);

/**
 * @brief Returns the size of the single QoS rule IE
 * @param rule Pointer to QoS rule structure
 * @return Total length of the QoS rule IE in bytes
 */
uint16_t get_len_qos_rule(qos_rule_t *rule);

#endif /* FGSM_IES_H */
