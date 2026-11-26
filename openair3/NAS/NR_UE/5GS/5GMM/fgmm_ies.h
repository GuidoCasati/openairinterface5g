/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*
 * 5GS mobility management (5GMM) information elements (9.11.3 of 3GPP TS 24.501)
 * that are shared across 5GMM messages. Structures, macros, and encode/decode
 * helpers intended for use within the 5GMM encode/decode library only.
 */

#ifndef FGMM_IES_H
#define FGMM_IES_H

#include <stdint.h>
#include <stdbool.h>
#include "common/utils/ds/byte_array.h"
#include "common/utils/utils.h" /* text_info_t, TO_ENUM, TO_TEXT */
#include "OctetString.h"
#include "fgs_nas_utils.h"

/* PDU Session Status and PDU Session Reactivation Result IEs share the same bitmap
   (TS 24.501 clauses 9.11.3.44 / 9.11.3.42) */
#define MIN_PDU_SESSION_CONTENTS_LEN 2
#define MAX_NUM_PSI 16
#define MAX_NUM_PDU_ERRORS 256

typedef enum { PDU_SESSION_INACTIVE = 0, PDU_SESSION_ACTIVE } PSI_status_t;

typedef enum { REACTIVATION_SUCCESS = 0, REACTIVATION_FAILED } PSI_reactivation_t;

#define FOREACH_SA_IEI(IEI_DEF)                           \
  IEI_DEF(IEI_ALLOWED_PDU_SESSION_STATUS, 0x25)           \
  IEI_DEF(IEI_PDU_SESSION_REACT_RESULT, 0x26)             \
  IEI_DEF(IEI_PAGING_RESTRICTION, 0x28)                   \
  IEI_DEF(IEI_UE_REQUEST_TYPE, 0x29)                      \
  IEI_DEF(IEI_UPLINK_DATA_STATUS, 0x40)                   \
  IEI_DEF(IEI_PDU_SESSION_STATUS, 0x50)                   \
  IEI_DEF(IEI_T3446_VALUE, 0x5F)                          \
  IEI_DEF(IEI_T3448_VALUE, 0x6B)                          \
  IEI_DEF(IEI_FGS_NAS_MESSAGE_CONTAINER, 0x71)            \
  IEI_DEF(IEI_PDU_SESSION_REACT_RESULT_ERROR_CAUSE, 0x72) \
  IEI_DEF(IEI_CAG_INFO_LIST, 0x75)                        \
  IEI_DEF(IEI_EAPMSG, 0x78)

// Enum for Service Request procedure IEIs
typedef enum { FOREACH_SA_IEI(TO_ENUM) } nas_service_IEI_t;

static const text_info_t sa_iei_s[] = {FOREACH_SA_IEI(TO_TEXT)};

// table  9.11.3.2.1
#define FOREACH_CAUSE(CAUSE_DEF)                                                \
  CAUSE_DEF(Illegal_UE, 0x3)                                                    \
  CAUSE_DEF(PEI_not_accepted, 0x5)                                              \
  CAUSE_DEF(Illegal_ME, 0x6)                                                    \
  CAUSE_DEF(SGS_services_not_allowed, 0x7)                                      \
  CAUSE_DEF(UE_identity_cannot_be_derived_by_the_network, 0x9)                  \
  CAUSE_DEF(Implicitly_de_registered, 0x0a)                                     \
  CAUSE_DEF(PLMN_not_allowed, 0x0b)                                             \
  CAUSE_DEF(Tracking_area_not_allowed, 0x0c)                                    \
  CAUSE_DEF(Roaming_not_allowed_in_this_tracking_area, 0x0d)                    \
  CAUSE_DEF(No_suitable_cells_in_tracking_area, 0x0f)                           \
  CAUSE_DEF(MAC_failure, 0x14)                                                  \
  CAUSE_DEF(Synch_failure, 0x15)                                                \
  CAUSE_DEF(Congestion, 0x16)                                                   \
  CAUSE_DEF(UE_security_capabilities_mismatch, 0x17)                            \
  CAUSE_DEF(Security_mode_rejected_unspecified, 0x18)                           \
  CAUSE_DEF(Non_5G_authentication_unacceptable, 0x1a)                           \
  CAUSE_DEF(N1_mode_not_allowed, 0x1b)                                          \
  CAUSE_DEF(Restricted_service_area, 0x1c)                                      \
  CAUSE_DEF(Redirection_to_EPC_required, 0x1f)                                  \
  CAUSE_DEF(LADN_not_available, 0x2b)                                           \
  CAUSE_DEF(No_network_slices_available, 0x3e)                                  \
  CAUSE_DEF(Maximum_number_of_PDU_sessions_reached, 0x41)                       \
  CAUSE_DEF(Insufficient_resources_for_specific_slice_and_DNN, 0x43)            \
  CAUSE_DEF(Insufficient_resources_for_specific_slice, 0x45)                    \
  CAUSE_DEF(ngKSI_already_in_use, 0x47)                                         \
  CAUSE_DEF(Non_3GPP_access_to_5GCN_not_allowed, 0x48)                          \
  CAUSE_DEF(Serving_network_not_authorized, 0x49)                               \
  CAUSE_DEF(Temporarily_not_authorized_for_this_SNPN, 0x4A)                     \
  CAUSE_DEF(Permanently_not_authorized_for_this_SNPN, 0x4b)                     \
  CAUSE_DEF(Not_authorized_for_this_CAG_or_authorized_for_CAG_cells_only, 0x4c) \
  CAUSE_DEF(Wireline_access_area_not_allowed, 0x4d)                             \
  CAUSE_DEF(Payload_was_not_forwarded, 0x5a)                                    \
  CAUSE_DEF(DNN_not_supported_or_not_subscribed_in_the_slice, 0x5b)             \
  CAUSE_DEF(Insufficient_user_plane_resources_for_the_PDU_session, 0x5c)        \
  CAUSE_DEF(Semantically_incorrect_message, 0x5f)                               \
  CAUSE_DEF(Invalid_mandatory_information, 0x60)                                \
  CAUSE_DEF(Message_type_non_existent_or_not_implemented, 0x61)                 \
  CAUSE_DEF(Message_type_not_compatible_with_the_protocol_state, 0x62)          \
  CAUSE_DEF(Information_element_non_existent_or_not_implemented, 0x63)          \
  CAUSE_DEF(Conditional_IE_error, 0x64)                                         \
  CAUSE_DEF(Message_not_compatible_with_the_protocol_state, 0x65)               \
  CAUSE_DEF(Protocol_error_unspecified, 0x67)

typedef enum { FOREACH_CAUSE(TO_ENUM) } cause_id_t;

static const text_info_t fgmm_cause_s[] = {FOREACH_CAUSE(TO_TEXT)};

static const text_info_t cause_text_info[] = {FOREACH_CAUSE(TO_TEXT)};

int encode_pdu_session_ie(byte_array_t *buffer, nas_service_IEI_t iei, const uint8_t *psi);
int skip_pdu_session_ie(const uint8_t *buffer, size_t remaining);
int decode_pdu_session_ie(uint8_t *psi, const byte_array_t *buffer, bool *present);
int encode_fgs_nas_cause(byte_array_t *buffer, const cause_id_t *cause);
int decode_fgs_nas_cause(cause_id_t *cause, const byte_array_t *buffer);

/* 5GS mobile identity (TS 24.501 clause 9.11.3.4) */
// 4x 1bit according to 9.11.3.4 5GS mobile identity (type 5G-S-TMSI)
#define DIGIT1 0xF

typedef struct {
  uint8_t spare: 5;
  uint8_t typeofidentity: 3;
} NoIdentity5GSMobileIdentity_t;

typedef struct {
  uint8_t spare1: 1;
  uint8_t supiformat: 3;
  uint8_t spare2: 1;
  uint8_t typeofidentity: 3;
  uint8_t mccdigit2: 4;
  uint8_t mccdigit1: 4;
  uint8_t mncdigit3: 4;
  uint8_t mccdigit3: 4;
  uint8_t mncdigit2: 4;
  uint8_t mncdigit1: 4;
  uint8_t routingindicatordigit2: 4;
  uint8_t routingindicatordigit1: 4;
  uint8_t routingindicatordigit4: 4;
  uint8_t routingindicatordigit3: 4;
  uint8_t spare3: 1;
  uint8_t spare4: 1;
  uint8_t spare5: 1;
  uint8_t spare6: 1;
  uint8_t protectionschemeId: 4;
  uint8_t homenetworkpki;
  char schemeoutput[128];
} Suci5GSMobileIdentity_t;

typedef struct {
  uint8_t spare: 4;
  uint8_t oddeven: 1;
  uint8_t typeofidentity: 3;
  uint8_t mccdigit2: 4;
  uint8_t mccdigit1: 4;
  uint8_t mncdigit3: 4;
  uint8_t mccdigit3: 4;
  uint8_t mncdigit2: 4;
  uint8_t mncdigit1: 4;
  uint8_t amfregionid;
  uint16_t amfsetid: 10;
  uint16_t amfpointer: 6;
  uint32_t tmsi;
} Guti5GSMobileIdentity_t;

typedef struct {
  uint8_t digit1: 4;
  uint8_t oddeven: 1;
  uint8_t typeofidentity: 3;
  uint8_t digitp1: 4;
  uint8_t digitp: 4;
} Imei5GSMobileIdentity_t;

typedef struct {
  uint8_t digittac01: 4;
  uint8_t oddeven: 1;
  uint8_t typeofidentity: 3;
  uint8_t digittac02: 4;
  uint8_t digittac03: 4;
  uint8_t digittac04: 4;
  uint8_t digittac05: 4;
  uint8_t digittac06: 4;
  uint8_t digittac07: 4;
  uint8_t digittac08: 4;
  uint8_t digit09: 4;
  uint8_t digit10: 4;
  uint8_t digit11: 4;
  uint8_t digit12: 4;
  uint8_t digit13: 4;
  uint8_t digit14: 4;
  uint8_t digitsv1: 4;
  uint8_t digitsv2: 4;
  uint8_t spare: 4;
} Imeisv5GSMobileIdentity_t;

typedef struct {
  uint8_t digit1: 4;
  uint8_t spare: 1;
  uint8_t typeofidentity: 3;
  uint16_t amfsetid: 10;
  uint16_t amfpointer: 6;
  uint32_t tmsi;
} Stmsi5GSMobileIdentity_t;

typedef struct {
  uint8_t spare: 5;
  uint8_t typeofidentity: 3;
  uint8_t macaddr;
} Macaddr5GSMobileIdentity_t;

#define FOREACH_IDENTITY_TYPE(TYPE_DEF)       \
  TYPE_DEF(FGS_MOBILE_IDENTITY_NOIDENTITY, 0) \
  TYPE_DEF(FGS_MOBILE_IDENTITY_SUCI, 1)       \
  TYPE_DEF(FGS_MOBILE_IDENTITY_5G_GUTI, 2)    \
  TYPE_DEF(FGS_MOBILE_IDENTITY_IMEI, 3)       \
  TYPE_DEF(FGS_MOBILE_IDENTITY_5GS_TMSI, 4)   \
  TYPE_DEF(FGS_MOBILE_IDENTITY_IMEISV, 5)     \
  TYPE_DEF(FGS_MOBILE_IDENTITY_MAC_ADDR, 6)   \
  TYPE_DEF(FGS_MOBILE_IDENTITY_EUI64, 7)

typedef enum { FOREACH_IDENTITY_TYPE(TO_ENUM) } fgs_identity_type_t;

static const text_info_t fgs_identity_type_text[] = {FOREACH_IDENTITY_TYPE(TO_TEXT)};

// clang-format off
typedef union FGSMobileIdentity_tag {
  NoIdentity5GSMobileIdentity_t   noidentity;
  Suci5GSMobileIdentity_t         suci;
  Guti5GSMobileIdentity_t         guti;
  Imei5GSMobileIdentity_t         imei;
  Stmsi5GSMobileIdentity_t        stmsi;
  Imeisv5GSMobileIdentity_t       imeisv;
  Macaddr5GSMobileIdentity_t      macaddress;
} FGSMobileIdentity;
// clang-format on

/// IEI of the 5G-GUTI in the messages that carry it as an optional IE (TS 24.501: Registration Accept 8.2.7,
/// Configuration Update Command 8.2.19)
#define IEI_5G_GUTI 0x77

int encode_5gs_mobile_identity(const FGSMobileIdentity *fgsmobileidentity, uint8_t iei, uint8_t *buffer, uint32_t len);

/** @brief Equality check of two 5G-GUTI mobile identities (all fields) */
bool eq_fgs_guti(const Guti5GSMobileIdentity_t *a, const Guti5GSMobileIdentity_t *b);

int decode_5gs_mobile_identity(FGSMobileIdentity *fgsmobileidentity, uint8_t iei, const uint8_t *buffer, uint32_t len);

int encode_stmsi_5gs_mobile_identity(uint8_t *buffer, const Stmsi5GSMobileIdentity_t *stmsi, uint32_t len);
int decode_stmsi_5gs_mobile_identity(Stmsi5GSMobileIdentity_t *stmsi, const uint8_t *buffer, uint32_t len);

/* NAS message container (TS 24.501 clause 9.11.3.33) */
#define FGC_NAS_MESSAGE_CONTAINER_MINIMUM_LENGTH 4

typedef struct FGCNasMessageContainer_tag {
  OctetString nasmessagecontainercontents;
} FGCNasMessageContainer;

int encode_fgc_nas_message_container(const FGCNasMessageContainer *nasmessagecontainer, uint8_t iei, uint8_t *buffer, uint32_t len);

int decode_fgc_nas_message_container(FGCNasMessageContainer *nasmessagecontainer, uint8_t iei, uint8_t *buffer, uint32_t len);

/* NAS key set identifier (TS 24.501 clause 9.11.3.32) */
typedef struct FGSNasKeySetIdentifier_tag {
#define FGS_NAS_KEY_SET_IDENTIFIER_NATIVE 0
#define FGS_NAS_KEY_SET_IDENTIFIER_MAPPED 1
  uint8_t tsc : 1;
#define FGS_NAS_KEY_SET_IDENTIFIER_NOT_AVAILABLE 0b111
  uint8_t naskeysetidentifier : 3;
} FGSNasKeySetIdentifier;

uint8_t encode_fgs_nas_key_set_identifier(const FGSNasKeySetIdentifier *naskeysetidentifier, uint8_t iei);
int decode_fgs_nas_key_set_identifier(FGSNasKeySetIdentifier *naskeysetidentifier, uint8_t iei, uint8_t value);

#endif /* FGMM_IES_H */
