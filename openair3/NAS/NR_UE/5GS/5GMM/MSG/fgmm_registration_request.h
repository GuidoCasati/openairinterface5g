/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*!
 * \brief registration request procedures for gNB
 */

#include <stdint.h>
#include <stdbool.h>
#include "fgmm_ies.h"
#include "MessageType.h"
#include "SecurityHeaderType.h"

#ifndef FGMM_REGISTRATION_REQUEST_H_
#define FGMM_REGISTRATION_REQUEST_H_

typedef uint8_t fgmm_registration_type_t;

// clang-format off
/* 3GPP TS 24.501 Table 9.11.3.7.1: 5GS registration type IE */
#define INITIAL_REGISTRATION               0b001
#define MOBILITY_REGISTRATION_UPDATING     0b010
#define PERIODIC_REGISTRATION_UPDATING     0b011
#define EMERGENCY_REGISTRATION             0b100
#define REG_TYPE_RESERVED                  0b111
// clang-format on

int encode_fgmm_registration_type(const fgmm_registration_type_t *fgsregistrationtype, bool follow_on_request);

int decode_fgmm_registration_type(fgmm_registration_type_t *fgsregistrationtype, uint8_t iei, uint8_t value);

typedef struct {
  uint8_t iei;
  uint8_t length;
  bool sgc;
  bool iphc_cp_cIoT;
  bool n3_data;
  bool cp_cIoT;
  bool restrict_ec;
  bool lpp;
  bool ho_attach;
  bool s1_mode;
  bool racs;
  bool nssaa;
  bool lcs;
  bool v2x_cnpc5;
  bool v2x_cepc5;
  bool v2x;
  bool up_cIoT;
  bool srvcc;
  bool ehc_CP_ciot;
  bool multiple_eUP;
  bool wusa;
  bool cag;
} fgmm_capability_t;

int encode_fgmm_capability(uint8_t *buffer, const fgmm_capability_t *fgmmcapability, uint32_t len);

typedef struct {
  uint8_t iei;
  uint8_t length;
  uint8_t fg_EA;
  uint8_t fg_IA;
  uint8_t EEA;
  uint8_t EIA;
} fgmm_ue_security_capability_t;

int encode_fgmm_ue_security_capability(const fgmm_ue_security_capability_t *nruesecuritycapability, uint8_t iei, uint8_t *buffer);

// clang-format off
# define REGISTRATION_REQUEST_NON_CURRENT_NATIVE_NAS_KEYSET_PRESENT           (1<<0)
# define REGISTRATION_REQUEST_5GMM_CAPABILITY_PRESENT                         (1<<1)
# define REGISTRATION_REQUEST_UE_SECURITY_CAPABILITY_PRESENT                  (1<<2)
# define REGISTRATION_REQUEST_REQUESTED_NSSAI_PRESENT                         (1<<3)
# define REGISTRATION_REQUEST_LAST_VISITED_REGISTERED_TAI_PRESENT             (1<<4)
# define REGISTRATION_REQUEST_S1_UE_NETWORK_CAPABILITY_PRESENT                (1<<5)
# define REGISTRATION_REQUEST_UPLINK_DATA_STATUS_PRESENT                      (1<<6)
# define REGISTRATION_REQUEST_PDU_SESSION_STATUS_PRESENT                      (1<<7)
# define REGISTRATION_REQUEST_MICO_INDICATION_PRESENT                         (1<<8)
# define REGISTRATION_REQUEST_UE_STATUS_PRESENT                               (1<<9)
# define REGISTRATION_REQUEST_ADDITIONAL_GUTI_PRESENT                         (1<<10)
# define REGISTRATION_REQUEST_ALLOWED_PDU_SESSION_STATUS_PRESENT              (1<<11)
# define REGISTRATION_REQUEST_UE_USAGE_SETTING_PRESENT                        (1<<12)
# define REGISTRATION_REQUEST_REQUESTED_DRX_PARAMETERS_PRESENT                (1<<13)
# define REGISTRATION_REQUEST_EPS_NAS_MESSAGE_CONTAINER_PRESENT               (1<<14)
# define REGISTRATION_REQUEST_LADN_INDICATION_PRESENT                         (1<<15)
# define REGISTRATION_REQUEST_PAYLOAD_CONTAINER_TYPE_PRESENT                  (1<<16)
# define REGISTRATION_REQUEST_PAYLOAD_CONTAINER_PRESENT                       (1<<17)
# define REGISTRATION_REQUEST_NETWORK_SLICING_INDICATION_PRESENT              (1<<18)
# define REGISTRATION_REQUEST_5GS_UPDATE_TYPE_PRESENT                         (1<<19)
# define REGISTRATION_REQUEST_NAS_MESSAGE_CONTAINER_PRESENT                   (1<<20)
# define REGISTRATION_REQUEST_EPS_BEARER_CONTEXT_STATUS_PRESENT               (1<<21)

typedef enum registration_request_iei_tag {
  REGISTRATION_REQUEST_NON_CURRENT_NATIVE_NAS_KEYSET_IEI     = 0xC0, /* 0xC- = 192- */
  REGISTRATION_REQUEST_5GMM_CAPABILITY_IEI                   = 0x10, /* 0x10 = 16  */
  REGISTRATION_REQUEST_UE_SECURITY_CAPABILITY_IEI            = 0x2E, /* 0x2E = 46  */
  REGISTRATION_REQUEST_REQUESTED_NSSAI_IEI                   = 0x2F, /* 0x2F = 47  */
  REGISTRATION_REQUEST_LAST_VISITED_REGISTERED_TAI_IEI       = 0x52, /* 0x52 = 82  */
  REGISTRATION_REQUEST_S1_UE_NETWORK_CAPABILITY_IEI          = 0x17, /* 0x17 = 23  */
  REGISTRATION_REQUEST_UPLINK_DATA_STATUS_IEI                = 0x40, /* 0x40 = 64  */
  REGISTRATION_REQUEST_PDU_SESSION_STATUS_IEI                = 0x50, /* 0x50 = 80  */
  REGISTRATION_REQUEST_MICO_INDICATION_IEI                   = 0xB0, /* 0xB- = 176- */
  REGISTRATION_REQUEST_UE_STATUS_IEI                         = 0x2B, /* 0x2B = 43  */
  REGISTRATION_REQUEST_ADDITIONAL_GUTI_IEI                   = 0x77, /* 0x77 = 119  */
  REGISTRATION_REQUEST_ALLOWED_PDU_SESSION_STATUS_IEI        = 0x25, /* 0x25 = 37  */
  REGISTRATION_REQUEST_UE_USAGE_SETTING_IEI                  = 0x18, /* 0x18 = 24  */
  REGISTRATION_REQUEST_REQUESTED_DRX_PARAMETERS_IEI          = 0x51, /* 0x51 = 81  */
  REGISTRATION_REQUEST_EPS_NAS_MESSAGE_CONTAINER_IEI         = 0x70, /* 0x70 = 112  */
  REGISTRATION_REQUEST_LADN_INDICATION_IEI                   = 0x74, /* 0x74 = 116  */
  REGISTRATION_REQUEST_PAYLOAD_CONTAINER_TYPE_IEI            = 0x80, /* 0x80 = 128  */
  REGISTRATION_REQUEST_PAYLOAD_CONTAINER_IEI                 = 0x7B, /* 0x7B = 123  */
  REGISTRATION_REQUEST_NETWORK_SLICING_INDICATION_IEI        = 0x90, /* 0x90 = 144  */
  REGISTRATION_REQUEST_5GS_UPDATE_TYPE_IEI                   = 0x53, /* 0x53 = 83  */
  REGISTRATION_REQUEST_NAS_MESSAGE_CONTAINER_IEI             = 0x71, /* 0x71 = 113  */
  REGISTRATION_REQUEST_EPS_BEARER_CONTEXT_STATUS_IEI         = 0x60  /* 0x60 = 96  */
} registration_request_iei;
// clang-format on

/*
 * Message name: Registration request
 * Description: This message is sent by the UE to the AMF. See TS24.501 table 8.2.6.1.1.
 * Significance: dual
 * Direction: UE to network
 */

typedef struct fgmm_registration_request_msg {
  /* Mandatory fields */
  fgmm_registration_type_t fgsregistrationtype;
  fgmm_nas_key_set_identifier_t naskeysetidentifier;
  fgmm_mobile_identity_t mobile_identity;
  /* Optional fields */
  fgmm_nas_message_container_t nas_message_container;
  uint32_t presencemask;
  fgmm_capability_t fgmmcapability;
  fgmm_ue_security_capability_t nruesecuritycapability;
} fgmm_registration_request_msg_t;

int decode_fgmm_registration_request(fgmm_registration_request_msg_t *registrationrequest, const uint8_t *buffer, uint32_t len);

int encode_fgmm_registration_request(const fgmm_registration_request_msg_t *registrationrequest, uint8_t *buffer, uint32_t len);

#endif /* ! defined(FGMM_REGISTRATION_REQUEST_H_) */
