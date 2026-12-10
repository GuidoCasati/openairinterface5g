/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef FGMM_DEREGISTRATION_REQUEST_UE_ORIGINATING_H_
#define FGMM_DEREGISTRATION_REQUEST_UE_ORIGINATING_H_

#include <stdint.h>
#include "fgmm_ies.h"
#include "MessageType.h"
#include "SecurityHeaderType.h"

typedef struct fgmm_deregistration_type {
#define NORMAL_DEREGISTRATION 0
#define SWITCH_OFF 1
  uint8_t switchoff: 1;
#define REREGISTRATION_NOT_REQUIRED 0
#define REREGISTRATION_REQUIRED 1
  uint8_t reregistration_required: 1;
#define TGPP_ACCESS 1
#define NON_TGPP_ACCESS 2
#define TGPP_AND_NON_TGPP_ACCESS 3
  uint8_t access_type: 2;
} fgmm_deregistration_type_t;

/*
 * Message name: De-registration request (UE originating de-registration)
 * Description: This message is sent by the UE to the AMF. See TS24.501 table 8.2.12.1.1.
 * Significance: dual
 * Direction: UE to network
 */

typedef struct fgmm_deregistration_request_ue_originating_msg {
  /* Mandatory fields */
  fgmm_deregistration_type_t deregistrationtype;
  fgmm_nas_key_set_identifier_t naskeysetidentifier;
  fgmm_mobile_identity_t mobile_identity;
} fgmm_deregistration_request_ue_originating_msg_t;

int encode_fgmm_deregistration_request_ue_originating(const fgmm_deregistration_request_ue_originating_msg_t *registrationrequest,
                                                      uint8_t *buffer,
                                                      uint32_t len);

#endif /* ! defined(FGMM_REGISTRATION_REQUEST_H_) */
