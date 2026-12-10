/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef FGMM_DEREGISTRATION_REQUEST_UE_ORIGINATING_H_
#define FGMM_DEREGISTRATION_REQUEST_UE_ORIGINATING_H_

#include <stdint.h>
#include "fgmm_ies.h"
#include "MessageType.h"
#include "SecurityHeaderType.h"

typedef struct FGSDeregistrationType_tag {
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
} FGSDeregistrationType;

/*
 * Message name: De-registration request (UE originating de-registration)
 * Description: This message is sent by the UE to the AMF. See TS24.501 table 8.2.12.1.1.
 * Significance: dual
 * Direction: UE to network
 */

typedef struct fgs_deregistration_request_ue_originating_msg_tag {
  /* Mandatory fields */
  FGSDeregistrationType deregistrationtype;
  FGSNasKeySetIdentifier naskeysetidentifier;
  FGSMobileIdentity fgsmobileidentity;
} fgs_deregistration_request_ue_originating_msg;

int encode_fgs_deregistration_request_ue_originating(const fgs_deregistration_request_ue_originating_msg *registrationrequest,
                                                     uint8_t *buffer,
                                                     uint32_t len);

#endif /* ! defined(FGMM_REGISTRATION_REQUEST_H_) */
