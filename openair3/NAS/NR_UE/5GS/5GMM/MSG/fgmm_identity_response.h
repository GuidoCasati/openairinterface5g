/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*!
 * \brief identity response procedures for gNB
 */

#include <stdint.h>
#include "fgmm_ies.h"
#include "MessageType.h"
#include "SecurityHeaderType.h"

#ifndef FGMM_IDENTITY_RESPONSE_H_
#define FGMM_IDENTITY_RESPONSE_H_

/*
 * Message name: Identity response
 * Description: This message is sent by the UE to the AMF to provide the requested identity. See table 8.2.22.1.
 * Significance: dual
 * Direction: UE to AMF
 */

typedef struct fgmm_identity_response_msg {
  /* Mandatory fields */
  fgmm_mobile_identity_t mobile_identity;
} fgmm_identity_response_msg;

int encode_fgmm_identity_response(uint8_t *buffer, const fgmm_identity_response_msg *fgs_identity_reps, uint32_t len);

#endif /* ! defined(FGMM_IDENTITY_RESPONSE_H_) */
