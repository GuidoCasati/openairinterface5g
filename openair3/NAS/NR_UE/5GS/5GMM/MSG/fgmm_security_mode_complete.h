/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*!
 * \brief security mode complete procedures for gNB
 */

#include <stdint.h>
#include "fgmm_ies.h"
#include "MessageType.h"
#include "SecurityHeaderType.h"

#ifndef FGMM_SECURITY_MODE_COMPLETE_H_
#define FGMM_SECURITY_MODE_COMPLETE_H_

/*
 * Message name: security mode complete
 * Description: This message is sent by the UE to the AMF in response to a SECURITY MODE COMMAND message. See table 8.2.26.1.1.
 * Significance: dual
 * Direction: UE to AMF
 */

typedef struct fgmm_security_mode_complete_msg {
  /* Mandatory fields */
  fgmm_mobile_identity_t mobile_identity;
  fgmm_nas_message_container_t nas_message_container;
} fgmm_security_mode_complete_msg_t;

int encode_fgmm_security_mode_complete(const fgmm_security_mode_complete_msg_t *fgs_security_mode_comp,
                                       uint8_t *buffer,
                                       uint32_t len);

#endif /* ! defined(FGMM_SECURITY_MODE_COMPLETE_H_) */
