/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef FGMM_SECURITY_MODE_REJECT_H_
#define FGMM_SECURITY_MODE_REJECT_H_

#include <stdint.h>
#include "fgmm_ies.h"

/*
 * Message name: security mode reject
 * Description: The SECURITY MODE REJECT message is sent by the UE to the AMF to
 * indicate that the corresponding security mode command has been rejected.
 * See 3GPP TS 24.501 table 8.2.27.1.1
 *
 * Significance: dual
 * Direction: UE to AMF
 */

typedef struct {
  // 5GMM cause (Mandatory)
  fgmm_cause_t cause;
} fgmm_security_mode_reject_msg_t;

int encode_fgmm_security_mode_reject(byte_array_t *buffer, const fgmm_security_mode_reject_msg_t *msg);
int decode_fgmm_security_mode_reject(fgmm_security_mode_reject_msg_t *msg, const byte_array_t *buffer);
bool eq_fgmm_security_mode_reject(const fgmm_security_mode_reject_msg_t *a, const fgmm_security_mode_reject_msg_t *b);

#endif /* ! defined(FGMM_SECURITY_MODE_REJECT_H_) */
