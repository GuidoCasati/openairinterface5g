/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include <stdint.h>
#include "fgmm_security_mode_reject.h"
#include "common/utils/ds/byte_array.h"
#include "common/utils/eq_check.h"
#include "fgmm_ies.h"

int encode_fgmm_security_mode_reject(byte_array_t *buffer, const fgmm_security_mode_reject_msg_t *msg)
{
  if (buffer->len < 1)
    return -1; // nothing to encode

  // 5GMM cause (Mandatory)
  return encode_fgmm_cause(buffer, &msg->cause);
}

/** @brief Decode Security Mode Reject (8.2.18 of 3GPP TS 24.501) */
int decode_fgmm_security_mode_reject(fgmm_security_mode_reject_msg_t *msg, const byte_array_t *buffer)
{
  if (buffer->len < 1)
    return -1; // nothing to decode

  // 5GMM cause (Mandatory)
  return decode_fgmm_cause(&msg->cause, buffer);
}

bool eq_fgmm_security_mode_reject(const fgmm_security_mode_reject_msg_t *a, const fgmm_security_mode_reject_msg_t *b)
{
  _EQ_CHECK_INT(a->cause, b->cause);
  return true;
}
