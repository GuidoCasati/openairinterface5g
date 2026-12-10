/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "fgmm_identity_request.h"
#include <string.h>
#include "fgmm_ies.h"
#include "common/utils/eq_check.h"

int decode_fgmm_identity_request(fgmm_identity_request_msg_t *msg, const byte_array_t *buffer)
{
  if (buffer->len < 1) {
    PRINT_ERROR("Failed to decode NAS Identity Request: invalid buffer length %ld\n", buffer->len);
    return -1;
  }

  // Bits 3-1 (least significant 3 bits): unused values = SUCI (TS 24.501 Table 9.11.3.3.1)
  uint8_t type = buffer->buf[0] & 0x07;
  if (type == 0)
    type = FGMM_IDENTITY_TYPE_SUCI;
  msg->identity_type = type;

  return 1;
}
