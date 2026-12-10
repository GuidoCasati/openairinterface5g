/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*!
 * \brief security mode complete procedures for gNB
 */

#include "fgmm_security_mode_complete.h"
#include <stdint.h>
#include "fgmm_ies.h"

int encode_fgmm_security_mode_complete(const fgmm_security_mode_complete_msg_t *fgs_security_mode_comp,
                                       uint8_t *buffer,
                                       uint32_t len)
{
  int encoded = 0;
  int encode_result = 0;

  if ((encode_result = encode_fgmm_mobile_identity(&fgs_security_mode_comp->mobile_identity, 0x77, buffer + encoded, len - encoded))
      < 0) { // Return in case of error
    return encode_result;
  } else {
    encoded += encode_result;
    if ((encode_result = encode_fgmm_nas_message_container(&fgs_security_mode_comp->nas_message_container,
                                                           0x71,
                                                           buffer + encoded,
                                                           len - encoded))
        < 0) {
      return encode_result;
    } else {
      encoded += encode_result;
    }
  }

  return encoded;
}
