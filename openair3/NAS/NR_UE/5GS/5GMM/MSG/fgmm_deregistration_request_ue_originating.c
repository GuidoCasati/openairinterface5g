/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "fgmm_deregistration_request_ue_originating.h"
#include <stdint.h>

#define IEI_NULL 0x00

int encode_fgmm_deregistration_request_ue_originating(const fgmm_deregistration_request_ue_originating_msg_t *drr,
                                                      uint8_t *buffer,
                                                      uint32_t len)
{
  int encoded = 0;
  const fgmm_deregistration_type_t *dt = &drr->deregistrationtype;
  *(buffer + encoded) = ((dt->switchoff & 0x1) << 7) | ((dt->reregistration_required & 0x1) << 6) | ((dt->access_type & 0x3) << 4);

  int encode_result;
  if ((encode_result = encode_fgmm_nas_key_set_identifier(&drr->naskeysetidentifier, IEI_NULL)) < 0)
    return encode_result;

  encoded++;

  if ((encode_result = encode_fgmm_mobile_identity(&drr->mobile_identity, 0, buffer + encoded, len - encoded)) < 0)
    return encode_result;
  else
    encoded += encode_result;

  return encoded;
}
