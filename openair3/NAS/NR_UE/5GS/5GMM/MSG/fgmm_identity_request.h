/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef FGMM_IDENTITY_REQUEST_H_
#define FGMM_IDENTITY_REQUEST_H_

#include <stdint.h>
#include <stdbool.h>
#include "common/utils/ds/byte_array.h"
#include "fgmm_ies.h"

typedef struct {
  fgmm_mobile_identity_type_t identity_type;
} fgmm_identity_request_msg_t;

int decode_fgmm_identity_request(fgmm_identity_request_msg_t *msg, const byte_array_t *buffer);

#endif /* FGMM_IDENTITY_REQUEST_H_ */
