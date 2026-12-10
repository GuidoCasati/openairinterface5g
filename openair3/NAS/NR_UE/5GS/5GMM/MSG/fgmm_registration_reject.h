/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef FGS_REGISTRATION_REJECT_H
#define FGS_REGISTRATION_REJECT_H

#include "fgmm_ies.h"
#include "common/utils/ds/byte_array.h"

typedef struct {
  fgmm_cause_t cause;
} fgmm_registration_reject_msg_t;

int decode_fgmm_registration_reject(fgmm_registration_reject_msg_t *msg, const byte_array_t *buffer);
int encode_fgmm_registration_reject(byte_array_t *buffer, const fgmm_registration_reject_msg_t *msg);
bool eq_fgmm_registration_reject(const fgmm_registration_reject_msg_t *a, const fgmm_registration_reject_msg_t *b);
void free_fgmm_registration_reject(fgmm_registration_reject_msg_t *msg);

#endif /* FGS_REGISTRATION_REJECT_H */
