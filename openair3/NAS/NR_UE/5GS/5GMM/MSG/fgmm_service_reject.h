/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef FGS_service_reject_H
#define FGS_service_reject_H

#include <stdint.h>
#include "fgs_common_ies.h"
#include "fgmm_ies.h"

typedef struct {
  // 5GMM cause (Mandatory)
  fgmm_cause_t cause;
  // T3346 Value (Optional)
  gprs_timer_t *t3446;
  // PDU Session Status (Optional)
  uint8_t psi_status[MAX_NUM_PSI];
  bool has_psi_status;
  // T3448 Value (Optional)
  gprs_timer_t *t3448;
  // EAP message (optional)
  byte_array_t *eap_msg;
} fgmm_service_reject_msg_t;

int decode_fgmm_service_reject(fgmm_service_reject_msg_t *msg, const byte_array_t *buffer);
int encode_fgmm_service_reject(byte_array_t *buffer, const fgmm_service_reject_msg_t *msg);
void free_fgmm_service_reject(fgmm_service_reject_msg_t *msg);
bool eq_fgmm_service_reject(const fgmm_service_reject_msg_t *a, const fgmm_service_reject_msg_t *b);

#endif /* FGS_service_reject_H */
