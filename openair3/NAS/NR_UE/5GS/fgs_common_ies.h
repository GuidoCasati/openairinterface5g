/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*
 * Common 5GS NAS information elements (9.11.2 of 3GPP TS 24.501).
 */

#ifndef FGS_COMMON_IES_H
#define FGS_COMMON_IES_H

#include <stdint.h>
#include <stdbool.h>
#include "fgs_nas_utils.h"
#include "common/utils/ds/byte_array.h"

#define MAX_EAP_CONTENTS_LEN 1500

/* Timer value is incremented in multiples of 2 seconds, 1 minute, etc
   (TS 24.501 clause 9.11.2.3 → TS 24.008 clause 10.5.7.3).
   Same value coding is reused for GPRS timer 2 (clause 9.11.2.4). */
#define FOREACH_TIMER_UNIT(TIMER_UNIT) \
  TIMER_UNIT(TWO_SECONDS, 0x00)        \
  TIMER_UNIT(ONE_MINUTE, 0x01)         \
  TIMER_UNIT(DECIHOURS, 0x02)          \
  TIMER_UNIT(DEACTIVATED, 0x07)

typedef enum { FOREACH_TIMER_UNIT(TO_ENUM) } GPRS_Timer_t;

typedef struct {
  uint8_t value;
  uint8_t unit;
} gprs_timer_t;

int encode_eap_msg_ie(byte_array_t *buffer, const byte_array_t *msg);
int decode_eap_msg_ie(byte_array_t *eap_msg, const byte_array_t *buffer);
int encode_gprs_timer_ie(byte_array_t *buffer, uint8_t iei, const gprs_timer_t *timer);
int decode_gprs_timer_ie(gprs_timer_t *timer, const byte_array_t *buffer);
bool eq_gprs_timer(const gprs_timer_t *a, const gprs_timer_t *b);

#endif /* FGS_COMMON_IES_H */
