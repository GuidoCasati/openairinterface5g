/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*!
 * \brief 5GS registration accept procedures
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>

#include "SecurityHeaderType.h"
#include "MessageType.h"
#include "fgmm_ies.h"
#include "ds/byte_array.h"

#ifndef FGMM_REGISTRATION_ACCEPT_H_
#define FGMM_REGISTRATION_ACCEPT_H_

typedef enum {
  FGS_REGISTRATION_RESULT_3GPP = 1,
  FGS_REGISTRATION_RESULT_NON_3GPP = 2,
  FGS_REGISTRATION_RESULT_3GPP_AND_NON_3GPP = 3
} fgmm_registration_result_t;

#define NAS_MAX_NUMBER_SLICES 8

// 9.11.3.37 of 3GPP TS 24.501
typedef struct {
  int sst;
  int *hplmn_sst;
  int *sd;
  int *hplmn_sd;
} nr_nas_msg_snssai_t;

/*
 * Message name: Registration accept
 * Description: The REGISTRATION ACCEPT message is sent by the AMF to the UE. See table 8.2.7.1.1.
 * Significance: dual
 * Direction: network to UE
 */

typedef struct fgmm_registration_accept_msg {
  // 5GS registration result (Mandatory)
  fgmm_registration_result_t result;
  bool sms_allowed;
  // 5G-GUTI (Optional)
  fgmm_mobile_identity_t *guti;
  // Allowed NSSAI (Optional)
  nr_nas_msg_snssai_t nas_allowed_nssai[NAS_MAX_NUMBER_SLICES];
  uint8_t num_allowed_slices;
  // Configured NSSAI (Optional)
  nr_nas_msg_snssai_t config_nssai[NAS_MAX_NUMBER_SLICES];
  uint8_t num_configured_slices;
} fgmm_registration_accept_msg_t;

int decode_fgmm_registration_accept(fgmm_registration_accept_msg_t *registrationaccept, const byte_array_t buffer);

int encode_fgmm_registration_accept(const fgmm_registration_accept_msg_t *registrationaccept, uint8_t *buffer, uint32_t len);

bool eq_fgmm_registration_accept(const fgmm_registration_accept_msg_t *a, const fgmm_registration_accept_msg_t *b);
void free_fgmm_registration_accept(fgmm_registration_accept_msg_t *msg);

#endif /* ! defined(FGMM_REGISTRATION_ACCEPT_H_) */
