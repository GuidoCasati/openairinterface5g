/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*!
 * \brief authentication response procedures
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

#include "SecurityHeaderType.h"
#include "MessageType.h"
#include "OctetString.h"

#ifndef FGMM_AUTHENTICATION_RESPONSE_H_
#define FGMM_AUTHENTICATION_RESPONSE_H_

#define FGS_AUTHENTICATION_RESPONSE_PARAMETER_IEI 0x2d
#define FGS_AUTHENTICATION_RESPONSE_PARAMETER_MINIMUM_LENGTH 6
#define FGS_AUTHENTICATION_RESPONSE_PARAMETER_MAXIMUM_LENGTH 18

/* Authentication response parameter (TS 24.501 clause 9.11.3.16) */
typedef struct fgmm_authentication_response_parameter {
  OctetString res;
} fgmm_authentication_response_parameter_t;

/*
 * Message name: Authentication response
 * Description: This message is sent by the UE to the AMF to deliver a calculated RES. See table 8.2.2.1.1.
 * Significance: dual
 * Direction: UE to network
 */

typedef struct fgmm_authentication_response_msg {
  /* Mandatory fields */
  fgmm_authentication_response_parameter_t authenticationresponseparameter;
} fgmm_authentication_response_msg_t;

int encode_fgmm_authentication_response(const fgmm_authentication_response_msg_t *authentication_response,
                                        uint8_t *buffer,
                                        uint32_t len);

#endif /* ! defined(FGMM_AUTHENTICATION_RESPONSE_H_) */
