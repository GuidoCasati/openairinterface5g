/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*!
 * \brief pdu session establishment request procedures
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include "MessageType.h"

#ifndef FGSM_PDU_SESSION_ESTABLISHMENT_REQUEST_H_
#define FGSM_PDU_SESSION_ESTABLISHMENT_REQUEST_H_

/*
 * Message name: pdu session establishment request
 * Description: The PDU SESSION ESTABLISHMENT REQUEST message is sent by the UE to the SMF to initiate establishment of a PDU
 * session. See table 8.3.1.1.1. Significance: dual Direction: UE to network
 */

typedef struct fgsm_pdu_session_establishment_request_msg {
  /* Mandatory fields */
  uint8_t protocoldiscriminator;
  uint8_t pdusessionid;
  uint8_t pti;
  MessageType pdusessionestblishmsgtype;
  uint16_t maxdatarate;
  uint8_t pdusessiontype;
  /* Optional fields */
} fgsm_pdu_session_establishment_request_msg_t;

int encode_fgsm_pdu_session_establishment_request(fgsm_pdu_session_establishment_request_msg_t *pdusessionestablishrequest,
                                                  uint8_t *buffer);

#endif /* ! defined(FGSM_PDU_SESSION_ESTABLISHMENT_REQUEST_H_) */
