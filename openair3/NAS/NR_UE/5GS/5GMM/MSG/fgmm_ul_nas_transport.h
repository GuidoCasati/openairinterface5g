/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*!
 * \brief uplink nas transport procedures
 */

#include <stdbool.h>
#include <stdint.h>
#include "MessageType.h"
#include "OctetString.h"
#include "SecurityHeaderType.h"

#ifndef FGMM_UL_NAS_TRANSPORT_H_
#define FGMM_UL_NAS_TRANSPORT_H_

/*
 * Message name: uplink nas transpaort
 * Description: The UL NAS TRANSPORT message transports message payload and associated information to the AMF. See table 8.2.10.1.1.
 * Significance: dual
 * Direction: UE to network
 */

typedef struct fgmm_payload_container_type {
  uint8_t iei: 4;
  uint8_t type: 4;
} fgmm_payload_container_type_t;
typedef struct fgmm_payload_container {
  OctetString payloadcontainercontents;
} fgmm_payload_container_t;

typedef struct fgmm_uplink_nas_transport_msg {
  /* Mandatory fields */
  fgmm_payload_container_type_t payloadcontainertype;
  fgmm_payload_container_t fgspayloadcontainer;
  /* Optional fields */
  uint16_t pdusessionid;
  uint8_t requesttype;
  OctetString snssai;
  OctetString dnn;
  /* Presence flags for optional fields */
  bool requesttype_present;
  bool snssai_present;
  bool dnn_present;
} fgmm_uplink_nas_transport_msg_t;

int encode_fgmm_uplink_nas_transport(const fgmm_uplink_nas_transport_msg_t *fgs_security_mode_comp, uint8_t *buffer, uint32_t len);

#endif /* ! defined(FGMM_UL_NAS_TRANSPORT_H_) */
