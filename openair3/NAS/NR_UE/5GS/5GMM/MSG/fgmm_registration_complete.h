/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include <stdint.h>
#include "MessageType.h"
#include "OctetString.h"
#include "SecurityHeaderType.h"

#ifndef FGMM_REGISTRATION_COMPLETE_H_
#define FGMM_REGISTRATION_COMPLETE_H_

#define SOR_TRANSPARENT_CONTAINER_MINIMUM_LENGTH 2 // [length]+[length]
#define SOR_TRANSPARENT_CONTAINER_MAXIMUM_LENGTH 65538 // [IEI]+[length]+[length]+[ESM msg]

typedef struct fgmm_sor_transparent_container {
  OctetString sortransparentcontainercontents;
} fgmm_sor_transparent_container_t;

int encode_fgmm_sor_transparent_container(const fgmm_sor_transparent_container_t *sortransparentcontainer,
                                          uint8_t iei,
                                          uint8_t *buffer,
                                          uint32_t len);

int decode_fgmm_sor_transparent_container(fgmm_sor_transparent_container_t *sortransparentcontainer,
                                          uint8_t iei,
                                          const uint8_t *buffer,
                                          uint32_t len);

void dump_sor_transparent_container_xml(fgmm_sor_transparent_container_t *sortransparentcontainer, uint8_t iei);

typedef struct fgmm_registration_complete_msg {
  /* Optional fields */
  fgmm_sor_transparent_container_t *sortransparentcontainer;
} fgmm_registration_complete_msg_t;

int decode_fgmm_registration_complete(fgmm_registration_complete_msg_t *registrationcomplete, const uint8_t *buffer, uint32_t len);

int encode_fgmm_registration_complete(const fgmm_registration_complete_msg_t *registrationcomplete, uint8_t *buffer, uint32_t len);

#endif /* ! defined(FGMM_REGISTRATION_COMPLETE_H_) */
