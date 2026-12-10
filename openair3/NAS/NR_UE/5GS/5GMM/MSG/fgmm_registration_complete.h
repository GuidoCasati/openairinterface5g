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

typedef struct SORTransparentContainer_tag {
  OctetString sortransparentcontainercontents;
} SORTransparentContainer;

int encode_sor_transparent_container(const SORTransparentContainer *sortransparentcontainer,
                                     uint8_t iei,
                                     uint8_t *buffer,
                                     uint32_t len);

int decode_sor_transparent_container(SORTransparentContainer *sortransparentcontainer,
                                     uint8_t iei,
                                     const uint8_t *buffer,
                                     uint32_t len);

void dump_sor_transparent_container_xml(SORTransparentContainer *sortransparentcontainer, uint8_t iei);

typedef struct registration_complete_msg_tag {
  /* Optional fields */
  SORTransparentContainer *sortransparentcontainer;
} registration_complete_msg;

int decode_registration_complete(registration_complete_msg *registrationcomplete, const uint8_t *buffer, uint32_t len);

int encode_registration_complete(const registration_complete_msg *registrationcomplete, uint8_t *buffer, uint32_t len);

#endif /* ! defined(FGMM_REGISTRATION_COMPLETE_H_) */
