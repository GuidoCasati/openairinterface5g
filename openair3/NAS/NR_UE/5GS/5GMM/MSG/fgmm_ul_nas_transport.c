/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*!
 * \brief uplink nas transport procedures
 */

#include "fgmm_ul_nas_transport.h"
#include <netinet/in.h>
#include <stdint.h>
#include <string.h>
#include "TLVEncoder.h"

static int encode_fgmm_payload_container(const fgmm_payload_container_t *paycontainer, uint8_t iei, uint8_t *buffer, uint32_t len)
{
  uint32_t encoded = 0;
  int encode_result;

  if (iei > 0) {
    *buffer = iei;
    encoded++;
  }

  encoded += 2;

  if ((encode_result = encode_octet_string(&paycontainer->payloadcontainercontents, buffer + encoded, len - encoded)) < 0) {
    return encode_result;
  } else {
    encoded += encode_result;
  }
  if (iei > 0) {
    uint16_t tmp = htons(encoded - 3);
    memcpy(buffer + 1, &tmp, sizeof(tmp));
  } else {
    uint16_t tmp = htons(encoded - 2);
    memcpy(buffer, &tmp, sizeof(tmp));
  }

  return encoded;
}

static int encode_fgmm_nssai(const OctetString *nssai, uint8_t iei, uint8_t *buffer)
{
  uint32_t encoded = 0;
  int encode_result;

  if (iei > 0) {
    *buffer = iei;
    encoded++;
  }

  *(buffer + encoded) = nssai->length;
  encoded++;

  if ((encode_result = encode_octet_string(nssai, buffer + encoded, nssai->length)) < 0) {
    return encode_result;
  } else {
    encoded += encode_result;
  }

  return encoded;
}

static int encode_fgmm_dnn(const OctetString *dnn, uint8_t iei, uint8_t *buffer)
{
  uint32_t encoded = 0;
  int encode_result;

  if (iei > 0) {
    *buffer = iei;
    encoded++;
  }

  *(buffer + encoded) = dnn->length;
  encoded++;

  if ((encode_result = encode_octet_string(dnn, buffer + encoded, dnn->length)) < 0) {
    return encode_result;
  } else {
    encoded += encode_result;
  }

  return encoded;
}

int encode_fgmm_uplink_nas_transport(const fgmm_uplink_nas_transport_msg_t *msg, uint8_t *buffer, uint32_t len)
{
  int encoded = 0;
  int encode_result = 0;

  *(buffer + encoded) = (msg->payloadcontainertype.iei << 4) | (msg->payloadcontainertype.type & 0xf);
  encoded++;

  if ((encode_result = encode_fgmm_payload_container(&msg->fgspayloadcontainer, 0, buffer + encoded, len - encoded)) < 0) {
    return encode_result;
  } else {
    encoded += encode_result;
  }

  *(buffer + encoded) = 0x12;
  encoded++;

  IES_ENCODE_U8(buffer, encoded, msg->pdusessionid);

  // Conditionally encode request type if present
  if (msg->requesttype_present) {
    *(buffer + encoded) = (0x8 << 4) | (msg->requesttype & 0x7);
    encoded++;
  }

  // Conditionally encode S-NSSAI if present
  if (msg->snssai_present) {
    if ((encode_result = encode_fgmm_nssai(&msg->snssai, 0x22, buffer + encoded)) < 0) {
      return encode_result;
    } else {
      encoded += encode_result;
    }
  }

  // Conditionally encode DNN if present
  if (msg->dnn_present) {
    if ((encode_result = encode_fgmm_dnn(&msg->dnn, 0x25, buffer + encoded)) < 0) {
      return encode_result;
    } else {
      encoded += encode_result;
    }
  }

  return encoded;
}
