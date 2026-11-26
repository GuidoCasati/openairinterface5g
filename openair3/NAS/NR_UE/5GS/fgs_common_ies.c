/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*
 * Common 5GS NAS information elements (9.11.2 of 3GPP TS 24.501).
 */

#include "fgs_common_ies.h"
#include "nas_log.h"
#include "common/utils/eq_check.h"
#include <arpa/inet.h>
#include <string.h>

#define IEI_EAPMSG 0x78
#define IEI_LEN 1
#define MIN_EAP_MSG_LEN 7
#define MIN_EAP_CONTENTS_LEN 4
#define GPRS_TIMER_LENGTH 3 /* IEI + length + value */

/** @brief Encode EAP message IE (TS 24.501 clause 9.11.2.2). */
int encode_eap_msg_ie(byte_array_t *buffer, const byte_array_t *msg)
{
  int encoded = 0;

  if (buffer->len < MIN_EAP_MSG_LEN) {
    PRINT_ERROR("Invalid buffer length %ld", buffer->len);
    return -1;
  }

  if (msg->len < MIN_EAP_CONTENTS_LEN || msg->len > MAX_EAP_CONTENTS_LEN) {
    PRINT_ERROR("Invalid EAP message length %ld", msg->len);
    return -1;
  }

  buffer->buf[encoded++] = IEI_EAPMSG;

  uint16_t len = htons(msg->len);
  memcpy(&buffer->buf[encoded], &len, sizeof(len));
  encoded += sizeof(len);

  memcpy(&buffer->buf[encoded], msg->buf, msg->len);
  encoded += msg->len;

  return encoded;
}

/** @brief Decode EAP message IE (TS 24.501 clause 9.11.2.2). */
int decode_eap_msg_ie(byte_array_t *eap_msg, const byte_array_t *buffer)
{
  int decoded = 0;
  int min_len_to_decode = MIN_EAP_MSG_LEN - IEI_LEN;

  if (buffer->len < min_len_to_decode) {
    PRINT_ERROR("Invalid buffer for decoding EAP message IE");
    return -1;
  }

  eap_msg->len = (buffer->buf[decoded] << 8) | buffer->buf[decoded + 1];
  decoded += 2;

  if (eap_msg->len < MIN_EAP_CONTENTS_LEN || eap_msg->len > MAX_EAP_CONTENTS_LEN) {
    PRINT_ERROR("Invalid EAP message length %ld", eap_msg->len);
    return -1;
  }

  if (buffer->len < decoded + eap_msg->len) {
    PRINT_ERROR("Buffer too short for EAP message: %ld < %ld", buffer->len, decoded + eap_msg->len);
    return -1;
  }

  memcpy(eap_msg->buf, &buffer->buf[decoded], eap_msg->len);
  decoded += eap_msg->len;

  return decoded;
}

/** @brief Encode GPRS timer IE (TS 24.501 clause 9.11.2.3 / TS 24.008 clause 10.5.7.3). */
int encode_gprs_timer_ie(byte_array_t *buffer, uint8_t iei, const gprs_timer_t *timer)
{
  if (buffer->len < GPRS_TIMER_LENGTH) {
    PRINT_ERROR("Buffer length is too short to encode the GPRS Timer IE\n");
    return -1;
  }

  uint8_t *buf = buffer->buf;

  int encoded = 0;
  buf[encoded++] = iei;
  buf[encoded++] = 1; /* length of contents */
  uint8_t encoded_byte = 0;
  encoded_byte |= (timer->unit & 0x07) << 5;
  encoded_byte |= timer->value & 0x1F;
  buf[encoded++] = encoded_byte;

  return encoded;
}

/** @brief Decode GPRS timer IE (TS 24.501 clause 9.11.2.3 / TS 24.008 clause 10.5.7.3). */
int decode_gprs_timer_ie(gprs_timer_t *timer, const byte_array_t *buffer)
{
  if (buffer->len < GPRS_TIMER_LENGTH - IEI_LEN) {
    PRINT_ERROR("Buffer length is too short to decode the GPRS Timer IE\n");
    return -1;
  }

  int decoded = 1; /* skip length octet (IEI already consumed by caller) */
  uint8_t *buf = buffer->buf;
  timer->unit = (buf[decoded] >> 5) & 0x07;
  timer->value = buf[decoded++] & 0x1F;
  return decoded;
}

/** @brief Equality check for GPRS timer (TS 24.501 clause 9.11.2.3). */
bool eq_gprs_timer(const gprs_timer_t *a, const gprs_timer_t *b)
{
  _EQ_CHECK_INT(a->value, b->value);
  _EQ_CHECK_INT(a->unit, b->unit);
  return true;
}
