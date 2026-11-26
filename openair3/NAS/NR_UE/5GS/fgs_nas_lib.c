/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*
 * Shared 5GS NAS framing (9.1.1 of 3GPP TS 24.501).
 * Message type IE values: tables 9.7.1 (5GMM) and 9.7.2 (5GSM).
 */

#include "fgs_nas_lib.h"
#include "nas_log.h"
#include "TLVEncoder.h"
#include "fgs_nas_utils.h"
#include <arpa/inet.h>
#include <string.h>

/* 5GMM NAS message header (9.1.1 of 3GPP TS 24.501) */

/** @brief Encode plain 5GMM header (TS 24.501 clause 9.1.1). */
int _nas_mm_msg_encode_header(const fgmm_msg_header_t *header, uint8_t *buffer, uint32_t len)
{
  int size = 0;

  if (len < sizeof(fgmm_msg_header_t)) {
    return (TLV_ENCODE_BUFFER_TOO_SHORT);
  }

  if (header->ex_protocol_discriminator != FGS_MOBILITY_MANAGEMENT_MESSAGE) {
    LOG_TRACE(ERROR, "Unexpected extened protocol discriminator: 0x%x", header->ex_protocol_discriminator);
    return (TLV_ENCODE_PROTOCOL_NOT_SUPPORTED);
  }

  ENCODE_U8(buffer + size, header->ex_protocol_discriminator, size);
  ENCODE_U8(buffer + size, (header->security_header_type & 0xf), size);
  ENCODE_U8(buffer + size, header->message_type, size);
  return (size);
}

/** @brief Decode plain 5GMM header (TS 24.501 clause 9.1.1). */
int decode_5gmm_msg_header(fgmm_msg_header_t *mm_header, const uint8_t *buffer, uint32_t len)
{
  if (len < sizeof(fgmm_msg_header_t)) {
    PRINT_ERROR("Failed to decode plain 5GMM header: buffer length too short\n");
    return -1;
  }
  mm_header->ex_protocol_discriminator = *buffer++;
  mm_header->security_header_type = *buffer++;
  mm_header->message_type = *buffer++;
  return sizeof(*mm_header);
}

/* 5GSM NAS message header (9.1.1 of 3GPP TS 24.501) */

/** @brief Decode plain 5GSM header (TS 24.501 clause 9.1.1). */
int decode_5gsm_msg_header(fgsm_msg_header_t *sm_header, const uint8_t *buffer, uint32_t len)
{
  if (len < sizeof(fgsm_msg_header_t)) {
    PRINT_ERROR("Failed to decode plain 5GSM header: buffer length too short\n");
    return -1;
  }
  sm_header->ex_protocol_discriminator = *buffer++;
  sm_header->pdu_session_id = *buffer++;
  sm_header->pti = *buffer++;
  sm_header->message_type = *buffer++;
  return sizeof(*sm_header);
}

/* Security-protected 5GS NAS header (9.1.1 of 3GPP TS 24.501) */

/** @brief Encode security-protected 5GS NAS header (TS 24.501 clause 9.1.1). */
int nas_protected_security_header_encode(uint8_t *buffer, const fgs_nas_message_security_header_t *header, int length)
{
  int size = 0;

  if (length < sizeof(fgs_nas_message_security_header_t)) {
    PRINT_ERROR("Could not encode the NAS security header\n");
    return -1;
  }

  /* Encode the protocol discriminator) */
  ENCODE_U8(buffer, header->protocol_discriminator, size);

  /* Encode the security header type */
  ENCODE_U8(buffer + size, (header->security_header_type & 0xf), size);

  /* Encode the message authentication code */
  ENCODE_U32(buffer + size, header->message_authentication_code, size);
  /* Encode the sequence number */
  ENCODE_U8(buffer + size, header->sequence_number, size);

  return size;
}

/** @brief Decode security-protected 5GS NAS header (TS 24.501 clause 9.1.1). */
int decode_5gs_security_protected_header(fgs_nas_message_security_header_t *header, const uint8_t *buf, uint32_t len)
{
  int decoded = 0;
  if (len < sizeof(fgs_nas_message_security_header_t)) {
    PRINT_ERROR("Failed to decode security protected 5GS header: buffer length too short\n");
    return -1;
  }
  header->protocol_discriminator = *buf++;
  decoded++;
  header->security_header_type = *buf++;
  decoded++;
  uint32_t tmp;
  memcpy(&tmp, buf, sizeof(tmp));
  decoded += sizeof(tmp);
  header->message_authentication_code = htonl(tmp);
  header->sequence_number = *buf++;
  decoded++;
  return decoded;
}
