/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*
 * 5GS mobility management (5GMM) information elements (9.11.3 of 3GPP TS 24.501)
 * that are shared across 5GMM messages. Structures, macros, and encode/decode
 * helpers intended for use within the 5GMM encode/decode library only.
 */

#include "fgmm_ies.h"
#include <string.h>
#include <arpa/inet.h> // For htons and ntohs
#include <stdlib.h> // For malloc and free
#include "common/utils/ds/byte_array.h"
#include "common/utils/eq_check.h" /* PRINT_ERROR */

#define FGS_NAS_CAUSE_LENGTH 1

/**
 * Encode PDU Session Status and PDU session reactivation result (optional IEs)
 * According to 9.11.3.42 and 9.11.3.44 of 3GPP TS 24.501, both IEs share the same
 * structure, therefore this function covers them both.
 * @param iei IE identifier to distinguish between PDU Session Status and PDU session reactivation result.
 * @param psi pointer to PDU Session Status IE buffer to be encoded: index i corresponds to PDU Session i
 */
int encode_pdu_session_ie(byte_array_t *buffer, nas_service_IEI_t iei, const uint8_t *psi)
{
  if (buffer->len < MIN_PDU_SESSION_CONTENTS_LEN + 2) {
    PRINT_ERROR("%s failed: buffer is too small", __func__);
    return -1;
  }

  uint8_t *buf = buffer->buf;
  int encoded = 0;
  buf[encoded++] = iei;
  buf[encoded++] = MIN_PDU_SESSION_CONTENTS_LEN; // no spare octets

  // Initialize the PDU session status octets to zero
  buf[encoded] = 0x00;
  buf[encoded + 1] = 0x00;

  /* Encode Octet 3 (PSI 1-7) and Octet 4 (PSI 8-15).
     Set each PSI bit according to the psi array containing the content IEs.
     Start from bit 1 of octet 3 (i.e. PSI(0)), which is spare and shall be coded as zero.
     The enabled bit translates to either PDU Session Active or PDU Session Reactivation Result */
  for (int i = 1; i < 8; i++) { // skip spare bit
    buf[encoded] |= psi[i] << i;
  }
  encoded++;

  for (int i = 8; i < MAX_NUM_PSI; i++) {
    buf[encoded] |= psi[i] << i % 8;
  }
  encoded++;

  return encoded;
}

/* The caller has already read the bitmap IE identifier. */
int skip_pdu_session_ie(const uint8_t *buffer, size_t remaining)
{
  if (remaining == 0)
    return 0;
  return min(remaining, 1u + buffer[0]);
}

/**
 * Decode the two known bitmap octets for the optional IEs in TS 24.501 clauses 9.11.3.42, 9.11.3.44 and 9.11.3.57.
 * @param present set when the bitmap contains both required octets
 * @return nonnegative number of bytes to skip after the IE identifier, bounded by the remaining buffer
 */
int decode_pdu_session_ie(uint8_t *psi, const byte_array_t *buffer, bool *present)
{
  if (buffer->len == 0) {
    PRINT_ERROR("Ignoring PDU session bitmap: missing length\n");
    return 0;
  }

  const uint8_t *buf = buffer->buf;
  const uint8_t pdu_session_status_len = buf[0];
  // TS 24.501 clause 7.7.1: ignore a malformed optional IE and keep earlier fields.
  if (pdu_session_status_len > buffer->len - 1) {
    PRINT_ERROR("Ignoring PDU session bitmap: declared %u content bytes, only %zu available\n",
                pdu_session_status_len,
                buffer->len - 1);
    return buffer->len;
  }
  if (pdu_session_status_len < MIN_PDU_SESSION_CONTENTS_LEN) {
    PRINT_ERROR("Ignoring PDU session bitmap: %u content bytes, at least %d required\n",
                pdu_session_status_len,
                MIN_PDU_SESSION_CONTENTS_LEN);
    return 1 + pdu_session_status_len;
  }

  int decoded = 1;

  /* Decode PDU Session Status content IEs bits in octet 3 (PSI 1-7).
     Store the result psi array.
     Skip bit 1 of octet 3 (i.e. PSI(0)), which is spare and shall be coded as zero. */
  for (int i = 1; i < 8; i++) { // skip spare bit
    psi[i] = (buf[decoded] >> i) & 0x01;
  }
  decoded++;

  /* Decode PDU Session Status content IEs bits in octet 4 (PSI 8-15).
     Store the result psi array. */
  for (int i = 8; i < MAX_NUM_PSI; i++) {
    psi[i] = (buf[decoded] >> i % 8) & 0x01;
  }

  *present = true;
  // TS 24.007 clause 11.4.2: skip additional type 4 contents, including extensions beyond the known maximum.
  return 1 + pdu_session_status_len;
}

/** @brief Encode 5GMM cause IE (TS 24.501 clause 9.11.3.2). */
int encode_fgs_nas_cause(byte_array_t *buffer, const cause_id_t *cause)
{
  uint32_t encoded = 0;

  if (buffer->len < FGS_NAS_CAUSE_LENGTH)
    return -1;

  buffer->buf[encoded++] = *cause;

  return encoded;
}

/** @brief Decode 5GMM cause IE (TS 24.501 clause 9.11.3.2). */
int decode_fgs_nas_cause(cause_id_t *cause, const byte_array_t *buffer)
{
  int decoded = 0;

  if (buffer->len < FGS_NAS_CAUSE_LENGTH)
    return -1; // nothing to decode

  *cause = buffer->buf[decoded++];

  return decoded;
}
