/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*
 * 5GS mobility management (5GMM) information elements (9.11.3 of 3GPP TS 24.501)
 * that are shared across 5GMM messages. Structures, macros, and encode/decode
 * helpers intended for use within the 5GMM encode/decode library only.
 */

#include "fgmm_ies.h"
#include <stdbool.h>
#include <stdio.h>
#include "TLVDecoder.h"
#include "TLVEncoder.h"
#include <string.h>
#include <arpa/inet.h> // For htons and ntohs
#include <stdlib.h> // For malloc and free
#include "common/utils/ds/byte_array.h"
#include "common/utils/eq_check.h" /* PRINT_ERROR */

#define FGMM_NAS_CAUSE_LENGTH 1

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
int encode_fgmm_cause(byte_array_t *buffer, const fgmm_cause_t *cause)
{
  uint32_t encoded = 0;

  if (buffer->len < FGMM_NAS_CAUSE_LENGTH)
    return -1;

  buffer->buf[encoded++] = *cause;

  return encoded;
}

/** @brief Decode 5GMM cause IE (TS 24.501 clause 9.11.3.2). */
int decode_fgmm_cause(fgmm_cause_t *cause, const byte_array_t *buffer)
{
  int decoded = 0;

  if (buffer->len < FGMM_NAS_CAUSE_LENGTH)
    return -1; // nothing to decode

  *cause = buffer->buf[decoded++];

  return decoded;
}

/* 5GS mobile identity (TS 24.501 clause 9.11.3.4) */
#define MIN_LEN_FGMM_MOBILE_ID_IE 3 // type of identity "No identity"
#define LEN_5G_TMSI_IE 9
#define LEN_5G_GUTI_CONTENTS 11 // octets 4 to 14

static int decode_fgmm_guti_mobile_identity(fgmm_guti_mobile_identity_t *guti, const uint8_t *buffer);

static int encode_fgmm_guti_mobile_identity(const fgmm_guti_mobile_identity_t *guti, uint8_t *buffer);
static int encode_fgmm_suci_mobile_identity(const fgmm_suci_mobile_identity_t *suci, uint8_t *buffer, uint32_t len);
static int encode_fgmm_imeisv_mobile_identity(const fgmm_imeisv_mobile_identity_t *imeisv, uint8_t *buffer);

int encode_fgmm_5g_s_tmsi_mobile_identity(uint8_t *buffer, const fgmm_5g_s_tmsi_mobile_identity_t *stmsi, uint32_t len)
{
  // Return if buffer is shorter than min length
  if (len < LEN_5G_TMSI_IE)
    return -1;

  uint32_t encoded = 0;
  // octet 4
  *(buffer + encoded) = (DIGIT1 << 4) | ((stmsi->spare & 0x1) << 3) | (stmsi->typeofidentity & 0x7);
  encoded++;
  // octet 5-6
  uint16_t temp = 0x00 | ((stmsi->amfsetid) << 6) | (stmsi->amfpointer & 0x3f);
  IES_ENCODE_U16(buffer, encoded, temp);
  // octet 7
  IES_ENCODE_U32(buffer, encoded, stmsi->tmsi);
  return encoded;
}

int decode_fgmm_5g_s_tmsi_mobile_identity(fgmm_5g_s_tmsi_mobile_identity_t *stmsi, const uint8_t *buffer, uint32_t len)
{
  int decoded = 0;
  uint16_t temp;

  // Return if buffer is shorter than min length
  if (len < LEN_5G_TMSI_IE)
    return -1;

  // Octet 4: spare (bit 3) and type of identity (bits 0-2)
  stmsi->digit1 = DIGIT1;
  stmsi->spare = (*(buffer + decoded) >> 3) & 0x1;
  stmsi->typeofidentity = *(buffer + decoded) & 0x7;

  // Validate type of identity
  if (stmsi->typeofidentity != FGMM_MOBILE_IDENTITY_5G_S_TMSI) {
    return -1;
  }

  decoded++;

  // Octet 5-6: AMF Set ID (bits 6-15) and AMF Pointer (bits 0-5)
  IES_DECODE_U16(buffer, decoded, temp);
  stmsi->amfsetid = (temp >> 6) & 0x03ff;
  stmsi->amfpointer = temp & 0x3f;

  // Octet 7-10: 32-bit TMSI
  IES_DECODE_U32(buffer, decoded, stmsi->tmsi);

  return decoded;
}

int decode_fgmm_mobile_identity(fgmm_mobile_identity_t *mobile_identity, uint8_t iei, const uint8_t *buffer, uint32_t len)
{
  int decoded_rc = TLV_DECODE_VALUE_DOESNT_MATCH;
  int decoded = 0;
  uint16_t ielen = 0;

  // IEI (if any), 2 octets of length and the type of identity (TS 24.501 §9.11.3.4)
  CHECK_LENGTH_DECODER(len, (iei > 0) + MIN_LEN_FGMM_MOBILE_ID_IE);
  if (iei > 0) {
    CHECK_IEI_DECODER(iei, *buffer);
    decoded++;
  }
  IES_DECODE_U16(buffer, decoded, ielen);
  CHECK_LENGTH_DECODER(len - decoded, ielen);
  CHECK_LENGTH_DECODER(ielen, 1); // type of identity

  uint8_t typeofidentity = *(buffer + decoded) & 0x7;

  if (typeofidentity == FGMM_MOBILE_IDENTITY_5G_GUTI) {
    CHECK_LENGTH_DECODER(ielen, LEN_5G_GUTI_CONTENTS);
    decoded_rc = decode_fgmm_guti_mobile_identity(&mobile_identity->guti, buffer + decoded);
  } else {
    PRINT_ERROR("5GS Mobile Identity: decoding of type of identity %d not implemented\n", typeofidentity);
    return TLV_DECODE_VALUE_DOESNT_MATCH;
  }

  if (decoded_rc < 0) {
    return decoded_rc;
  }

  return (decoded + decoded_rc);
}

int encode_fgmm_mobile_identity(const fgmm_mobile_identity_t *mobile_identity, uint8_t iei, uint8_t *buffer, uint32_t len)
{
  // Return if buffer is shorter than min length
  if (len < MIN_LEN_FGMM_MOBILE_ID_IE)
    return -1;

  int encoded_rc = TLV_ENCODE_VALUE_DOESNT_MATCH;
  uint32_t encoded = 0;

  if (iei > 0) {
    *buffer = iei;
    encoded++;
  }

  encoded = encoded + 2;
  len -= encoded;

  if (mobile_identity->guti.typeofidentity == FGMM_MOBILE_IDENTITY_5G_GUTI) {
    encoded_rc = encode_fgmm_guti_mobile_identity(&mobile_identity->guti, buffer + encoded);
  }

  if (mobile_identity->suci.typeofidentity == FGMM_MOBILE_IDENTITY_SUCI) {
    encoded_rc = encode_fgmm_suci_mobile_identity(&mobile_identity->suci, buffer + encoded, len);
  }

  if (mobile_identity->imeisv.typeofidentity == FGMM_MOBILE_IDENTITY_IMEISV) {
    encoded_rc = encode_fgmm_imeisv_mobile_identity(&mobile_identity->imeisv, buffer + encoded);
  }

  if (mobile_identity->fiveg_s_tmsi.typeofidentity == FGMM_MOBILE_IDENTITY_5G_S_TMSI) {
    encoded_rc = encode_fgmm_5g_s_tmsi_mobile_identity(buffer + encoded, &mobile_identity->fiveg_s_tmsi, len);
  }

  if (encoded_rc < 0) {
    return encoded_rc;
  }

  if (iei > 0) {
    uint16_t tmp = htons(encoded + encoded_rc - 3);
    memcpy(buffer + 1, &tmp, sizeof(tmp));
  } else {
    uint16_t tmp = htons(encoded + encoded_rc - 2);
    memcpy(buffer, &tmp, sizeof(tmp));
  }

  return (encoded + encoded_rc);
}

static int decode_fgmm_guti_mobile_identity(fgmm_guti_mobile_identity_t *guti, const uint8_t *buffer)
{
  int decoded = 0;
  uint16_t temp;
  guti->spare = (*(buffer + decoded) >> 4) & 0xf;

  /*
   * For the 5G-GUTI, bits 5 to 8 of octet 3 are coded as "1111"
   */
  if (guti->spare != 0xf) {
    return (TLV_ENCODE_VALUE_DOESNT_MATCH);
  }

  guti->oddeven = (*(buffer + decoded) >> 3) & 0x1;

  /*
   * For the 5G-GUTI, bits 4 of octet 3 are coded as "0"
   */
  if (guti->oddeven != 0) {
    return (TLV_ENCODE_VALUE_DOESNT_MATCH);
  }
  guti->typeofidentity = *(buffer + decoded) & 0x7;

  if (guti->typeofidentity != FGMM_MOBILE_IDENTITY_5G_GUTI) {
    return (TLV_ENCODE_VALUE_DOESNT_MATCH);
  }

  decoded++;
  guti->mccdigit2 = (*(buffer + decoded) >> 4) & 0xf;
  guti->mccdigit1 = *(buffer + decoded) & 0xf;
  decoded++;
  guti->mncdigit3 = (*(buffer + decoded) >> 4) & 0xf;
  guti->mccdigit3 = *(buffer + decoded) & 0xf;
  decoded++;
  guti->mncdigit2 = (*(buffer + decoded) >> 4) & 0xf;
  guti->mncdigit1 = *(buffer + decoded) & 0xf;
  decoded++;

  guti->amfregionid = *(buffer + decoded);
  decoded++;
  IES_DECODE_U16(buffer, decoded, temp);
  guti->amfsetid = (temp >> 6) & 0x3FF;
  guti->amfpointer = temp & 0x3f;

  IES_DECODE_U32(buffer, decoded, guti->tmsi);
  return decoded;
}

static int encode_fgmm_guti_mobile_identity(const fgmm_guti_mobile_identity_t *guti, uint8_t *buffer)
{
  uint32_t encoded = 0;
  uint16_t temp;
  *(buffer + encoded) = 0xf0 | ((guti->oddeven & 0x1) << 3) | (guti->typeofidentity & 0x7);
  encoded++;
  *(buffer + encoded) = 0x00 | ((guti->mccdigit2 & 0xf) << 4) | (guti->mccdigit1 & 0xf);
  encoded++;
  *(buffer + encoded) = 0x00 | ((guti->mncdigit3 & 0xf) << 4) | (guti->mccdigit3 & 0xf);
  encoded++;
  *(buffer + encoded) = 0x00 | ((guti->mncdigit2 & 0xf) << 4) | (guti->mncdigit1 & 0xf);
  encoded++;

  *(buffer + encoded) = guti->amfregionid;
  encoded++;

  temp = 0x00 | ((guti->amfsetid) << 6) | (guti->amfpointer & 0x3f);

  IES_ENCODE_U16(buffer, encoded, temp);
  IES_ENCODE_U32(buffer, encoded, guti->tmsi);
  return encoded;
}

static int encode_fgmm_suci_mobile_identity(const fgmm_suci_mobile_identity_t *suci, uint8_t *buffer, uint32_t len)
{
  uint32_t encoded = 0;

  if (len < 8)
    return -1;

  *(buffer + encoded) = (suci->supiformat << 4) | (suci->typeofidentity);
  encoded++;
  *(buffer + encoded) = ((suci->mccdigit2 & 0xf) << 4) | (suci->mccdigit1 & 0xf);
  encoded++;
  *(buffer + encoded) = ((suci->mncdigit3 & 0xf) << 4) | (suci->mccdigit3 & 0xf);
  encoded++;
  *(buffer + encoded) = ((suci->mncdigit2 & 0xf) << 4) | (suci->mncdigit1 & 0xf);
  encoded++;

  *(buffer + encoded) = ((suci->routingindicatordigit2 & 0xf) << 4) | (suci->routingindicatordigit1 & 0xf);
  encoded++;

  *(buffer + encoded) = ((suci->routingindicatordigit4 & 0xf) << 4) | (suci->routingindicatordigit3 & 0xf);
  encoded++;

  *(buffer + encoded) = 0x00 | (suci->protectionschemeId & 0xf);
  encoded++;

  *(buffer + encoded) = suci->homenetworkpki;
  encoded++;

  DevAssert(suci->schemeoutput);
  size_t rawlen = strlen(suci->schemeoutput);
  size_t outlen = (rawlen + 1) / 2;

  if (len - encoded < outlen)
    return -1;

  if (suci->protectionschemeId == 0) {
    AssertFatal(suci->homenetworkpki == 0,
                "Invalid SUCI: homenetworkpki=%u with null protection scheme (must be 0)\n",
                suci->homenetworkpki);
    int rc = digit_string_to_bcd_value(buffer + encoded, suci->schemeoutput, outlen);
    AssertFatal(rc == 0,
                "BCD encoding failed (rc=%d, input=\"%s\", len=%zu, out_len=%zu)\n",
                rc,
                suci->schemeoutput,
                rawlen,
                outlen);
  } else {
    int rc = hex_string_to_hex_value(buffer + encoded, suci->schemeoutput, outlen);
    AssertFatal(rc == 0,
                "Encoding SUCI schemeoutput failed (rc=%d, input=\"%s\", len=%zu, out_len=%zu)\n",
                rc,
                suci->schemeoutput,
                rawlen,
                outlen);
  }
  encoded += outlen;
  return encoded;
}

static int encode_fgmm_imeisv_mobile_identity(const fgmm_imeisv_mobile_identity_t *imeisv, uint8_t *buffer)
{
  uint32_t encoded = 0;
  *(buffer + encoded) = 0x00 | (imeisv->digittac01 << 4) | (imeisv->oddeven << 3) | (imeisv->typeofidentity);
  encoded++;
  *(buffer + encoded) = 0x00 | (imeisv->digittac03 << 4) | (imeisv->digittac02);
  encoded++;
  *(buffer + encoded) = 0x00 | (imeisv->digittac05 << 4) | (imeisv->digittac04);
  encoded++;
  *(buffer + encoded) = 0x00 | (imeisv->digittac07 << 4) | (imeisv->digittac06);
  encoded++;
  *(buffer + encoded) = 0x00 | (imeisv->digit09 << 4) | (imeisv->digittac08);
  encoded++;
  *(buffer + encoded) = 0x00 | (imeisv->digit11 << 4) | (imeisv->digit10);
  encoded++;
  *(buffer + encoded) = 0x00 | (imeisv->digit13 << 4) | (imeisv->digit12);
  encoded++;
  *(buffer + encoded) = 0x00 | (imeisv->digitsv1 << 4) | (imeisv->digit14);
  encoded++;
  *(buffer + encoded) = 0x00 | (imeisv->spare << 4) | (imeisv->digitsv2);
  encoded++;

  return encoded;
}

bool eq_fgmm_guti(const fgmm_guti_mobile_identity_t *a, const fgmm_guti_mobile_identity_t *b)
{
  _EQ_CHECK_INT(a->spare, b->spare);
  _EQ_CHECK_INT(a->oddeven, b->oddeven);
  _EQ_CHECK_INT(a->typeofidentity, b->typeofidentity);
  _EQ_CHECK_INT(a->mccdigit2, b->mccdigit2);
  _EQ_CHECK_INT(a->mccdigit1, b->mccdigit1);
  _EQ_CHECK_INT(a->mncdigit3, b->mncdigit3);
  _EQ_CHECK_INT(a->mccdigit3, b->mccdigit3);
  _EQ_CHECK_INT(a->mncdigit2, b->mncdigit2);
  _EQ_CHECK_INT(a->mncdigit1, b->mncdigit1);
  _EQ_CHECK_INT(a->amfregionid, b->amfregionid);
  _EQ_CHECK_INT(a->amfsetid, b->amfsetid);
  _EQ_CHECK_INT(a->amfpointer, b->amfpointer);
  _EQ_CHECK_INT(a->tmsi, b->tmsi);
  return true;
}

/* NAS message container (TS 24.501 clause 9.11.3.33) */
int decode_fgmm_nas_message_container(fgmm_nas_message_container_t *nasmessagecontainer, uint8_t iei, uint8_t *buffer, uint32_t len)
{
  int decoded = 0;
  uint16_t ielen = 0;
  int decode_result;

  if (iei > 0) {
    CHECK_IEI_DECODER(iei, *buffer);
    decoded++;
  }

  uint16_t encoded_ielen;
  memcpy(&encoded_ielen, buffer + decoded, sizeof(encoded_ielen));
  ielen = ntohs(encoded_ielen);
  decoded += sizeof(encoded_ielen);
  CHECK_LENGTH_DECODER(len - decoded, ielen);

  if ((decode_result =
           decode_octet_string(&nasmessagecontainer->nasmessagecontainercontents, ielen, buffer + decoded, len - decoded))
      < 0)
    return decode_result;
  else
    decoded += decode_result;

  return decoded;
}

int encode_fgmm_nas_message_container(const fgmm_nas_message_container_t *nasmessagecontainer,
                                      uint8_t iei,
                                      uint8_t *buffer,
                                      uint32_t len)
{
  uint32_t encoded = 0;
  int encode_result;
  /* Checking IEI and pointer */
  CHECK_PDU_POINTER_AND_LENGTH_ENCODER(buffer, FGMM_NAS_MESSAGE_CONTAINER_MINIMUM_LENGTH, len);

  if (iei > 0) {
    *buffer = iei;
    encoded++;
  }

  encoded += 2;

  if ((encode_result = encode_octet_string(&nasmessagecontainer->nasmessagecontainercontents, buffer + encoded, len - encoded))
      < 0) {
    return encode_result;
  } else {
    uint16_t tmp = htons(encoded + encode_result - 3);
    memcpy(buffer + 1, &tmp, sizeof(tmp));
    encoded += encode_result;
  }

  return encoded;
}

/** @brief Decode NAS key set identifier (TS 24.501 clause 9.11.3.32). */
int decode_fgmm_nas_key_set_identifier(fgmm_nas_key_set_identifier_t *naskeysetidentifier, uint8_t iei, uint8_t value)
{
  if (iei > 0) {
    CHECK_IEI_DECODER((value & 0xf0), iei);
  }

  naskeysetidentifier->tsc = (value >> 3) & 0x1;
  naskeysetidentifier->naskeysetidentifier = value & 0x7;

  return 1; // 1 octet
}

/** @brief Encode NAS key set identifier (TS 24.501 clause 9.11.3.32). */
uint8_t encode_fgmm_nas_key_set_identifier(const fgmm_nas_key_set_identifier_t *naskeysetidentifier, uint8_t iei)
{
  return ((iei & 0xf0) | (naskeysetidentifier->tsc & 0x1) << 3) | (naskeysetidentifier->naskeysetidentifier & 0x7);
}
