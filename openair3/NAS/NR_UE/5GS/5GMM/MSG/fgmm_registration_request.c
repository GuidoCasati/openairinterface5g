/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*!
 * \brief registration request procedures for gNB
 */

#include "fgmm_registration_request.h"
#include <stdbool.h>
#include <string.h>
#include <stdio.h>
#include "TLVDecoder.h"
#include "TLVEncoder.h"
#include <stdint.h>
#include "T.h"
#include "nas_log.h"

#define IEI_NULL 0x00

int decode_fgmm_registration_request(fgmm_registration_request_msg_t *registration_request, const uint8_t *buffer, uint32_t len)
{
  uint32_t decoded = 0;
  int decoded_result = 0;

  LOG_FUNC_IN;
  LOG_TRACE(INFO, "5GMM: Registration Request len = %d", len);

  /* Decoding mandatory fields */
  if ((decoded_result = decode_fgmm_registration_type(&registration_request->fgsregistrationtype, 0, *(buffer + decoded) & 0x0f))
      < 0) {
    LOG_FUNC_RETURN(decoded_result);
  }

  if ((decoded_result =
           decode_fgmm_nas_key_set_identifier(&registration_request->naskeysetidentifier, IEI_NULL, *(buffer + decoded) >> 4))
      < 0) {
    //         return decoded_result;
    LOG_FUNC_RETURN(decoded_result);
  }

  decoded++;

  if ((decoded_result = decode_fgmm_mobile_identity(&registration_request->mobile_identity, 0, buffer + decoded, len - decoded))
      < 0) {
    LOG_FUNC_RETURN(decoded_result);
  } else
    decoded += decoded_result;

  // TODO, Decoding optional fields

  return decoded;
}

int encode_fgmm_registration_request(const fgmm_registration_request_msg_t *registration_request, uint8_t *buffer, uint32_t len)
{
  int encoded = 0;
  int encode_result = 0;
  bool is_for = true; // Follow-on request pending

  *(buffer + encoded) = ((encode_fgmm_nas_key_set_identifier(&registration_request->naskeysetidentifier, IEI_NULL) & 0x0f) << 4)
                        | (encode_fgmm_registration_type(&registration_request->fgsregistrationtype, is_for) & 0x0f);
  encoded++;

  if ((encode_result = encode_fgmm_mobile_identity(&registration_request->mobile_identity, 0, buffer + encoded, len - encoded)) < 0)
    // Return in case of error
    return encode_result;
  else
    encoded += encode_result;

  if ((registration_request->presencemask & REGISTRATION_REQUEST_5GMM_CAPABILITY_PRESENT)
      == REGISTRATION_REQUEST_5GMM_CAPABILITY_PRESENT) {
    if ((encode_result = encode_fgmm_capability(buffer + encoded, &registration_request->fgmmcapability, len - encoded)) < 0)
      return encode_result;
    else
      encoded += encode_result;
  }

  if ((registration_request->presencemask & REGISTRATION_REQUEST_UE_SECURITY_CAPABILITY_PRESENT)
      == REGISTRATION_REQUEST_UE_SECURITY_CAPABILITY_PRESENT) {
    if ((encode_result = encode_fgmm_ue_security_capability(&registration_request->nruesecuritycapability,
                                                            REGISTRATION_REQUEST_UE_SECURITY_CAPABILITY_IEI,
                                                            buffer + encoded))
        < 0)
      // Return in case of error
      return encode_result;
    else
      encoded += encode_result;
  }

  // TODO, Encoding optional fields
  return encoded;
}

#define NO_FOLLOW_ON_REQUEST 0x0
#define FOLLOW_ON_REQUEST 0x08

int decode_fgmm_registration_type(fgmm_registration_type_t *fgsregistrationtype, uint8_t iei, uint8_t value)
{
  int decoded = 0;
  uint8_t *buffer = &value;
  if (iei > 0) {
    CHECK_IEI_DECODER((*buffer & 0xf0), iei);
  }

  *fgsregistrationtype = *buffer & 0x7;
  decoded++;

  return decoded;
}

/**
 * @brief Encode 5GS registration type (9.11.3.7 of 3GPP TS 24.501)
 *        Note: mandatory IE (IEI = 0)
 */
int encode_fgmm_registration_type(const fgmm_registration_type_t *fgsregistrationtype, bool follow_on_request)
{
  // Follow-on request bit
  uint8_t foR = follow_on_request ? FOLLOW_ON_REQUEST : NO_FOLLOW_ON_REQUEST;
  // Return encoded value
  return (foR | (*fgsregistrationtype & 0x7));
}

#define MIN_LENGTH_5GMM_CAPABILITY 3

/**
 * @brief Encode 5GMM Capability IE (9.11.3 of 3GPP TS 24.501)
 */
int encode_fgmm_capability(uint8_t *buffer, const fgmm_capability_t *fgmmcapability, uint32_t len)
{
  int encoded = 0;

  // Ensure buffer length is sufficient
  if (len < MIN_LENGTH_5GMM_CAPABILITY) {
    printf("Buffer length insufficient for encoding 5GMM capability\n");
    return -1;
  }

  if (fgmmcapability->iei) {
    *buffer = fgmmcapability->iei;
    encoded++;
  } else {
    printf("Missing IEI in fgmmcapability\n");
  }

  buffer[encoded] = fgmmcapability->length;
  encoded++;

  // Encode octet 3 (mandatory)
  buffer[encoded] = (fgmmcapability->sgc << 7) | (fgmmcapability->iphc_cp_cIoT << 6) | (fgmmcapability->n3_data << 5)
                    | (fgmmcapability->cp_cIoT << 4) | (fgmmcapability->restrict_ec << 3) | (fgmmcapability->lpp << 2)
                    | (fgmmcapability->ho_attach << 1) | fgmmcapability->s1_mode;
  encoded++;

  // Encode octet 4
  if (fgmmcapability->length >= 2) {
    buffer[encoded] = (fgmmcapability->racs << 7) | (fgmmcapability->nssaa << 6) | (fgmmcapability->lcs << 5)
                      | (fgmmcapability->v2x_cnpc5 << 4) | (fgmmcapability->v2x_cepc5 << 3) | (fgmmcapability->v2x << 2)
                      | (fgmmcapability->up_cIoT << 1) | fgmmcapability->srvcc;
    encoded++;
  }

  // Encode octet 5
  if (fgmmcapability->length >= 3) {
    buffer[encoded] = (fgmmcapability->ehc_CP_ciot << 3) | (fgmmcapability->multiple_eUP << 2) | (fgmmcapability->wusa << 1)
                      | fgmmcapability->cag;
    encoded++;
  }

  // Encode octets 6 - 15
  if (fgmmcapability->length >= 4)
    memset(&buffer[encoded], 0, fgmmcapability->length - 3);

  return encoded;
}

int encode_fgmm_ue_security_capability(const fgmm_ue_security_capability_t *nruesecuritycapability, uint8_t iei, uint8_t *buffer)
{
  int encoded = 0;
  if (iei) {
    *buffer = nruesecuritycapability->iei;
    encoded++;
    *(buffer + encoded) = nruesecuritycapability->length;
    encoded++;
    *(buffer + encoded) = nruesecuritycapability->fg_EA;
    encoded++;
    *(buffer + encoded) = nruesecuritycapability->fg_IA;
    encoded++;
    *(buffer + encoded) = nruesecuritycapability->EEA;
    encoded++;
    *(buffer + encoded) = nruesecuritycapability->EIA;
    encoded++;
    if ((nruesecuritycapability->length - 4) > 0)
      encoded = encoded + nruesecuritycapability->length - 4;
  }
  return encoded;
}
