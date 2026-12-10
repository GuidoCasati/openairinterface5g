/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*!
 * \brief authentication response procedures
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "TLVEncoder.h"
#include "TLVDecoder.h"
#include "nas_log.h"

#include "fgmm_authentication_response.h"

static int encode_fgs_authentication_response_parameter(const FGSAuthenticationResponseParameter *authenticationresponseparameter,
                                                        uint8_t iei,
                                                        uint8_t *buffer,
                                                        uint32_t len)
{
  uint8_t *lenPtr;
  uint32_t encoded = 0;
  int encode_result;
  /* Checking IEI and pointer */
  CHECK_PDU_POINTER_AND_LENGTH_ENCODER(buffer, FGS_AUTHENTICATION_RESPONSE_PARAMETER_MINIMUM_LENGTH, len);

  if (iei > 0) {
    *buffer = iei;
    encoded++;
  }

  lenPtr = (buffer + encoded);
  encoded++;

  if ((encode_result = encode_octet_string(&authenticationresponseparameter->res, buffer + encoded, len - encoded)) < 0)
    return encode_result;
  else
    encoded += encode_result;

  *lenPtr = encoded - 1 - ((iei > 0) ? 1 : 0);
  return encoded;
}

int encode_fgs_authentication_response(const fgs_authentication_response_msg *authentication_response,
                                       uint8_t *buffer,
                                       uint32_t len)
{
  int encoded = 0;
  int encode_result = 0;

  if ((encode_result = encode_fgs_authentication_response_parameter(&authentication_response->authenticationresponseparameter,
                                                                   FGS_AUTHENTICATION_RESPONSE_PARAMETER_IEI,
                                                                   buffer + encoded,
                                                                   len - encoded))
      < 0) // Return in case of error
    return encode_result;
  else
    encoded += encode_result;

  return encoded;
}
