/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "fgmm_registration_complete.h"
#include <stdlib.h>
#include <stdio.h>
#include "nas_log.h"
#include "TLVDecoder.h"
#include "TLVEncoder.h"
#include <stdint.h>

int decode_fgmm_registration_complete(fgmm_registration_complete_msg_t *registration_complete, const uint8_t *buffer, uint32_t len)
{
  uint32_t decoded = 0;
  int decoded_result = 0;

  /* Decoding mandatory fields */
  if ((decoded_result = decode_fgmm_sor_transparent_container(registration_complete->sortransparentcontainer,
                                                              0,
                                                              buffer + decoded,
                                                              len - decoded))
      < 0)
    return decoded_result;
  else
    decoded += decoded_result;

  return decoded;
}

int encode_fgmm_registration_complete(const fgmm_registration_complete_msg_t *registration_complete, uint8_t *buffer, uint32_t len)
{
  int encoded = 0;
  int encode_result = 0;

  if (!registration_complete->sortransparentcontainer)
    return encoded;

  if ((encode_result = encode_fgmm_sor_transparent_container(registration_complete->sortransparentcontainer,
                                                             0,
                                                             buffer + encoded,
                                                             len - encoded))
      < 0) // Return in case of error
    return encode_result;
  else
    encoded += encode_result;

  return encoded;
}

//#define NAS_DEBUG 1

int decode_fgmm_sor_transparent_container(fgmm_sor_transparent_container_t *sortransparentcontainer,
                                          uint8_t iei,
                                          const uint8_t *buffer,
                                          uint32_t len)
{
  int decoded = 0;
  int decode_result;
  uint16_t ielen;

  LOG_FUNC_IN;

  if (iei > 0) {
    CHECK_IEI_DECODER(iei, *buffer);
    decoded++;
  }

  DECODE_LENGTH_U16(buffer + decoded, ielen, decoded);

  CHECK_LENGTH_DECODER(len - decoded, ielen);

  if ((decode_result =
           decode_octet_string(&sortransparentcontainer->sortransparentcontainercontents, ielen, buffer + decoded, len - decoded))
      < 0) {
    LOG_FUNC_RETURN(decode_result);
  } else {
    decoded += decode_result;
  }

#if defined(NAS_DEBUG)
  dump_sor_transparent_container_xml(sortransparentcontainer, iei);
#endif
  LOG_FUNC_RETURN(decoded);
}

int encode_fgmm_sor_transparent_container(const fgmm_sor_transparent_container_t *sortransparentcontainer,
                                          uint8_t iei,
                                          uint8_t *buffer,
                                          uint32_t len)
{
  uint8_t *lenPtr;
  uint32_t encoded = 0;
  int32_t encode_result;
  /* Checking IEI and pointer */
  CHECK_PDU_POINTER_AND_LENGTH_ENCODER(buffer, SOR_TRANSPARENT_CONTAINER_MINIMUM_LENGTH, len);
#if defined(NAS_DEBUG)
  dump_sor_transparent_container_xml(sortransparentcontainer, iei);
#endif

  if (iei > 0) {
    *buffer = iei;
    encoded++;
  }

  lenPtr = (buffer + encoded);

  if ((encode_result = encode_octet_string(&sortransparentcontainer->sortransparentcontainercontents,
                                           lenPtr + sizeof(uint16_t),
                                           len - sizeof(uint16_t)))
      < 0)
    return encode_result;
  else
    encoded += encode_result;

  ENCODE_U16(lenPtr, encode_result, encoded);
  return encoded;
}

void dump_sor_transparent_container_xml(fgmm_sor_transparent_container_t *sortransparentcontainer, uint8_t iei)
{
  printf("<SOR Transparent Container>\n");

  if (iei > 0)
    /* Don't display IEI if = 0 */
    printf("    <IEI>0x%X</IEI>\n", iei);

  printf("%s", dump_octet_string_xml(&sortransparentcontainer->sortransparentcontainercontents));
  printf("</SOR Transparent Container>\n");
}
