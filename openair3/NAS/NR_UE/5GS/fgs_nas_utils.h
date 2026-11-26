/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef FGS_NAS_UTILS_H
#define FGS_NAS_UTILS_H

#include <stdint.h>
#include <arpa/inet.h>
#include <string.h> // For memcpy
#include <stdio.h>
#include "utils.h" // text_info_t, TO_ENUM, TO_TEXT
#include "common/utils/eq_check.h"

#define GET_SHORT(input, size) ({           \
    uint16_t tmp16;                         \
    memcpy(&tmp16, (input), sizeof(tmp16)); \
    size += htons(tmp16);                   \
})

/* This macro updates the local copy of
   a byte_array_t pointer used for enc/dec */
#define UPDATE_BYTE_ARRAY(ba, shift) \
  do {                               \
    (ba).buf += (shift);             \
    (ba).len -= (shift);             \
  } while (0)

/* This macro checks the result of the encoder.
   If successful, it updates the encoded bytes counter
   and the local copy of the byte_array_t pointer.
   Otherwise, it returns -1. */
#define ENCODE_NAS_IE(ba, exp, encoded) \
  do {                                  \
    int ret = (exp);                    \
    if (ret < 0) {                      \
      return -1;                        \
    }                                   \
    (encoded) += ret;                   \
    UPDATE_BYTE_ARRAY((ba), ret);       \
  } while (0)

/* This macro checks the result of the decoder.
   If successful, it updates the decoded bytes counter
   and the local copy of the byte_array_t pointer.
   Otherwise, it returns -1. */
#define DECODE_NAS_IE(ba, exp, decoded) \
  do {                                  \
    int ret = (exp);                    \
    if (ret < 0) {                      \
      return -1;                        \
    }                                   \
    (decoded) += ret;                   \
    UPDATE_BYTE_ARRAY((ba), ret);       \
  } while (0)

#endif // FGS_NAS_UTILS_H
