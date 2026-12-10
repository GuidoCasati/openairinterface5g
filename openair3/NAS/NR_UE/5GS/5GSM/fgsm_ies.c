/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*
 * 5GS session management (5GSM) information elements (9.11.4 of 3GPP TS 24.501)
 * that are shared across 5GSM messages. Structures, macros, and encode/decode
 * helpers intended for use within the 5GSM encode/decode library only.
 */

#include "fgsm_ies.h"
#include "PacketFilter.h"
#include "common/utils/LOG/log.h"
#include "fgs_nas_utils.h"
#include "openair3/UTILS/conversions.h"

#define FGSM_CAUSE_LENGTH 1

/** @brief Encode 5GSM cause IE (TS 24.501 clause 9.11.4.2). */
int encode_fgsm_cause(byte_array_t *buffer, const fgsm_cause_t *cause)
{
  uint32_t encoded = 0;

  if (buffer->len < FGSM_CAUSE_LENGTH)
    return -1;

  buffer->buf[encoded++] = *cause;

  return encoded;
}

/** @brief Decode 5GSM cause IE (TS 24.501 clause 9.11.4.2). */
int decode_fgsm_cause(fgsm_cause_t *cause, const byte_array_t *buffer)
{
  int decoded = 0;

  if (buffer->len < FGSM_CAUSE_LENGTH)
    return -1;

  *cause = buffer->buf[decoded++];

  return decoded;
}

/**
 * @brief Returns the size of the single QoS rule IE
 */
uint16_t get_len_qos_rule(qos_rule_t *rule)
{
  return rule->length + sizeof(rule->id) + sizeof(rule->length);
}

/**
 * @brief Decode QoS Rule (9.11.4.13 of 3GPP TS 24.501)
 */
qos_rule_t decode_qos_rule(uint8_t *buf)
{
  qos_rule_t qos_rule = {0};

  // octet 4
  qos_rule.id = *buf++;
  // octet 5 - 6
  BUFFER_TO_INT16(buf, qos_rule.length);
  buf += sizeof(qos_rule.length);
  uint8_t *rule_end = buf + qos_rule.length;

  // octet 7
  qos_rule.oc = (*(buf) & 0xE0) >> 5;
  qos_rule.dqr = (*(buf) & 0x10) >> 4;
  qos_rule.nb_pf = *buf++ & 0x0F;

  // octet 8 - m: decode packet filters
  for (int i = 0; i < qos_rule.nb_pf; i++) {
    if (qos_rule.oc == ROC_CREATE_NEW_QOS_RULE || qos_rule.oc == ROC_MODIFY_QOS_RULE_ADD_PF
        || qos_rule.oc == ROC_MODIFY_QOS_RULE_REPLACE_PF) {
      if (buf >= rule_end) {
        LOG_W(NAS, "QoS rule %d ends before packet filter %d header\n", qos_rule.id, i);
        return qos_rule;
      }
      uint8_t direction = (*buf & 0x30) >> 4;
      uint8_t pf_id = *buf++ & 0x0F;
      if (buf >= rule_end) {
        LOG_W(NAS, "QoS rule %d ends before packet filter %d content length\n", qos_rule.id, pf_id);
        return qos_rule;
      }
      uint8_t pf_content_len = *buf++;
      if (pf_content_len > rule_end - buf) {
        LOG_W(NAS,
              "Packet filter %d content length %d exceeds QoS rule %d remaining length %td\n",
              pf_id,
              pf_content_len,
              qos_rule.id,
              rule_end - buf);
        return qos_rule;
      }
      if (qos_rule.num_packet_filters < MAX_PF_PER_QOS_RULE) {
        packet_filter_decoded_t *pf = &qos_rule.packet_filters[qos_rule.num_packet_filters];
        pf->direction = direction;
        pf->pf_id = pf_id;
        int decoded = decode_packet_filter_contents(buf, pf_content_len, pf);
        if (decoded < 0) {
          LOG_W(NAS, "Failed to decode packet filter contents for PF ID %d\n", pf_id);
        } else {
          qos_rule.num_packet_filters++;
          LOG_D(NAS, "Decoded packet filter ID %d, direction %d, %d components\n", pf_id, direction, pf->num_components);
        }
      } else {
        LOG_W(NAS, "Packet filter storage full, dropping PF ID %d\n", pf_id);
      }
      buf += pf_content_len;
    } else if (qos_rule.oc == ROC_MODIFY_QOS_RULE_DELETE_PF) {
      if (buf >= rule_end) {
        LOG_W(NAS, "QoS rule %d ends before packet filter %d identifier\n", qos_rule.id, i);
        return qos_rule;
      }
      uint8_t pf_id = *buf++ & 0x0F;
      if (qos_rule.num_pf_delete < MAX_PF_PER_QOS_RULE) {
        qos_rule.pf_delete_ids[qos_rule.num_pf_delete++] = pf_id;
        LOG_D(NAS, "QoS rule operation: delete packet filter ID %d\n", pf_id);
      } else {
        LOG_W(NAS, "Packet filter ID to delete storage full, dropping PF ID %d\n", pf_id);
      }
    }
  }

  // octet m + 1 and m + 2
  if (qos_rule.oc != ROC_DELETE_QOS_RULE) {
    if (rule_end - buf < 2) {
      LOG_W(NAS, "QoS rule %d ends before precedence and QFI\n", qos_rule.id);
      return qos_rule;
    }
    qos_rule.precedence = *buf++;
    qos_rule.qfi = *buf++ & 0x3F;
  }
  return qos_rule;
}
