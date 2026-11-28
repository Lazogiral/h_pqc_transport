#ifndef HPQC_HSM_H
#define HPQC_HSM_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
int32_t hpqc_hsm_init_slot(uint32_t slot_id, uint32_t epoch, const uint8_t *tx_ptr, const uint8_t *rx_ptr, const uint8_t *sign_ptr);
int32_t hpqc_hsm_seal_frame(uint32_t slot_id, const uint8_t *plain_ptr, size_t plain_len, uint8_t *out_wire_ptr);
int32_t hpqc_hsm_open_frame(uint32_t slot_id, uint8_t *wire_ptr, size_t plain_len);
int32_t hpqc_hsm_sign_bellcore(uint32_t slot_id, const uint8_t *msg_ptr, size_t msg_len, uint8_t *out_sig_ptr);
int32_t hpqc_hsm_ct_equal(const uint8_t *a_ptr, const uint8_t *b_ptr, size_t len);
int32_t hpqc_hsm_sha384(const uint8_t *msg_ptr, size_t msg_len, uint8_t *out_48_ptr);
int32_t hpqc_hsm_emergency_wipe(uint32_t slot_id);
#ifdef __cplusplus
}
#endif
#endif
