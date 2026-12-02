#ifndef HPQC_HSM_H
#define HPQC_HSM_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

typedef int32_t (*hpqc_phy_tx_fn)(void *ctx, const uint8_t *wire_1024, size_t len);
typedef int32_t (*hpqc_phy_rx_fn)(void *ctx, uint8_t *wire_1024_out, size_t max_len);

int32_t hpqc_hsm_init_slot(uint32_t slot_id, uint32_t epoch, const uint8_t *tx_ptr, const uint8_t *rx_ptr, const uint8_t *sign_ptr);
int32_t hpqc_hsm_seal_frame(uint32_t slot_id, const uint8_t *plain_ptr, size_t plain_len, uint8_t *out_wire_ptr);
int32_t hpqc_hsm_open_frame(uint32_t slot_id, uint8_t *wire_ptr, size_t plain_len);
int32_t hpqc_hsm_sign_bellcore(uint32_t slot_id, const uint8_t *msg_ptr, size_t msg_len, uint8_t *out_sig_ptr);
int32_t hpqc_hsm_ct_equal(const uint8_t *a_ptr, const uint8_t *b_ptr, size_t len);
int32_t hpqc_hsm_sha384(const uint8_t *msg_ptr, size_t msg_len, uint8_t *out_48_ptr);
int32_t hpqc_hsm_emergency_wipe(uint32_t slot_id);

/* Capa Universal Agnóstica de Capa Física (Satélites, Drones, Radios SDR, Vehículos Autónomos) */
int32_t hpqc_hsm_tx_hal(uint32_t slot_id, const uint8_t *plain_ptr, size_t plain_len, hpqc_phy_tx_fn tx_cb, void *phy_ctx);
int32_t hpqc_hsm_rx_hal(uint32_t slot_id, uint8_t *out_plain_ptr, size_t expected_plain_len, hpqc_phy_rx_fn rx_cb, void *phy_ctx);

#ifdef __cplusplus
}
#endif
#endif
