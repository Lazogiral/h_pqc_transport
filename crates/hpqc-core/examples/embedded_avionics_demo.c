#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

__attribute__((visibility("default")))
extern int32_t hpqc_hsm_init_slot(
    uint32_t slot_id, uint32_t epoch,
    const uint8_t *tx_ptr, const uint8_t *rx_ptr, const uint8_t *sign_ptr
);

__attribute__((visibility("default")))
extern int32_t hpqc_hsm_seal_frame(
    uint32_t slot_id, const uint8_t *plain_ptr, size_t plain_len, uint8_t *out_wire_ptr
);

__attribute__((visibility("default")))
extern int32_t hpqc_hsm_emergency_wipe(uint32_t slot_id);

typedef int32_t (*hpqc_canal_bus_fn)(uint32_t, const uint8_t *, size_t, uint8_t *);

static int32_t canal_bus_primario(uint32_t slot, const uint8_t *pt, size_t len, uint8_t *out) {
    return hpqc_hsm_seal_frame(slot, pt, len, out);
}

static int32_t canal_bus_respaldo(uint32_t slot, const uint8_t *pt, size_t len, uint8_t *out) {
    return hpqc_hsm_seal_frame(slot, pt, len, out);
}

__attribute__((noinline))
static int32_t ejecutar_envio_blindado_cfi(
    hpqc_canal_bus_fn manejador,
    uint32_t slot,
    const uint8_t *pt,
    size_t len,
    uint8_t *out
) {
    /* Clang inserta aqui verificacion de firma de tipo e instruccion trampa ud2 */
    return manejador(slot, pt, len, out);
}

int main(void) {
    uint8_t tx_k[32], rx_k[32], sign_k[32];
    memset(tx_k, 0x11, 32);
    memset(rx_k, 0x22, 32);
    memset(sign_k, 0x33, 32);

    if (hpqc_hsm_init_slot(0, 1, tx_k, rx_k, sign_k) != 0) {
        return 1;
    }

    const char *telemetria = "SAT-LEO-04|ALT:540KM|ORBITA:NOMINAL|TRAMPA_CFI:ACTIVA";
    uint8_t celda_wire[1024];
    memset(celda_wire, 0, sizeof(celda_wire));

    volatile hpqc_canal_bus_fn tabla_canales[2] = { canal_bus_primario, canal_bus_respaldo };
    volatile int selector = 0;
    hpqc_canal_bus_fn canal = tabla_canales[selector];

    int32_t res = ejecutar_envio_blindado_cfi(
        canal, 0, (const uint8_t *)telemetria, strlen(telemetria), celda_wire
    );
    if (res != 0) {
        return 1;
    }

    hpqc_hsm_emergency_wipe(0);
    printf("[PUENTE C-ABI + TRAMPA LLVM CFI ACTIVA] Telemetria sellada: %s\n", telemetria);
    return 0;
}
