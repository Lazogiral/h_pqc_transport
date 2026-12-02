/*
 * HPQC-NEXUS V16.0.0 - Banco de Pruebas Hardware-in-the-Loop (HIL)
 * Ejemplo de integración en placa ARM Cortex-M / RISC-V con Trigger para Osciloscopio / ChipWhisperer
 */
#include <stdint.h>
#include <stdio.h>
#include "../include/hpqc_hsm.h"

static uint32_t gpio_trigger_state = 0;

void hal_trigger_high(void) {
    gpio_trigger_state = 1; /* En STM32 real: GPIOA->BSRR = (1U << 5); */
}

void hal_trigger_low(void) {
    gpio_trigger_state = 0; /* En STM32 real: GPIOA->BSRR = (1U << (5 + 16)); */
}

int main(void) {
    uint8_t tx_key[32] = {0x42};
    uint8_t rx_key[32] = {0x24};
    uint8_t sign_key[32] = {0x77};
    uint8_t plaintext[64] = "TVLA_POWER_TRACE_CAPTURE_FRAME";
    uint8_t wire_cell[1024] = {0};

    if (hpqc_hsm_init_slot(0, 1, tx_key, rx_key, sign_key) != 0) {
        return 1;
    }

    /* Pulso de captura para sonda diferencial en VDD_CORE */
    hal_trigger_high();
    int32_t rc = hpqc_hsm_seal_frame(0, plaintext, sizeof(plaintext), wire_cell);
    hal_trigger_low();

    hpqc_hsm_emergency_wipe(0);
    printf("[HIL TVLA] Pulso osciloscopio completado (rc=%d, cell=1024B, trigger=%u)\n", rc, gpio_trigger_state);
    return rc == 0 ? 0 : 1;
}
