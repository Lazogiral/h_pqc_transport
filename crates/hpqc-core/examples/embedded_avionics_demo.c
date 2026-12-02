#include "../include/hpqc_hsm.h"
#include <stdio.h>
#include <string.h>

/* Bus fisico simulado (representa SpaceWire, UART, SPI, CAN-FD o Radio SDR) */
typedef struct {
    uint8_t air_buffer[1024];
    size_t bytes_on_wire;
} TacticalPhyBus;

int32_t phy_driver_send(void *ctx, const uint8_t *wire_1024, size_t len) {
    TacticalPhyBus *bus = (TacticalPhyBus *)ctx;
    if (len != 1024) return -1;
    memcpy(bus->air_buffer, wire_1024, 1024);
    bus->bytes_on_wire = 1024;
    return 0;
}

int32_t phy_driver_recv(void *ctx, uint8_t *wire_1024_out, size_t max_len) {
    TacticalPhyBus *bus = (TacticalPhyBus *)ctx;
    if (max_len < 1024 || bus->bytes_on_wire != 1024) return -1;
    memcpy(wire_1024_out, bus->air_buffer, 1024);
    return 0;
}

int main(void) {
    uint8_t tx_key[32] = {0x11};
    uint8_t rx_key[32] = {0x22};
    uint8_t sign_key[32] = {0x33};

    /* Slot 0: Satelite / Dron Emisor | Slot 1: Estacion Terrena / Vehiculo Receptor */
    if (hpqc_hsm_init_slot(0, 1, tx_key, rx_key, sign_key) != 0) return 1;
    if (hpqc_hsm_init_slot(1, 1, rx_key, tx_key, sign_key) != 0) return 1;

    TacticalPhyBus bus = {0};
    const char *telemetry = "SAT-LEO-04|ALT:540KM|ORBITA:NOMINAL|CMD:OK";
    size_t msg_len = strlen(telemetry);

    if (hpqc_hsm_tx_hal(0, (const uint8_t *)telemetry, msg_len, phy_driver_send, &bus) != 0) {
        printf("Error TX HAL\n");
        return 2;
    }

    uint8_t recovered[128] = {0};
    if (hpqc_hsm_rx_hal(1, recovered, msg_len, phy_driver_recv, &bus) != 0) {
        printf("Error RX HAL\n");
        return 3;
    }

    printf("[SDK C-ABI MULTIDOMINIO] Telemetria recibida sobre bus fisico: %s\n", recovered);

    /* Autodestruccion de emergencia en silicio */
    hpqc_hsm_emergency_wipe(0);
    hpqc_hsm_emergency_wipe(1);
    return 0;
}
