// HPQC-NEXUS V63.0.0 - Envoltorio Fisico de 11 Pines para Placas Lattice iCE40
module hpqc_icebreaker_board_top (
    input  wire clk,
    input  wire rst_n,
    input  wire uart_rx_pin,
    output wire uart_tx_pin,
    input  wire chassis_tamper_in,
    input  wire photon_sensor_hit,
    input  wire thermal_shock_alarm,
    input  wire vdd_critical_drop_n,
    input  wire vdd_brownout_warning_n,
    output wire system_zeroized_alarm,
    output wire comms_tx_valid
);
    wire [63:0] comms_tx_data;
    wire [63:0] sca_dummy_bus;
    wire [63:0] sca_comp_bus;
    wire        core_tx_valid;

    wire sca_balanced_ok = ((sca_dummy_bus ^ sca_comp_bus) == 64'hFFFFFFFFFFFFFFFF);
    assign comms_tx_valid = core_tx_valid & sca_balanced_ok & (^comms_tx_data ^ ~^comms_tx_data);

    hpqc_fpga_top #(
        .CLK_FREQ_HZ(12_000_000),
        .BAUD_RATE(115_200)
    ) u_sovereign_core (
        .clk(clk), .rst_n(rst_n), .uart_rx_pin(uart_rx_pin), .uart_tx_pin(uart_tx_pin),
        .chassis_tamper_in(chassis_tamper_in), .photon_sensor_hit(photon_sensor_hit),
        .thermal_shock_alarm(thermal_shock_alarm), .vdd_critical_drop_n(vdd_critical_drop_n),
        .vdd_brownout_warning_n(vdd_brownout_warning_n), .comms_tx_data(comms_tx_data),
        .comms_tx_valid(core_tx_valid), .sca_dummy_load_bus(sca_dummy_bus),
        .sca_shadow_complement_bus(sca_comp_bus), .system_zeroized_alarm(system_zeroized_alarm)
    );
endmodule
