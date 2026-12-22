module hpqc_icebreaker_board_top #(
    parameter integer CLK_FREQ_HZ = 12_000_000,
    parameter [127:0] DEVICE_FACTORY_KEY = 128'd0
)(
    input wire clk, input wire rst_n, input wire uart_rx_pin, output wire uart_tx_pin,
    input wire chassis_tamper_n, input wire photon_sensor_n, input wire thermal_sensor_n,
    input wire vdd_critical_drop_n, input wire vdd_brownout_warning_n, output wire [3:0] pmod_unused_gnd,
    output wire led_zeroized_alarm_n, output wire led_comms_tx_valid_n
);
    wire [63:0] comms_tx_data; wire [63:0] sca_dummy_bus; wire [63:0] sca_comp_bus;
    wire core_tx_valid; wire alarm_high;
    wire sca_balanced_ok = ((sca_dummy_bus ^ sca_comp_bus) == 64'hFFFFFFFFFFFFFFFF);
    assign led_zeroized_alarm_n = ~alarm_high;
    assign led_comms_tx_valid_n = ~(core_tx_valid & sca_balanced_ok & (^comms_tx_data ^ ~^comms_tx_data));

    hpqc_fpga_top #(
        .CLK_FREQ_HZ(CLK_FREQ_HZ),
        .BAUD_RATE(115_200),
        .DEVICE_FACTORY_KEY(DEVICE_FACTORY_KEY)
    ) u_sovereign_core (
        .clk(clk), .rst_n(rst_n), .uart_rx_pin(uart_rx_pin), .uart_tx_pin(uart_tx_pin),
        .chassis_tamper_in(~chassis_tamper_n), .photon_sensor_hit(~photon_sensor_n),
        .thermal_shock_alarm(~thermal_sensor_n), .vdd_critical_drop_n(vdd_critical_drop_n),
        .vdd_brownout_warning_n(vdd_brownout_warning_n), .comms_tx_data(comms_tx_data),
        .comms_tx_valid(core_tx_valid), .sca_dummy_load_bus(sca_dummy_bus),
        .sca_shadow_complement_bus(sca_comp_bus), .system_zeroized_alarm(alarm_high)
    );
    assign pmod_unused_gnd = 4'b0000;
endmodule
