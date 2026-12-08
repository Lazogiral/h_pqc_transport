module hpqc_fpga_top #(
    parameter integer CLK_FREQ_HZ = 50_000_000,
    parameter integer BAUD_RATE   = 115_200
)(
    input  wire         clk,
    input  wire         rst_n,
    input  wire         uart_rx_pin,
    output wire         uart_tx_pin,
    input  wire         chassis_tamper_in,
    input  wire         photon_sensor_hit,
    input  wire         thermal_shock_alarm,
    input  wire         vdd_critical_drop_n,
    input  wire         vdd_brownout_warning_n,
    output wire [63:0]  comms_tx_data,
    output wire         comms_tx_valid,
    output wire [63:0]  sca_dummy_load_bus,
    output wire         system_zeroized_alarm
);
    wire [7:0] rx_byte; wire rx_valid; wire tx_busy;
    wire frame_valid; wire [7:0] cmd_opcode; wire [63:0] frame_seq;
    wire [255:0] frame_payload; wire parser_alarm_drop;
    wire alu_busy; wire arx_done; wire [255:0] arx_digest;
    wire diode_zeroize; wire tamper_latched; wire efuse_burn;
    wire silicon_destroyed; wire ram_crowbar_n; wire selective_wipe;

    wire cmd_emergency_purge = frame_valid && (cmd_opcode == 8'hFF);
    wire global_zeroize = !rst_n || diode_zeroize || silicon_destroyed || !ram_crowbar_n || cmd_emergency_purge;
    assign system_zeroized_alarm = global_zeroize;

    hpqc_uart_rx_tx #(.CLK_FREQ_HZ(CLK_FREQ_HZ), .BAUD_RATE(BAUD_RATE)) u_uart (
        .clk(clk), .rst_n(rst_n), .uart_rx_pin(uart_rx_pin), .uart_tx_pin(uart_tx_pin),
        .rx_byte(rx_byte), .rx_valid(rx_valid), .tx_byte(arx_digest[7:0]),
        .tx_start(arx_done && !global_zeroize), .tx_busy(tx_busy)
    );
    hpqc_frame_parser_fsm u_parser (
        .clk(clk), .rst_n(rst_n), .zeroize_now(global_zeroize), .rx_byte(rx_byte), .rx_valid(rx_valid),
        .frame_valid(frame_valid), .cmd_out(cmd_opcode), .seq_out(frame_seq),
        .payload_256_out(frame_payload), .parser_alarm_drop(parser_alarm_drop)
    );
    hpqc_arx_256_core u_arx (
        .clk(clk), .rst_n(rst_n), .zeroize_now(global_zeroize),
        .load_seed_en(frame_valid && (cmd_opcode == 8'h01)), .seed_in(frame_payload),
        .start_exec(frame_valid && (cmd_opcode == 8'h02)), .context_in(frame_payload),
        .alu_busy(alu_busy), .done_valid(arx_done), .digest_out(arx_digest)
    );
    hpqc_sca_power_equalizer u_sca (
        .clk(clk), .rst_n(rst_n), .crypto_alu_active(alu_busy),
        .lfsr_noise_seed(64'hCAFEBABE12345678 ^ frame_seq), .dummy_load_bus(sca_dummy_load_bus)
    );
    hpqc_data_diode u_diode (
        .clk(clk), .rst_n(rst_n), .chassis_tamper_in(chassis_tamper_in),
        .flight_to_comms_valid(arx_done && !global_zeroize), .flight_to_comms_data(arx_digest[63:0]),
        .comms_reverse_write_attempt(1'b0), .comms_tx_valid(comms_tx_valid), .comms_tx_data(comms_tx_data),
        .reverse_attack_alarm(), .electrical_zeroize_pulse(diode_zeroize), .tamper_latched(tamper_latched)
    );
    hpqc_photonic_canary_efuse u_canary (
        .clk(clk), .rst_n(rst_n), .photon_sensor_hit(photon_sensor_hit),
        .thermal_shock_alarm(thermal_shock_alarm), .voltage_glitch_alarm(!vdd_critical_drop_n),
        .efuse_capacitor_burn_pulse(efuse_burn), .silicon_cell_destroyed(silicon_destroyed)
    );
    hpqc_voltage_drop_ram_burner u_burner (
        .clk(clk), .rst_n(rst_n), .vdd_critical_drop_n(vdd_critical_drop_n),
        .vdd_brownout_warning_n(vdd_brownout_warning_n), .signed_trigger_valid(1'b1),
        .hw_bus_request(alu_busy), .selective_volatile_wipe(selective_wipe), .ram_zeroize_crowbar_n(ram_crowbar_n)
    );
endmodule
    assign system_zeroized_alarm = global_zeroize;
    hpqc_uart_rx_tx #(.CLK_FREQ_HZ(CLK_FREQ_HZ), .BAUD_RATE(BAUD_RATE)) u_uart (
        .clk(clk), .rst_n(rst_n), .uart_rx_pin(uart_rx_pin), .uart_tx_pin(uart_tx_pin),
        .rx_byte(rx_byte), .rx_valid(rx_valid), .tx_byte(arx_digest[7:0]),
        .tx_start(arx_done && !global_zeroize), .tx_busy(tx_busy)
    );
    hpqc_frame_parser_fsm u_parser (
        .clk(clk), .rst_n(rst_n), .zeroize_now(global_zeroize), .rx_byte(rx_byte), .rx_valid(rx_valid),
        .frame_valid(frame_valid), .cmd_out(cmd_opcode), .seq_out(frame_seq),
        .payload_256_out(frame_payload), .parser_alarm_drop(parser_alarm_drop)
    );
    hpqc_arx_256_core u_arx (
        .clk(clk), .rst_n(rst_n), .zeroize_now(global_zeroize),
        .load_seed_en(frame_valid && (cmd_opcode == 8'h01)), .seed_in(frame_payload),
        .start_exec(frame_valid && (cmd_opcode == 8'h02)), .context_in(frame_payload),
        .alu_busy(alu_busy), .done_valid(arx_done), .digest_out(arx_digest)
    );
    hpqc_sca_power_equalizer u_sca (
        .clk(clk), .rst_n(rst_n), .crypto_alu_active(alu_busy),
        .lfsr_noise_seed(64'hCAFEBABE12345678 ^ frame_seq), .dummy_load_bus(sca_dummy_load_bus)
    );
    hpqc_data_diode u_diode (
        .clk(clk), .rst_n(rst_n), .chassis_tamper_in(chassis_tamper_in),
        .flight_to_comms_valid(arx_done && !global_zeroize), .flight_to_comms_data(arx_digest[63:0]),
        .comms_reverse_write_attempt(1'b0), .comms_tx_valid(comms_tx_valid), .comms_tx_data(comms_tx_data),
        .reverse_attack_alarm(), .electrical_zeroize_pulse(diode_zeroize), .tamper_latched(tamper_latched)
    );
    hpqc_photonic_canary_efuse u_canary (
        .clk(clk), .rst_n(rst_n), .photon_sensor_hit(photon_sensor_hit),
        .thermal_shock_alarm(thermal_shock_alarm), .voltage_glitch_alarm(!vdd_critical_drop_n),
        .efuse_capacitor_burn_pulse(efuse_burn), .silicon_cell_destroyed(silicon_destroyed)
    );
    hpqc_voltage_drop_ram_burner u_burner (
        .clk(clk), .rst_n(rst_n), .vdd_critical_drop_n(vdd_critical_drop_n),
        .vdd_brownout_warning_n(vdd_brownout_warning_n), .signed_trigger_valid(1'b1),
        .hw_bus_request(alu_busy), .selective_volatile_wipe(selective_wipe), .ram_zeroize_crowbar_n(ram_crowbar_n)
    );
endmodule
