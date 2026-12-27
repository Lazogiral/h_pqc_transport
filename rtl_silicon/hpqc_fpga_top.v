// Top-Level RTL FPGA HPQC-NEXUS V109.0.0
// Preserva anchos de 64 bits y puertos exactos (`uart_rx_pin`, `uart_tx_pin`),
// ejecutando la sonda ARX de 4 rondas de forma secuencial (1 ronda/ciclo) para iCE40UP5K.

`timescale 1ns / 1ps

module hpqc_fpga_top #(
    parameter integer CLK_FREQ_HZ        = 50_000_000,
    parameter integer BAUD_RATE          = 115_200,
    parameter [127:0] DEVICE_FACTORY_KEY = 128'd0
) (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        uart_rx_pin,
    output wire        uart_tx_pin,
    input  wire        chassis_tamper_in,
    input  wire        photon_sensor_hit,
    input  wire        thermal_shock_alarm,
    input  wire        vdd_critical_drop_n,
    input  wire        vdd_brownout_warning_n,
    output wire [63:0] comms_tx_data,
    output wire        comms_tx_valid,
    output wire [63:0] sca_dummy_load_bus,
    output wire [63:0] sca_shadow_complement_bus,
    output wire        system_zeroized_alarm
);

    localparam integer CLKS_PER_BIT_TOP      = CLK_FREQ_HZ / BAUD_RATE;
    localparam integer UART_INTER_BYTE_TICKS = CLKS_PER_BIT_TOP * 40;

    wire [7:0]   rx_byte;
    wire         rx_valid;
    wire         tx_busy;
    wire         frame_valid;
    wire [7:0]   cmd_opcode;
    wire [63:0]  frame_seq;
    wire [255:0] frame_payload;
    wire         key_provisioned_flag;
    wire         parser_alarm_drop;
    wire         alu_busy;
    wire         arx_done;
    wire [255:0] arx_digest;
    wire [63:0]  alu_delta;
    wire         diode_zeroize;
    wire         tamper_latched;
    wire         efuse_burn;
    wire         silicon_destroyed;
    wire         ram_crowbar_n;
    wire         selective_wipe;

    reg [10:0] por_cnt;
    wire por_rails_stable = por_cnt[10];
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) por_cnt <= 11'd0;
        else if (!por_rails_stable) por_cnt <= por_cnt + 11'd1;
    end

    wire cmd_emergency_purge     = frame_valid && (cmd_opcode == 8'hFF);
    wire global_zeroize          = !rst_n || diode_zeroize || silicon_destroyed || !ram_crowbar_n || cmd_emergency_purge;
    assign system_zeroized_alarm = global_zeroize;

    function automatic [63:0] rotl64(input [63:0] x, input integer r);
        rotl64 = (x << r) | (x >> (64 - r));
    endfunction

    reg [63:0] pv0, pv1, pv2, pv3;
    reg [2:0]  probe_round_cnt;
    reg        probe_active;
    reg        probe_done;
    reg [7:0]  probe_state_latched;

    wire [63:0] p_v0_a = pv0 + pv1;
    wire [63:0] p_v1_a = rotl64(pv1, 13) ^ p_v0_a;
    wire [63:0] p_v0_b = rotl64(p_v0_a, 32);
    wire [63:0] p_v2_a = pv2 + pv3;
    wire [63:0] p_v3_a = rotl64(pv3, 17) ^ p_v2_a;
    wire [63:0] p_v0_c = p_v0_b + p_v3_a;
    wire [63:0] p_v3_b = rotl64(p_v3_a, 21) ^ p_v0_c;
    wire [63:0] p_v2_b = p_v2_a + p_v1_a;
    wire [63:0] p_v1_b = rotl64(p_v1_a, 29) ^ p_v2_b;
    wire [63:0] p_v2_c = rotl64(p_v2_b, 32);
    wire [63:0] probe_mac_64 = pv0 ^ pv1 ^ pv2 ^ pv3;

    reg [255:0] tx_shift_256;
    reg [5:0]   tx_bytes_rem;
    reg         tx_start_pulse;

    reg         pending_probe_valid;
    reg [71:0]  pending_probe_data;
    reg         pending_arx_valid;
    reg [255:0] pending_arx_data;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            pv0                 <= 64'd0;
            pv1                 <= 64'd0;
            pv2                 <= 64'd0;
            pv3                 <= 64'd0;
            probe_round_cnt     <= 3'd0;
            probe_active        <= 1'b0;
            probe_done          <= 1'b0;
            probe_state_latched <= 8'd0;
            tx_shift_256        <= 256'd0;
            tx_bytes_rem        <= 6'd0;
            tx_start_pulse      <= 1'b0;
            pending_probe_valid <= 1'b0;
            pending_probe_data  <= 72'd0;
            pending_arx_valid   <= 1'b0;
            pending_arx_data    <= 256'd0;
        end else if (global_zeroize) begin
            pv0                 <= 64'd0;
            pv1                 <= 64'd0;
            pv2                 <= 64'd0;
            pv3                 <= 64'd0;
            probe_round_cnt     <= 3'd0;
            probe_active        <= 1'b0;
            probe_done          <= 1'b0;
            probe_state_latched <= 8'd0;
            tx_shift_256        <= 256'd0;
            tx_bytes_rem        <= 6'd0;
            tx_start_pulse      <= 1'b0;
            pending_probe_valid <= 1'b0;
            pending_probe_data  <= 72'd0;
            pending_arx_valid   <= 1'b0;
            pending_arx_data    <= 256'd0;
        end else begin
            probe_done     <= 1'b0;
            tx_start_pulse <= 1'b0;

            if (frame_valid && (cmd_opcode == 8'h03)) begin
                probe_state_latched <= key_provisioned_flag ? 8'hA1 : 8'h00;
                pv0                 <= DEVICE_FACTORY_KEY[127:64] ^ 64'h736F6D6570736575;
                pv1                 <= DEVICE_FACTORY_KEY[63:0]   ^ 64'h646F72616E646F6D;
                pv2                 <= frame_seq                  ^ 64'h6C7967656E657261;
                pv3                 <= {56'd0, (key_provisioned_flag ? 8'hA1 : 8'h00)} ^ 64'h7465646279746573;
                probe_round_cnt     <= 3'd0;
                probe_active        <= 1'b1;
            end else if (probe_active) begin
                pv0 <= p_v0_c;
                pv1 <= p_v1_b;
                pv2 <= p_v2_c;
                pv3 <= p_v3_b;
                if (probe_round_cnt == 3'd3) begin
                    probe_active <= 1'b0;
                    probe_done   <= 1'b1;
                end else begin
                    probe_round_cnt <= probe_round_cnt + 3'd1;
                end
            end

            if (probe_done) begin
                if (tx_bytes_rem == 6'd0 && !tx_busy && !tx_start_pulse) begin
                    tx_shift_256   <= {184'd0, probe_mac_64, probe_state_latched};
                    tx_bytes_rem   <= 6'd9;
                    tx_start_pulse <= 1'b1;
                end else begin
                    pending_probe_valid <= 1'b1;
                    pending_probe_data  <= {probe_mac_64, probe_state_latched};
                end
            end

            if (arx_done) begin
                if (tx_bytes_rem == 6'd0 && !tx_busy && !tx_start_pulse && !probe_done && !pending_probe_valid) begin
                    tx_shift_256   <= arx_digest;
                    tx_bytes_rem   <= 6'd32;
                    tx_start_pulse <= 1'b1;
                end else begin
                    pending_arx_valid <= 1'b1;
                    pending_arx_data  <= arx_digest;
                end
            end

            if (!probe_done && !arx_done) begin
                if (tx_bytes_rem > 6'd0 && !tx_busy && !tx_start_pulse) begin
                    if (tx_bytes_rem > 6'd1) begin
                        tx_shift_256   <= {8'd0, tx_shift_256[255:8]};
                        tx_bytes_rem   <= tx_bytes_rem - 6'd1;
                        tx_start_pulse <= 1'b1;
                    end else begin
                        tx_bytes_rem <= 6'd0;
                    end
                end else if (tx_bytes_rem == 6'd0 && !tx_busy && !tx_start_pulse) begin
                    if (pending_probe_valid) begin
                        tx_shift_256        <= {184'd0, pending_probe_data};
                        tx_bytes_rem        <= 6'd9;
                        tx_start_pulse      <= 1'b1;
                        pending_probe_valid <= 1'b0;
                    end else if (pending_arx_valid) begin
                        tx_shift_256      <= pending_arx_data;
                        tx_bytes_rem      <= 6'd32;
                        tx_start_pulse    <= 1'b1;
                        pending_arx_valid <= 1'b0;
                    end
                end
            end
        end
    end

    reg signed_auth_latch;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) signed_auth_latch <= 1'b0;
        else if (global_zeroize) signed_auth_latch <= 1'b0;
        else if (frame_valid && (cmd_opcode == 8'h02)) signed_auth_latch <= 1'b1;
        else if (!alu_busy) signed_auth_latch <= 1'b0;
    end

    hpqc_uart_rx_tx #(
        .CLK_FREQ_HZ (CLK_FREQ_HZ),
        .BAUD_RATE   (BAUD_RATE)
    ) u_uart (
        .clk         (clk),
        .rst_n       (rst_n),
        .uart_rx_pin (uart_rx_pin),
        .uart_tx_pin (uart_tx_pin),
        .rx_byte     (rx_byte),
        .rx_valid    (rx_valid),
        .tx_byte     (tx_shift_256[7:0]),
        .tx_start    (tx_start_pulse),
        .tx_busy     (tx_busy)
    );

    hpqc_frame_parser_fsm #(
        .INTER_BYTE_TIMEOUT_TICKS (UART_INTER_BYTE_TICKS),
        .DEVICE_FACTORY_KEY       (DEVICE_FACTORY_KEY)
    ) u_parser (
        .clk                 (clk),
        .rst_n               (rst_n),
        .zeroize_now         (global_zeroize),
        .rx_byte             (rx_byte),
        .rx_valid            (rx_valid),
        .frame_valid         (frame_valid),
        .cmd_out             (cmd_opcode),
        .seq_out             (frame_seq),
        .payload_256_out     (frame_payload),
        .key_provisioned_out (key_provisioned_flag),
        .parser_alarm_drop   (parser_alarm_drop)
    );

    hpqc_arx_256_core u_arx (
        .clk                 (clk),
        .rst_n               (rst_n),
        .zeroize_now         (global_zeroize),
        .load_seed_en        (frame_valid && (cmd_opcode == 8'h01)),
        .seed_in             (frame_payload),
        .start_exec          (frame_valid && (cmd_opcode == 8'h02)),
        .context_in          (frame_payload),
        .alu_busy            (alu_busy),
        .done_valid          (arx_done),
        .digest_out          (arx_digest),
        .alu_switching_delta (alu_delta)
    );

    hpqc_sca_power_equalizer u_sca (
        .clk                   (clk),
        .rst_n                 (rst_n),
        .crypto_alu_active     (alu_busy),
        .alu_switching_delta   (alu_delta),
        .lfsr_noise_seed       (64'hCAFEBABE12345678 ^ frame_seq),
        .dummy_load_bus        (sca_dummy_load_bus),
        .shadow_complement_bus (sca_shadow_complement_bus)
    );

    hpqc_data_diode u_diode (
        .clk                         (clk),
        .rst_n                       (rst_n),
        .chassis_tamper_in           (chassis_tamper_in && por_rails_stable),
        .flight_to_comms_valid       (arx_done && !global_zeroize),
        .flight_to_comms_data        (arx_digest[63:0]),
        .comms_reverse_write_attempt (1'b0),
        .comms_tx_valid              (comms_tx_valid),
        .comms_tx_data               (comms_tx_data),
        .reverse_attack_alarm        (),
        .electrical_zeroize_pulse    (diode_zeroize),
        .tamper_latched              (tamper_latched)
    );

    hpqc_photonic_canary_efuse u_canary (
        .clk                        (clk),
        .rst_n                      (rst_n),
        .photon_sensor_hit          (photon_sensor_hit && por_rails_stable),
        .thermal_shock_alarm        (thermal_shock_alarm && por_rails_stable),
        .voltage_glitch_alarm       (!vdd_critical_drop_n),
        .efuse_capacitor_burn_pulse (efuse_burn),
        .silicon_cell_destroyed     (silicon_destroyed)
    );

    hpqc_voltage_drop_ram_burner u_burner (
        .clk                    (clk),
        .rst_n                  (rst_n),
        .vdd_critical_drop_n    (vdd_critical_drop_n || !por_rails_stable),
        .vdd_brownout_warning_n (vdd_brownout_warning_n),
        .signed_trigger_valid   (signed_auth_latch || (frame_valid && (cmd_opcode == 8'h02))),
        .hw_bus_request         (alu_busy),
        .selective_volatile_wipe(selective_wipe),
        .ram_zeroize_crowbar_n  (ram_crowbar_n)
    );

endmodule
