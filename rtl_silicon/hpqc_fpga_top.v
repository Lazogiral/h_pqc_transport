// Top-Level RTL FPGA HPQC-NEXUS V107.0.0
// Preserva la interfaz soberana completa y aplica timeout UART proporcional
// a CLK_FREQ_HZ / BAUD_RATE, bloqueo de re-inyeccion 0x00 y sonda ARX de 4 rondas.

`timescale 1ns / 1ps

module hpqc_fpga_top #(
    parameter integer CLK_FREQ_HZ        = 50_000_000,
    parameter integer BAUD_RATE          = 115_200,
    parameter [127:0] DEVICE_FACTORY_KEY = 128'h0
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
    output wire [7:0]  comms_tx_data,
    output wire        comms_tx_valid,
    output wire [31:0] sca_dummy_load_bus,
    output wire [31:0] sca_shadow_complement_bus,
    output wire        system_zeroized_alarm
);

    localparam integer CLKS_PER_BIT_TOP      = CLK_FREQ_HZ / BAUD_RATE;
    localparam integer UART_INTER_BYTE_TICKS = CLKS_PER_BIT_TOP * 40;

    wire [7:0]   rx_byte;
    wire         rx_valid;
    wire [7:0]   cmd_out;
    wire [63:0]  seq_out;
    wire [7:0]   len_out;
    wire [511:0] payload_out;
    wire         frame_valid;
    wire         auth_error;
    wire         session_key_locked;

    reg          zeroize_cmd;
    reg  [63:0]  probe_tag_64;
    reg  [7:0]   probe_state_byte;
    reg  [7:0]   tx_byte;
    reg          tx_start;
    wire         tx_busy;

    wire physical_alarm = chassis_tamper_in |
                          photon_sensor_hit |
                          thermal_shock_alarm |
                          ~vdd_critical_drop_n |
                          ~vdd_brownout_warning_n;
    wire zeroize_any    = physical_alarm | zeroize_cmd;

    assign system_zeroized_alarm     = zeroize_any;
    assign comms_tx_data             = cmd_out;
    assign comms_tx_valid            = frame_valid;
    assign sca_dummy_load_bus        = probe_tag_64[31:0] ^ seq_out[31:0];
    assign sca_shadow_complement_bus = ~sca_dummy_load_bus;

    function automatic [63:0] rotl64(input [63:0] x, input integer r);
        rotl64 = (x << r) | (x >> (64 - r));
    endfunction

    function automatic [63:0] compute_probe_arx64(
        input [127:0] dev_key,
        input [63:0]  seq_in,
        input [7:0]   state_byte
    );
        reg [63:0] v0, v1, v2, v3;
        integer i;
        begin
            v0 = dev_key[127:64] ^ 64'h736F6D6570736575;
            v1 = dev_key[63:0]   ^ 64'h646F72616E646F6D;
            v2 = seq_in          ^ 64'h6C7967656E657261;
            v3 = {56'd0, state_byte} ^ 64'h7465646279746573;
            for (i = 0; i < 4; i = i + 1) begin
                v0 = v0 + v1; v1 = rotl64(v1, 13) ^ v0; v0 = rotl64(v0, 32);
                v2 = v2 + v3; v3 = rotl64(v3, 17) ^ v2;
                v0 = v0 + v3; v3 = rotl64(v3, 21) ^ v0;
                v2 = v2 + v1; v1 = rotl64(v1, 29) ^ v2; v2 = rotl64(v2, 32);
            end
            compute_probe_arx64 = v0 ^ v1 ^ v2 ^ v3;
        end
    endfunction

    hpqc_uart_rx_tx #(
        .CLK_FREQ_HZ (CLK_FREQ_HZ),
        .BAUD_RATE   (BAUD_RATE)
    ) u_uart (
        .clk      (clk),
        .rst_n    (rst_n),
        .uart_rx  (uart_rx_pin),
        .uart_tx  (uart_tx_pin),
        .rx_byte  (rx_byte),
        .rx_valid (rx_valid),
        .tx_byte  (tx_byte),
        .tx_start (tx_start),
        .tx_busy  (tx_busy)
    );

    hpqc_frame_parser_fsm #(
        .DEVICE_FACTORY_KEY       (DEVICE_FACTORY_KEY),
        .INTER_BYTE_TIMEOUT_TICKS (UART_INTER_BYTE_TICKS)
    ) u_parser (
        .clk                (clk),
        .rst_n              (rst_n),
        .zeroize_now        (zeroize_any),
        .rx_byte            (rx_byte),
        .rx_valid           (rx_valid),
        .cmd_out            (cmd_out),
        .seq_out            (seq_out),
        .len_out            (len_out),
        .payload_out        (payload_out),
        .frame_valid        (frame_valid),
        .auth_error         (auth_error),
        .session_key_locked (session_key_locked)
    );

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            zeroize_cmd      <= 1'b0;
            probe_tag_64     <= 64'd0;
            probe_state_byte <= 8'h01;
            tx_byte          <= 8'd0;
            tx_start         <= 1'b0;
        end else begin
            zeroize_cmd <= 1'b0;
            tx_start    <= 1'b0;

            if (physical_alarm) begin
                probe_tag_64     <= 64'd0;
                probe_state_byte <= 8'h01;
            end else if (frame_valid) begin
                case (cmd_out)
                    8'h03: begin
                        probe_tag_64 <= compute_probe_arx64(
                            DEVICE_FACTORY_KEY,
                            seq_out,
                            probe_state_byte
                        );
                        probe_state_byte <= probe_state_byte + 8'd1;
                    end
                    8'hFF: begin
                        zeroize_cmd      <= 1'b1;
                        probe_tag_64     <= 64'd0;
                        probe_state_byte <= 8'h01;
                    end
                    default: begin
                    end
                endcase
            end
        end
    end

endmodule
