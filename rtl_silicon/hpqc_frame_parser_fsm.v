module hpqc_frame_parser_fsm #(
    parameter integer INTER_BYTE_TIMEOUT_TICKS = 50_000,
    parameter [127:0] DEVICE_FACTORY_KEY = 128'd0
)(
    input  wire         clk,
    input  wire         rst_n,
    input  wire         zeroize_now,
    input  wire [127:0] effective_root_key,
    input  wire [7:0]   rx_byte,
    input  wire         rx_valid,
    output reg          frame_valid,
    output reg  [7:0]   cmd_out,
    output reg  [63:0]  seq_out,
    output reg  [255:0] payload_256_out,
    output wire         key_provisioned_out,
    output reg          parser_alarm_drop
);
    wire [127:0] active_root_key = (effective_root_key != 128'd0) ? effective_root_key : DEVICE_FACTORY_KEY;
    wire root_key_configured = (active_root_key != 128'd0);

    reg [3:0]   state;
    reg [15:0]  timeout_cnt;
    reg [7:0]   declared_len;
    reg [7:0]   byte_idx;
    reg [63:0]  seq_acc;
    reg [255:0] payload_buf;
    reg [63:0]  highest_seq;
    reg         seq_initialized;

    reg [63:0]  mac_v0;
    reg [63:0]  mac_v1;
    reg [63:0]  recv_mac;
    reg [127:0] session_mac_key;
    reg         key_provisioned;

    reg         mac_ok_reg;
    reg         seq_ok_reg;

    assign key_provisioned_out = key_provisioned;

    function [63:0] rotl64;
        input [63:0] val;
        input [5:0]  sh;
        begin
            rotl64 = (val << sh) | (val >> (7'd64 - {1'b0, sh}));
        end
    endfunction

    function [127:0] mac_absorb_byte;
        input [63:0] v0_in;
        input [63:0] v1_in;
        input [7:0]  b_in;
        reg [63:0] a0, b0, a1, b1;
        begin
            a0 = v0_in + (v1_in ^ {56'd0, b_in});
            b0 = rotl64(v1_in, 6'd13) ^ a0;
            a1 = rotl64(a0, 6'd32) + b0;
            b1 = rotl64(b0, 6'd17) ^ a1;
            mac_absorb_byte = {a1, b1};
        end
    endfunction

    wire [63:0] mac_fin_a = (mac_v0 ^ {56'd0, declared_len}) + mac_v1;
    wire [63:0] mac_fin_b = rotl64(mac_v1, 6'd21) ^ mac_fin_a;
    wire [63:0] expected_mac = (mac_fin_a + mac_fin_b) ^ rotl64(mac_fin_b, 6'd29);

    wire [127:0] mac_step_res = mac_absorb_byte(mac_v0, mac_v1, rx_byte);
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state <= 0; timeout_cnt <= 0; declared_len <= 0; byte_idx <= 0; seq_acc <= 0;
            payload_buf <= 0; highest_seq <= 0; seq_initialized <= 0;
            mac_v0 <= 0; mac_v1 <= 0; recv_mac <= 0;
            session_mac_key <= 128'd0; key_provisioned <= 1'b0;
            mac_ok_reg <= 1'b0; seq_ok_reg <= 1'b0;
            frame_valid <= 0; cmd_out <= 0; seq_out <= 0; payload_256_out <= 0; parser_alarm_drop <= 0;
        end else if (zeroize_now) begin
            state <= 0; timeout_cnt <= 0; declared_len <= 0; byte_idx <= 0; seq_acc <= 0;
            payload_buf <= 0; highest_seq <= 0; seq_initialized <= 0;
            mac_v0 <= 0; mac_v1 <= 0; recv_mac <= 0;
            session_mac_key <= 128'd0; key_provisioned <= 1'b0;
            mac_ok_reg <= 1'b0; seq_ok_reg <= 1'b0;
            frame_valid <= 0; cmd_out <= 0; seq_out <= 0; payload_256_out <= 0; parser_alarm_drop <= 0;
        end else begin
            frame_valid <= 1'b0; parser_alarm_drop <= 1'b0;
            if (state != 4'd0 && !rx_valid) begin
                if (timeout_cnt >= INTER_BYTE_TIMEOUT_TICKS[15:0]) begin
                    state <= 4'd0; timeout_cnt <= 0; parser_alarm_drop <= 1'b1;
                end else timeout_cnt <= timeout_cnt + 16'd1;
            end else if (rx_valid) begin
                timeout_cnt <= 0;
                case (state)
                    4'd0: if (rx_byte == 8'hA5) begin
                        if (key_provisioned) begin
                            mac_v0 <= session_mac_key[127:64];
                            mac_v1 <= session_mac_key[63:0];
                        end else begin
                            mac_v0 <= active_root_key[127:64];
                            mac_v1 <= active_root_key[63:0];
                        end
                        state <= 4'd1;
                    end
                    4'd1: state <= (rx_byte == 8'h5A) ? 4'd2 : 4'd0;
                    4'd2: if (rx_byte <= 8'd32) begin
                        declared_len <= rx_byte;
                        {mac_v0, mac_v1} <= mac_step_res;
                        state <= 4'd3;
                    end else begin
                        parser_alarm_drop <= 1'b1;
                        state <= 4'd0;
                    end
                    4'd3: begin
                        cmd_out <= rx_byte;
                        byte_idx <= 0;
                        seq_acc <= 0;
                        {mac_v0, mac_v1} <= mac_step_res;
                        state <= 4'd4;
                    end
                    4'd4: begin
                        seq_acc <= {seq_acc[55:0], rx_byte};
                        {mac_v0, mac_v1} <= mac_step_res;
                        if (byte_idx == 8'd7) begin
                            byte_idx <= 0;
                            payload_buf <= 0;
                            state <= (declared_len == 0) ? 4'd6 : 4'd5;
                        end else byte_idx <= byte_idx + 8'd1;
                    end
                    4'd5: begin
                        payload_buf[(byte_idx[4:0] * 8) +: 8] <= rx_byte;
                        {mac_v0, mac_v1} <= mac_step_res;
                        if (byte_idx + 8'd1 == declared_len) begin
                            byte_idx <= 0;
                            state <= 4'd6;
                        end else byte_idx <= byte_idx + 8'd1;
                    end
                    4'd6: begin
                        recv_mac <= {recv_mac[55:0], rx_byte};
                        if (byte_idx == 8'd7) begin
                            byte_idx <= 0;
                            state <= 4'd7;
                        end else byte_idx <= byte_idx + 8'd1;
                    end
                    4'd7: if (rx_byte == 8'h55) begin
                        mac_ok_reg <= (recv_mac == expected_mac) && root_key_configured;
                        seq_ok_reg <= (!seq_initialized || (seq_acc > highest_seq));
                        state <= 4'd8;
                    end else begin
                        parser_alarm_drop <= 1'b1;
                        state <= 4'd0;
                    end
                    4'd8: begin
                        if (rx_byte == 8'hAA && mac_ok_reg && seq_ok_reg && root_key_configured) begin
                            if ((cmd_out == 8'h03) && (declared_len == 8'd0)) begin
                                seq_initialized <= 1'b1;
                                highest_seq <= seq_acc;
                                seq_out <= seq_acc;
                                frame_valid <= 1'b1;
                            end else if (!key_provisioned && (cmd_out == 8'h00) && (declared_len == 8'd16)) begin
                                session_mac_key <= payload_buf[127:0];
                                key_provisioned <= 1'b1;
                                seq_initialized <= 1'b1;
                                highest_seq <= seq_acc;
                                frame_valid <= 1'b1;
                            end else if (key_provisioned && ((cmd_out == 8'h01) || (cmd_out == 8'h02)) && (declared_len == 8'd32)) begin
                                seq_initialized <= 1'b1;
                                highest_seq <= seq_acc;
                                seq_out <= seq_acc;
                                payload_256_out <= payload_buf;
                                frame_valid <= 1'b1;
                            end else if (key_provisioned && (cmd_out == 8'h04 || cmd_out == 8'hFF) && (declared_len == 8'd0)) begin
                                seq_initialized <= 1'b1;
                                highest_seq <= seq_acc;
                                seq_out <= seq_acc;
                                frame_valid <= 1'b1;
                            end else begin
                                parser_alarm_drop <= 1'b1;
                            end
                        end else begin
                            parser_alarm_drop <= 1'b1;
                        end
                        state <= 4'd0;
                    end
                    default: state <= 4'd0;
                endcase
            end
        end
    end
endmodule
