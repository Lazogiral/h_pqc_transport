// FSM de Parseo UART y Autenticacion MAC Hardware ARX-64 (HPQC-NEXUS V107.0.0)
// Compatible con Yosys proc_dff y ajustada a 256 bits para iCE40UP5K.

`timescale 1ns / 1ps

module hpqc_frame_parser_fsm #(
    parameter integer INTER_BYTE_TIMEOUT_TICKS = 50_000,
    parameter [127:0] DEVICE_FACTORY_KEY       = 128'h0
) (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         zeroize_now,
    input  wire [7:0]   rx_byte,
    input  wire         rx_valid,
    output reg          frame_valid,
    output reg  [7:0]   cmd_out,
    output reg  [63:0]  seq_out,
    output reg  [255:0] payload_256_out,
    output reg          key_provisioned_out,
    output reg          parser_alarm_drop
);

    localparam [3:0]
        ST_SYNC_A5 = 4'd0,
        ST_SYNC_5A = 4'd1,
        ST_LEN     = 4'd2,
        ST_CMD     = 4'd3,
        ST_SEQ     = 4'd4,
        ST_PAYLOAD = 4'd5,
        ST_MAC     = 4'd6,
        ST_END_55  = 4'd7,
        ST_END_AA  = 4'd8;

    reg [3:0]   state;
    reg [19:0]  timeout_cnt;
    reg [7:0]   declared_len;
    reg [7:0]   cmd_pending;
    reg [63:0]  seq_pending;
    reg [63:0]  last_valid_seq;
    reg [5:0]   byte_idx;
    reg [255:0] payload_buf;
    reg [63:0]  recv_mac;
    reg [63:0]  mac_v0;
    reg [63:0]  mac_v1;
    reg [127:0] session_mac_key;

    wire factory_key_configured = (DEVICE_FACTORY_KEY != 128'd0);

    function automatic [63:0] rotl64(input [63:0] x, input integer r);
        rotl64 = (x << r) | (x >> (64 - r));
    endfunction

    function automatic [127:0] arx_absorb_byte(
        input [63:0] v0_in,
        input [63:0] v1_in,
        input [7:0]  b_in
    );
        reg [63:0] a0, b0, a1, b1;
        begin
            a0 = v0_in + (v1_in ^ {56'd0, b_in});
            b0 = rotl64(v1_in, 13) ^ a0;
            a1 = rotl64(a0, 32) + b0;
            b1 = rotl64(b0, 17) ^ a1;
            arx_absorb_byte = {a1, b1};
        end
    endfunction

    function automatic [63:0] arx_finalize(
        input [63:0] v0_in,
        input [63:0] v1_in,
        input [7:0]  len_in
    );
        reg [63:0] fin_a, fin_b;
        begin
            fin_a = (v0_in ^ {56'd0, len_in}) + v1_in;
            fin_b = rotl64(v1_in, 21) ^ fin_a;
            arx_finalize = (fin_a + fin_b) ^ rotl64(fin_b, 29);
        end
    endfunction

    wire [127:0] absorbed_pair  = arx_absorb_byte(mac_v0, mac_v1, rx_byte);
    wire [63:0]  expected_mac   = arx_finalize(mac_v0, mac_v1, declared_len);
    wire         mac_ok         = (recv_mac == expected_mac);
    wire         seq_ok         = (seq_pending > last_valid_seq);
    wire         opcode_allowed = (cmd_pending == 8'h00) ||
                                  (cmd_pending == 8'h01) ||
                                  (cmd_pending == 8'h02) ||
                                  (cmd_pending == 8'h03) ||
                                  (cmd_pending == 8'h04) ||
                                  (cmd_pending == 8'hFF);

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state               <= ST_SYNC_A5;
            timeout_cnt         <= 20'd0;
            declared_len        <= 8'd0;
            cmd_pending         <= 8'd0;
            seq_pending         <= 64'd0;
            last_valid_seq      <= 64'd0;
            byte_idx            <= 6'd0;
            payload_buf         <= 256'd0;
            recv_mac            <= 64'd0;
            mac_v0              <= DEVICE_FACTORY_KEY[127:64];
            mac_v1              <= DEVICE_FACTORY_KEY[63:0];
            session_mac_key     <= 128'd0;
            frame_valid         <= 1'b0;
            cmd_out             <= 8'd0;
            seq_out             <= 64'd0;
            payload_256_out     <= 256'd0;
            key_provisioned_out <= 1'b0;
            parser_alarm_drop   <= 1'b0;
        end else begin
            if (zeroize_now) begin
                state               <= ST_SYNC_A5;
                timeout_cnt         <= 20'd0;
                declared_len        <= 8'd0;
                cmd_pending         <= 8'd0;
                seq_pending         <= 64'd0;
                last_valid_seq      <= 64'd0;
                byte_idx            <= 6'd0;
                payload_buf         <= 256'd0;
                recv_mac            <= 64'd0;
                mac_v0              <= 64'd0;
                mac_v1              <= 64'd0;
                session_mac_key     <= 128'd0;
                frame_valid         <= 1'b0;
                cmd_out             <= 8'd0;
                seq_out             <= 64'd0;
                payload_256_out     <= 256'd0;
                key_provisioned_out <= 1'b0;
                parser_alarm_drop   <= 1'b0;
            end else begin
                frame_valid       <= 1'b0;
                parser_alarm_drop <= 1'b0;

                if (state != ST_SYNC_A5) begin
                    if (rx_valid) begin
                        timeout_cnt <= 20'd0;
                    end else if (timeout_cnt >= INTER_BYTE_TIMEOUT_TICKS[19:0]) begin
                        state       <= ST_SYNC_A5;
                        timeout_cnt <= 20'd0;
                        cmd_pending <= 8'd0;
                        seq_pending <= 64'd0;
                        recv_mac    <= 64'd0;
                    end else begin
                        timeout_cnt <= timeout_cnt + 20'd1;
                    end
                end

                if (rx_valid) begin
                    case (state)
                        ST_SYNC_A5: begin
                            if (rx_byte == 8'hA5) begin
                                timeout_cnt <= 20'd0;
                                if (key_provisioned_out) begin
                                    mac_v0 <= session_mac_key[127:64];
                                    mac_v1 <= session_mac_key[63:0];
                                end else begin
                                    mac_v0 <= DEVICE_FACTORY_KEY[127:64];
                                    mac_v1 <= DEVICE_FACTORY_KEY[63:0];
                                end
                                state <= ST_SYNC_5A;
                            end
                        end

                        ST_SYNC_5A: begin
                            if (rx_byte == 8'h5A) begin
                                state <= ST_LEN;
                            end else if (rx_byte != 8'hA5) begin
                                state <= ST_SYNC_A5;
                            end
                        end

                        ST_LEN: begin
                            if (rx_byte <= 8'd64) begin
                                declared_len <= rx_byte;
                                mac_v0       <= absorbed_pair[127:64];
                                mac_v1       <= absorbed_pair[63:0];
                                state        <= ST_CMD;
                            end else begin
                                parser_alarm_drop <= 1'b1;
                                state             <= ST_SYNC_A5;
                            end
                        end

                        ST_CMD: begin
                            cmd_pending <= rx_byte;
                            mac_v0      <= absorbed_pair[127:64];
                            mac_v1      <= absorbed_pair[63:0];
                            byte_idx    <= 6'd0;
                            state       <= ST_SEQ;
                        end

                        ST_SEQ: begin
                            seq_pending <= {seq_pending[55:0], rx_byte};
                            mac_v0      <= absorbed_pair[127:64];
                            mac_v1      <= absorbed_pair[63:0];
                            if (byte_idx == 6'd7) begin
                                byte_idx    <= 6'd0;
                                payload_buf <= 256'd0;
                                state       <= (declared_len == 8'd0) ? ST_MAC : ST_PAYLOAD;
                            end else begin
                                byte_idx <= byte_idx + 6'd1;
                            end
                        end

                        ST_PAYLOAD: begin
                            case (byte_idx)
                                6'd0:  payload_buf[7:0]     <= rx_byte;
                                6'd1:  payload_buf[15:8]    <= rx_byte;
                                6'd2:  payload_buf[23:16]   <= rx_byte;
                                6'd3:  payload_buf[31:24]   <= rx_byte;
                                6'd4:  payload_buf[39:32]   <= rx_byte;
                                6'd5:  payload_buf[47:40]   <= rx_byte;
                                6'd6:  payload_buf[55:48]   <= rx_byte;
                                6'd7:  payload_buf[63:56]   <= rx_byte;
                                6'd8:  payload_buf[71:64]   <= rx_byte;
                                6'd9:  payload_buf[79:72]   <= rx_byte;
                                6'd10: payload_buf[87:80]   <= rx_byte;
                                6'd11: payload_buf[95:88]   <= rx_byte;
                                6'd12: payload_buf[103:96]  <= rx_byte;
                                6'd13: payload_buf[111:104] <= rx_byte;
                                6'd14: payload_buf[119:112] <= rx_byte;
                                6'd15: payload_buf[127:120] <= rx_byte;
                                6'd16: payload_buf[135:128] <= rx_byte;
                                6'd17: payload_buf[143:136] <= rx_byte;
                                6'd18: payload_buf[151:144] <= rx_byte;
                                6'd19: payload_buf[159:152] <= rx_byte;
                                6'd20: payload_buf[167:160] <= rx_byte;
                                6'd21: payload_buf[175:168] <= rx_byte;
                                6'd22: payload_buf[183:176] <= rx_byte;
                                6'd23: payload_buf[191:184] <= rx_byte;
                                6'd24: payload_buf[199:192] <= rx_byte;
                                6'd25: payload_buf[207:200] <= rx_byte;
                                6'd26: payload_buf[215:208] <= rx_byte;
                                6'd27: payload_buf[223:216] <= rx_byte;
                                6'd28: payload_buf[231:224] <= rx_byte;
                                6'd29: payload_buf[239:232] <= rx_byte;
                                6'd30: payload_buf[247:240] <= rx_byte;
                                6'd31: payload_buf[255:248] <= rx_byte;
                                default: ;
                            endcase
                            mac_v0 <= absorbed_pair[127:64];
                            mac_v1 <= absorbed_pair[63:0];
                            if ({2'd0, byte_idx} + 8'd1 >= declared_len) begin
                                byte_idx <= 6'd0;
                                recv_mac <= 64'd0;
                                state    <= ST_MAC;
                            end else begin
                                byte_idx <= byte_idx + 6'd1;
                            end
                        end

                        ST_MAC: begin
                            recv_mac <= {recv_mac[55:0], rx_byte};
                            if (byte_idx == 6'd7) begin
                                byte_idx <= 6'd0;
                                state    <= ST_END_55;
                            end else begin
                                byte_idx <= byte_idx + 6'd1;
                            end
                        end

                        ST_END_55: begin
                            if (rx_byte == 8'h55) begin
                                state <= ST_END_AA;
                            end else begin
                                parser_alarm_drop <= 1'b1;
                                cmd_pending       <= 8'd0;
                                seq_pending       <= 64'd0;
                                recv_mac          <= 64'd0;
                                state             <= ST_SYNC_A5;
                            end
                        end

                        ST_END_AA: begin
                            if (rx_byte == 8'hAA &&
                                factory_key_configured &&
                                opcode_allowed &&
                                mac_ok &&
                                seq_ok &&
                                !(cmd_pending == 8'h00 && key_provisioned_out)) begin
                                cmd_out         <= cmd_pending;
                                seq_out         <= seq_pending;
                                payload_256_out <= payload_buf;
                                last_valid_seq  <= seq_pending;
                                frame_valid     <= 1'b1;
                                if (cmd_pending == 8'h00 && declared_len == 8'd16) begin
                                    session_mac_key     <= payload_buf[127:0];
                                    mac_v0              <= payload_buf[127:64];
                                    mac_v1              <= payload_buf[63:0];
                                    key_provisioned_out <= 1'b1;
                                end
                            end else begin
                                parser_alarm_drop <= 1'b1;
                                cmd_pending       <= 8'd0;
                                seq_pending       <= 64'd0;
                                recv_mac          <= 64'd0;
                            end
                            state <= ST_SYNC_A5;
                        end

                        default: begin
                            state <= ST_SYNC_A5;
                        end
                    endcase
                end
            end
        end
    end

endmodule
