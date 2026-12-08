module hpqc_frame_parser_fsm #(
    parameter integer INTER_BYTE_TIMEOUT_TICKS = 50_000
)(
    input  wire         clk,
    input  wire         rst_n,
    input  wire         zeroize_now,
    input  wire [7:0]   rx_byte,
    input  wire         rx_valid,
    output reg          frame_valid,
    output reg  [7:0]   cmd_out,
    output reg  [63:0]  seq_out,
    output reg  [255:0] payload_256_out,
    output reg          parser_alarm_drop
);
    reg [3:0] state; reg [15:0] timeout_cnt; reg [7:0] declared_len; reg [7:0] byte_idx;
    reg [63:0] seq_acc; reg [511:0] payload_buf; reg [63:0] highest_seq; reg seq_initialized;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state <= 0; timeout_cnt <= 0; declared_len <= 0; byte_idx <= 0; seq_acc <= 0;
            payload_buf <= 0; highest_seq <= 0; seq_initialized <= 0;
            frame_valid <= 0; cmd_out <= 0; seq_out <= 0; payload_256_out <= 0; parser_alarm_drop <= 0;
        end else if (zeroize_now) begin
            state <= 0; timeout_cnt <= 0; declared_len <= 0; byte_idx <= 0; seq_acc <= 0;
            payload_buf <= 0; highest_seq <= 0; seq_initialized <= 0;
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
                    4'd0: if (rx_byte == 8'hA5) state <= 4'd1;
                    4'd1: state <= (rx_byte == 8'h5A) ? 4'd2 : 4'd0;
                    4'd2: if (rx_byte <= 8'd64) begin declared_len <= rx_byte; state <= 4'd3; end
                          else begin parser_alarm_drop <= 1'b1; state <= 4'd0; end
                    4'd3: begin cmd_out <= rx_byte; byte_idx <= 0; seq_acc <= 0; state <= 4'd4; end
                    4'd4: begin
                        seq_acc <= {seq_acc[55:0], rx_byte};
                        if (byte_idx == 8'd7) begin byte_idx <= 0; payload_buf <= 0; state <= (declared_len == 0) ? 4'd6 : 4'd5; end
                        else byte_idx <= byte_idx + 8'd1;
                    end
                    4'd5: begin
                        payload_buf[(byte_idx * 8) +: 8] <= rx_byte;
                        if (byte_idx + 8'd1 == declared_len) begin byte_idx <= 0; state <= 4'd6; end
                        else byte_idx <= byte_idx + 8'd1;
                    end
                    4'd6: if (byte_idx == 8'd7) begin byte_idx <= 0; state <= 4'd7; end else byte_idx <= byte_idx + 8'd1;
                    4'd7: if (rx_byte == 8'h55) state <= 4'd8; else begin parser_alarm_drop <= 1'b1; state <= 4'd0; end
                    4'd8: begin
                        if (rx_byte == 8'hAA && (!seq_initialized || seq_acc > highest_seq)) begin
                            seq_initialized <= 1'b1; highest_seq <= seq_acc; seq_out <= seq_acc;
                            payload_256_out <= payload_buf[255:0]; frame_valid <= 1'b1;
                        end else parser_alarm_drop <= 1'b1;
                        state <= 4'd0;
                    end
                    default: state <= 4'd0;
                endcase
            end
        end
    end
endmodule
