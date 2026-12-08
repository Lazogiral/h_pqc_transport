module hpqc_uart_rx_tx #(
    parameter integer CLK_FREQ_HZ = 50_000_000,
    parameter integer BAUD_RATE   = 115_200
)(
    input  wire       clk,
    input  wire       rst_n,
    input  wire       uart_rx_pin,
    output reg        uart_tx_pin,
    output reg  [7:0] rx_byte,
    output reg        rx_valid,
    input  wire [7:0] tx_byte,
    input  wire       tx_start,
    output reg        tx_busy
);
    localparam integer CLKS_PER_BIT = CLK_FREQ_HZ / BAUD_RATE;
    reg rx_sync_0, rx_sync_1;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin rx_sync_0 <= 1'b1; rx_sync_1 <= 1'b1; end
        else begin rx_sync_0 <= uart_rx_pin; rx_sync_1 <= rx_sync_0; end
    end

    reg [2:0] rx_state; reg [15:0] rx_clk_cnt; reg [2:0] rx_bit_idx; reg [7:0] rx_shift;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            rx_state <= 0; rx_clk_cnt <= 0; rx_bit_idx <= 0; rx_shift <= 0; rx_byte <= 0; rx_valid <= 0;
        end else begin
            rx_valid <= 1'b0;
            case (rx_state)
                3'd0: begin rx_clk_cnt <= 0; rx_bit_idx <= 0; if (!rx_sync_1) rx_state <= 3'd1; end
                3'd1: if (rx_clk_cnt == (CLKS_PER_BIT / 2)) begin
                    rx_clk_cnt <= 0; rx_state <= (!rx_sync_1) ? 3'd2 : 3'd0;
                end else rx_clk_cnt <= rx_clk_cnt + 16'd1;
                3'd2: if (rx_clk_cnt < CLKS_PER_BIT - 1) rx_clk_cnt <= rx_clk_cnt + 16'd1;
                else begin
                    rx_clk_cnt <= 0; rx_shift[rx_bit_idx] <= rx_sync_1;
                    if (rx_bit_idx < 3'd7) rx_bit_idx <= rx_bit_idx + 3'd1;
                    else begin rx_bit_idx <= 0; rx_state <= 3'd3; end
                end
                3'd3: if (rx_clk_cnt < CLKS_PER_BIT - 1) rx_clk_cnt <= rx_clk_cnt + 16'd1;
                else begin rx_byte <= rx_shift; rx_valid <= 1'b1; rx_clk_cnt <= 0; rx_state <= 3'd0; end
                default: rx_state <= 3'd0;
            endcase
        end
    end

    reg [2:0] tx_state; reg [15:0] tx_clk_cnt; reg [2:0] tx_bit_idx; reg [7:0] tx_shift;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            tx_state <= 0; tx_clk_cnt <= 0; tx_bit_idx <= 0; tx_shift <= 0; uart_tx_pin <= 1'b1; tx_busy <= 0;
        end else case (tx_state)
            3'd0: begin
                uart_tx_pin <= 1'b1; tx_clk_cnt <= 0; tx_bit_idx <= 0;
                if (tx_start) begin tx_shift <= tx_byte; tx_busy <= 1'b1; tx_state <= 3'd1; end
                else tx_busy <= 1'b0;
            end
            3'd1: begin uart_tx_pin <= 1'b0; if (tx_clk_cnt < CLKS_PER_BIT - 1) tx_clk_cnt <= tx_clk_cnt + 16'd1; else begin tx_clk_cnt <= 0; tx_state <= 3'd2; end end
            3'd2: begin uart_tx_pin <= tx_shift[tx_bit_idx]; if (tx_clk_cnt < CLKS_PER_BIT - 1) tx_clk_cnt <= tx_clk_cnt + 16'd1; else begin tx_clk_cnt <= 0; if (tx_bit_idx < 3'd7) tx_bit_idx <= tx_bit_idx + 3'd1; else begin tx_bit_idx <= 0; tx_state <= 3'd3; end end end
            3'd3: begin uart_tx_pin <= 1'b1; if (tx_clk_cnt < CLKS_PER_BIT - 1) tx_clk_cnt <= tx_clk_cnt + 16'd1; else begin tx_clk_cnt <= 0; tx_busy <= 1'b0; tx_state <= 3'd0; end end
            default: tx_state <= 3'd0;
        endcase
    end
endmodule
