module hpqc_arx_256_core (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         zeroize_now,
    input  wire         load_seed_en,
    input  wire [255:0] seed_in,
    input  wire         start_exec,
    input  wire [255:0] context_in,
    output reg          alu_busy,
    output reg          done_valid,
    output reg  [255:0] digest_out,
    output wire [63:0]  alu_switching_delta
);
    reg [255:0] secret_seed_reg;
    reg [63:0]  s0, s1, s2, s3;
    reg [3:0]   round_idx;
    reg         sub_step;

    function [63:0] rotl64;
        input [63:0] val;
        input [5:0]  sh;
        begin rotl64 = (val << sh) | (val >> (7'd64 - {1'b0, sh})); end
    endfunction

    // Semi-paso 0: primeras 2 sumas de 64 bits (camino critico corto > 18 MHz en iCE40UP5K)
    wire [63:0] r_const = {60'd0, round_idx} ^ 64'h9E3779B97F4A7C15;
    wire [63:0] a0 = s0 + s1 + r_const;
    wire [63:0] d0 = rotl64(s3 ^ a0, 6'd16);
    wire [63:0] c0 = s2 + d0;
    wire [63:0] b0 = rotl64(s1 ^ c0, 6'd12);

    // Semi-paso 1: segundas 2 sumas de 64 bits usando registros intermedios
    wire [63:0] a1 = s0 + s1;
    wire [63:0] d1 = rotl64(s3 ^ a1, 6'd8);
    wire [63:0] c1 = s2 + d1;
    wire [63:0] b1 = rotl64(s1 ^ c1, 6'd7);

    assign alu_switching_delta = alu_busy ? (s0 ^ (sub_step ? a1 : a0)) : 64'd0;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            secret_seed_reg <= 0; s0 <= 0; s1 <= 0; s2 <= 0; s3 <= 0;
            round_idx <= 0; sub_step <= 0; alu_busy <= 0; done_valid <= 0; digest_out <= 0;
        end else if (zeroize_now) begin
            secret_seed_reg <= 0; s0 <= 0; s1 <= 0; s2 <= 0; s3 <= 0;
            round_idx <= 0; sub_step <= 0; alu_busy <= 0; done_valid <= 0; digest_out <= 0;
        end else begin
            done_valid <= 1'b0;
            if (load_seed_en) secret_seed_reg <= seed_in;
            else if (start_exec && !alu_busy) begin
                s0 <= secret_seed_reg[63:0]    ^ context_in[63:0];
                s1 <= secret_seed_reg[127:64]  ^ context_in[127:64];
                s2 <= secret_seed_reg[191:128] ^ context_in[191:128];
                s3 <= secret_seed_reg[255:192] ^ context_in[255:192];
                round_idx <= 4'd0; sub_step <= 1'b0; alu_busy <= 1'b1;
            end else if (alu_busy) begin
                if (!sub_step) begin
                    s0 <= a0; s1 <= b0; s2 <= c0; s3 <= d0;
                    sub_step <= 1'b1;
                end else begin
                    s0 <= a1; s1 <= b1; s2 <= c1; s3 <= d1;
                    sub_step <= 1'b0;
                    if (round_idx == 4'd11) begin
                        digest_out <= {d1, c1, b1, a1}; done_valid <= 1'b1; alu_busy <= 1'b0; round_idx <= 4'd0;
                    end else round_idx <= round_idx + 4'd1;
                end
            end
        end
    end
endmodule
