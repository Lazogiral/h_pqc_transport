// HPQC-NEXUS V62.0.0 - Equalizador Dual-Rail Complementario de Peso de Hamming Constante (64 bits/ciclo)
module hpqc_sca_power_equalizer (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        crypto_alu_active,
    input  wire [63:0] alu_switching_delta,
    input  wire [63:0] lfsr_noise_seed,
    output reg  [63:0] dummy_load_bus,
    output reg  [63:0] shadow_complement_bus
);
    wire [63:0] next_bus = crypto_alu_active
        ? ~(alu_switching_delta ^ lfsr_noise_seed)
        : ({dummy_load_bus[62:0], dummy_load_bus[63] ^ dummy_load_bus[61]} ^ 64'hFFFFFFFFFFFFFFFF);

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            dummy_load_bus        <= 64'h55555555AAAAAAAA;
            shadow_complement_bus <= ~64'h55555555AAAAAAAA;
        end else begin
            dummy_load_bus        <= next_bus;
            shadow_complement_bus <= ~next_bus;
        end
    end
endmodule
