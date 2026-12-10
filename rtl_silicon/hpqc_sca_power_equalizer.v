// HPQC-NEXUS V70.0.0 - Ecualizador Dual-Rail con Doble LFSR de Ruido Blanco Continuo
module hpqc_sca_power_equalizer (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        crypto_alu_active,
    input  wire [63:0] alu_switching_delta,
    input  wire [63:0] lfsr_noise_seed,
    output reg  [63:0] dummy_load_bus,
    output wire [63:0] shadow_complement_bus
);
    reg [63:0] lfsr_a;
    reg [63:0] lfsr_b;
    wire fb_a = lfsr_a[63] ^ lfsr_a[62] ^ lfsr_a[60] ^ lfsr_a[59];
    wire fb_b = lfsr_b[63] ^ lfsr_b[61] ^ lfsr_b[58] ^ lfsr_b[55];

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            lfsr_a         <= 64'h9E3779B97F4A7C15;
            lfsr_b         <= 64'hD1B54A32D192ED03;
            dummy_load_bus <= 64'h5555555555555555;
        end else begin
            lfsr_a <= {lfsr_a[62:0], fb_a} ^ (crypto_alu_active ? alu_switching_delta : 64'h0);
            lfsr_b <= {lfsr_b[62:0], fb_b} ^ {lfsr_a[31:0], lfsr_a[63:32]};
            dummy_load_bus <= (lfsr_a ^ lfsr_b) ^ lfsr_noise_seed;
        end
    end

    assign shadow_complement_bus = ~dummy_load_bus;
endmodule
