// HPQC-NEXUS V69.0.0 - Ecualizador de Consumo Electrico Plano (Reposo + Calculo Dual-Rail)
module hpqc_sca_power_equalizer (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        crypto_alu_active,
    input  wire [63:0] alu_switching_delta,
    input  wire [63:0] lfsr_noise_seed,
    output reg  [63:0] dummy_load_bus,
    output wire [63:0] shadow_complement_bus
);
    reg [63:0] lfsr_state;
    wire feedback = lfsr_state[63] ^ lfsr_state[62] ^ lfsr_state[60] ^ lfsr_state[59];

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            lfsr_state     <= 64'h9E3779B97F4A7C15;
            dummy_load_bus <= 64'h5555555555555555;
        end else begin
            lfsr_state <= {lfsr_state[62:0], feedback} ^ (crypto_alu_active ? alu_switching_delta : 64'h0);
            dummy_load_bus <= lfsr_state ^ lfsr_noise_seed;
        end
    end

    // Bus complementario estricto: peso de Hamming constante de 64 bits en cada ciclo
    assign shadow_complement_bus = ~dummy_load_bus;
endmodule
