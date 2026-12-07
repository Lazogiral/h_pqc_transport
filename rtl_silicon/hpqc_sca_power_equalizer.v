// HPQC-NEXUS V42.0.0 - Equalizador Activo de Potencia en Silicio (Anti-DPA / EMA)
// Genera carga de conmutacion complementaria cuando la ALU criptografica esta inactiva,
// manteniendo un perfil de corriente plano visto desde los capacitores de desacoplo y Jaula de Faraday.
module hpqc_sca_power_equalizer (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        crypto_alu_active,
    input  wire [63:0] lfsr_noise_seed,
    output reg  [63:0] dummy_load_bus
);
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            dummy_load_bus <= 64'h55555555AAAAAAAA;
        end else if (!crypto_alu_active) begin
            // Carga fantasma de 32 bits activos por ciclo cuando la ALU descansa
            dummy_load_bus <= {dummy_load_bus[62:0], dummy_load_bus[63] ^ dummy_load_bus[61]} ^ 64'hFFFFFFFFFFFFFFFF;
        end else begin
            // Durante cifrado activo, alternar ruido ortogonal acotado
            dummy_load_bus <= dummy_load_bus ^ lfsr_noise_seed;
        end
    end
endmodule
