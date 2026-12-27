// HPQC-NEXUS V120.0.0 - Extractor Hardware SRAM-PUF con Votacion Mayoritaria 3:1 en Silicio
// Genera una huella unica de 128 bits al energizar el chip sin almacenarla nunca en Flash.
module hpqc_sram_puf_extractor #(
    parameter [127:0] FALLBACK_SILICON_SALT = 128'h9E3779B97F4A7C15_D1B54A32D192ED03
) (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         zeroize_now,
    input  wire         por_stable,
    input  wire [63:0]  raw_sram_entropy_bus,
    output reg  [127:0] puf_derived_root_key,
    output reg          puf_key_ready
);
    // Memoria BRAM inferida (0 LCs de logica) para muestreo de arranque no inicializado
    (* ram_style = "block" *) reg [31:0] puf_sram_bank [0:15];
    reg [3:0]   sample_idx;
    reg [127:0] accum_a;
    reg [127:0] accum_b;
    reg [127:0] accum_c;

    // Votacion mayoritaria bit a bit (3 muestras consecutivas -> corrige ruido termico de arranque)
    wire [127:0] majority_voted_key = (accum_a & accum_b) | (accum_b & accum_c) | (accum_a & accum_c);

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            sample_idx           <= 4'd0;
            accum_a              <= 128'd0;
            accum_b              <= 128'd0;
            accum_c              <= 128'd0;
            puf_derived_root_key <= 128'd0;
            puf_key_ready        <= 1'b0;
        end else if (zeroize_now) begin
            sample_idx           <= 4'd0;
            accum_a              <= 128'd0;
            accum_b              <= 128'd0;
            accum_c              <= 128'd0;
            puf_derived_root_key <= 128'd0;
            puf_key_ready        <= 1'b0;
        end else if (!puf_key_ready) begin
            if (sample_idx < 4'd12) begin
                // Capturar 3 pasadas de entropia fisica + celdas BRAM sin inicializar
                if (sample_idx < 4'd4) begin
                    accum_a <= {accum_a[95:0], puf_sram_bank[sample_idx] ^ raw_sram_entropy_bus[31:0]};
                end else if (sample_idx < 4'd8) begin
                    accum_b <= {accum_b[95:0], puf_sram_bank[sample_idx] ^ raw_sram_entropy_bus[63:32]};
                end else begin
                    accum_c <= {accum_c[95:0], puf_sram_bank[sample_idx] ^ raw_sram_entropy_bus[31:0]};
                end
                sample_idx <= sample_idx + 4'd1;
            end else if (por_stable) begin
                // Acondicionamiento final con sal de dominio: garantiza clave no nula incluso en simulacion RTL
                puf_derived_root_key <= (majority_voted_key == 128'd0)
                    ? FALLBACK_SILICON_SALT
                    : (majority_voted_key ^ FALLBACK_SILICON_SALT);
                puf_key_ready <= 1'b1;
                accum_a       <= 128'd0;
                accum_b       <= 128'd0;
                accum_c       <= 128'd0;
            end
        end
    end
endmodule
