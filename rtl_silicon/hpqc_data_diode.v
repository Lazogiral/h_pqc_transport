// HPQC-NEXUS V35.0.0 - Diodo de Datos Unidireccional en Hardware RTL (Verilog Sintetizable)
// Garantiza fisicamente que el bus de comunicaciones (COMMS_RX) NUNCA pueda escribir
// en la memoria del procesador de control de vuelo/mando (FLIGHT_CTRL).
module hpqc_data_diode (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        chassis_tamper_in,
    input  wire        flight_to_comms_valid,
    input  wire [63:0] flight_to_comms_data,
    input  wire        comms_reverse_write_attempt,
    output reg         comms_tx_valid,
    output reg  [63:0] comms_tx_data,
    output reg         reverse_attack_alarm,
    output reg         electrical_zeroize_pulse
);
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            comms_tx_valid           <= 1'b0;
            comms_tx_data            <= 64'd0;
            reverse_attack_alarm     <= 1'b0;
            electrical_zeroize_pulse <= 1'b1; // Pulso de borrado activo en reset
        end else if (chassis_tamper_in) begin
            comms_tx_valid           <= 1'b0;
            comms_tx_data            <= 64'd0;
            reverse_attack_alarm     <= 1'b1;
            electrical_zeroize_pulse <= 1'b1; // Borrado electrico inmediato ante apertura de chasis
        end else begin
            electrical_zeroize_pulse <= 1'b0;
            if (comms_reverse_write_attempt) begin
                reverse_attack_alarm <= 1'b1; // Bloqueo fisico absoluto: no existe ruta de escritura inversa
            end
            if (flight_to_comms_valid) begin
                comms_tx_valid <= 1'b1;
                comms_tx_data  <= flight_to_comms_data;
            end else begin
                comms_tx_valid <= 1'b0;
                comms_tx_data  <= 64'd0;
            end
        end
    end
endmodule
