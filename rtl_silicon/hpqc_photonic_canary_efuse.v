// HPQC-NEXUS V42.0.0 - Canario Fotonico/Termico/Electrico con Quema Destructiva de eFuses
module hpqc_photonic_canary_efuse (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        photon_sensor_hit,
    input  wire        thermal_shock_alarm,
    input  wire        voltage_glitch_alarm,
    output reg         efuse_capacitor_burn_pulse,
    output reg         silicon_cell_destroyed
);
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            efuse_capacitor_burn_pulse <= 1'b0;
            silicon_cell_destroyed     <= 1'b0;
        end else if (photon_sensor_hit || thermal_shock_alarm || voltage_glitch_alarm || silicon_cell_destroyed) begin
            efuse_capacitor_burn_pulse <= 1'b1; // Descarga de condensador para quemar celda de clave maestra
            silicon_cell_destroyed     <= 1'b1; // Irreversible en silicio
        end
    end
endmodule
