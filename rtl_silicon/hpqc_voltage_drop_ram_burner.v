// HPQC-NEXUS V61.0.0 - Detector Hardware de Caida de Voltaje (Cold-Boot) y Bus No Solicitado
// Aserta ram_zeroize_crowbar_n = 0 en 1 ciclo de reloj (< 10 ns) ante brownout o acceso no autorizado.
module hpqc_voltage_drop_ram_burner (
    input  wire clk,
    input  wire rst_n,
    input  wire vdd_critical_drop_n,     // 0 cuando VDD < 2900 mV (corte Cold-Boot) o > 3465 mV (glitch)
    input  wire vdd_brownout_warning_n,  // 0 cuando 2900 mV <= VDD < 3135 mV (borrado selectivo)
    input  wire signed_trigger_valid,    // 1 solo cuando el Control Plane SW autorizo la instruccion
    input  wire hw_bus_request,          // 1 cuando el silicio intenta operar
    output reg  selective_volatile_wipe,
    output reg  ram_zeroize_crowbar_n    // 0 = quema fisica instantanea de todas las celdas SRAM
);
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n || !vdd_critical_drop_n || (hw_bus_request && !signed_trigger_valid)) begin
            ram_zeroize_crowbar_n   <= 1'b0;
            selective_volatile_wipe <= 1'b1;
        end else if (!vdd_brownout_warning_n) begin
            ram_zeroize_crowbar_n   <= 1'b1;
            selective_volatile_wipe <= 1'b1;
        end else begin
            ram_zeroize_crowbar_n   <= 1'b1;
            selective_volatile_wipe <= 1'b0;
        end
    end
endmodule
