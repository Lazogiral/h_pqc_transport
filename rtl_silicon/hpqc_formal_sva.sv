// HPQC-NEXUS V114.0.0 - Verificacion Formal Directa sobre Compuertas Verilog (Yosys SAT / SymbiYosys)
module hpqc_formal_sva (
    input wire clk, input wire rst_n, input wire uart_rx_pin,
    input wire chassis_tamper_in, input wire photon_sensor_hit, input wire thermal_shock_alarm,
    input wire vdd_critical_drop_n, input wire vdd_brownout_warning_n
);
    wire uart_tx_pin; wire [63:0] comms_tx_data; wire comms_tx_valid;
    wire [63:0] sca_dummy; wire [63:0] sca_comp; wire zeroized;

    hpqc_fpga_top #(
        .CLK_FREQ_HZ(1_000_000),
        .BAUD_RATE(100_000),
        .DEVICE_FACTORY_KEY(128'hA3F19C4B28E705D6_71C8E4A93B52F019)
    ) dut (
        .clk(clk), .rst_n(rst_n), .uart_rx_pin(uart_rx_pin), .uart_tx_pin(uart_tx_pin),
        .chassis_tamper_in(chassis_tamper_in), .photon_sensor_hit(photon_sensor_hit),
        .thermal_shock_alarm(thermal_shock_alarm), .vdd_critical_drop_n(vdd_critical_drop_n),
        .vdd_brownout_warning_n(vdd_brownout_warning_n), .comms_tx_data(comms_tx_data),
        .comms_tx_valid(comms_tx_valid), .sca_dummy_load_bus(sca_dummy),
        .sca_shadow_complement_bus(sca_comp), .system_zeroized_alarm(zeroized)
    );

    reg past_valid = 1'b0;
    always @(posedge clk) past_valid <= 1'b1;

    always @(posedge clk) begin
        if (past_valid && rst_n) begin
            // Invariante 1: Peso de Hamming Dual-Rail estrictamente constante (64 bits activos)
            assert ((sca_dummy ^ sca_comp) == 64'hFFFFFFFFFFFFFFFF);
            // Invariante 2: Bloqueo absoluto de transmision cuando existe alarma de purga
            if (zeroized) begin
                assert (comms_tx_valid == 1'b0);
                assert (comms_tx_data == 64'd0);
            end
            // Invariante 3: Ninguna carga de semilla (0x01) ni ejecucion ARX (0x02) ocurre sin llave provisionada y MAC valido
            if (dut.u_arx.load_seed_en || dut.u_arx.start_exec) begin
                assert (dut.u_parser.key_provisioned == 1'b1);
                assert (dut.u_parser.mac_ok_reg == 1'b1);
            end
        end
    end
endmodule
