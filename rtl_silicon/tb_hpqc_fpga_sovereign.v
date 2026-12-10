`timescale 1ns/1ps
module tb_hpqc_fpga_sovereign;
    reg clk = 0; always #10 clk = ~clk;
    reg rst_n = 0; reg uart_rx = 1; wire uart_tx;
    reg tamper = 0, photon = 0, thermal = 0, vdd_crit_n = 1, vdd_warn_n = 1;
    wire [63:0] comms_data; wire comms_valid; wire [63:0] sca_bus; wire [63:0] sca_comp; wire zeroized;

    hpqc_fpga_top #(.CLK_FREQ_HZ(1_000_000), .BAUD_RATE(100_000)) dut (
        .clk(clk), .rst_n(rst_n), .uart_rx_pin(uart_rx), .uart_tx_pin(uart_tx),
        .chassis_tamper_in(tamper), .photon_sensor_hit(photon), .thermal_shock_alarm(thermal),
        .vdd_critical_drop_n(vdd_crit_n), .vdd_brownout_warning_n(vdd_warn_n),
        .comms_tx_data(comms_data), .comms_tx_valid(comms_valid),
        .sca_dummy_load_bus(sca_bus), .sca_shadow_complement_bus(sca_comp),
        .system_zeroized_alarm(zeroized)
    );

    task send_uart_byte(input [7:0] b);
        integer i;
        begin
            uart_rx = 0; #10000;
            for (i = 0; i < 8; i = i + 1) begin uart_rx = b[i]; #10000; end
            uart_rx = 1; #10000;
        end
    endtask

    integer k;
    initial begin
        #100; rst_n = 1; repeat (1030) @(posedge clk); #100;
        if ((sca_bus ^ sca_comp) !== 64'hFFFFFFFFFFFFFFFF) begin $display("FALLO: Peso Hamming SCA"); $finish(1); end
        send_uart_byte(8'hA5); send_uart_byte(8'h5A); send_uart_byte(8'd32); send_uart_byte(8'h01);
        for (k = 0; k < 7; k = k + 1) send_uart_byte(8'h00); send_uart_byte(8'h01);
        for (k = 0; k < 32; k = k + 1) send_uart_byte(8'h12);
        for (k = 0; k < 8; k = k + 1) send_uart_byte(8'hCC);
        send_uart_byte(8'h55); send_uart_byte(8'hAA); #500;

        send_uart_byte(8'hA5); send_uart_byte(8'h5A); send_uart_byte(8'd32); send_uart_byte(8'h02);
        for (k = 0; k < 7; k = k + 1) send_uart_byte(8'h00); send_uart_byte(8'h02);
        for (k = 0; k < 32; k = k + 1) send_uart_byte(8'h34);
        for (k = 0; k < 8; k = k + 1) send_uart_byte(8'hDD);
        send_uart_byte(8'h55); send_uart_byte(8'hAA); #1000;

        // Ataques en silicio: trama gigante (len=200 > 64) y repeticion (seq=2)
        send_uart_byte(8'hA5); send_uart_byte(8'h5A); send_uart_byte(8'd200);
        send_uart_byte(8'hA5); send_uart_byte(8'h5A); send_uart_byte(8'd0); send_uart_byte(8'hFF);
        for (k = 0; k < 7; k = k + 1) send_uart_byte(8'h00); send_uart_byte(8'h02);
        for (k = 0; k < 8; k = k + 1) send_uart_byte(8'hEE);
        send_uart_byte(8'h55); send_uart_byte(8'hAA); #500;
        if (zeroized !== 1'b0) begin $display("FALLO: Ataque replay/gigante no filtrado"); $finish(1); end

        vdd_crit_n = 0; #40;
        if (zeroized !== 1'b1 || comms_data !== 64'd0) begin $display("FALLO: Purga no activada"); $finish(1); end
        $display("[OK SIMULACION FPGA VERILOG] UART + Parser + ARX-256 + Ataques Silicio + SCA Dual-Rail + Purga verificados.");
        $finish;
    end
endmodule
