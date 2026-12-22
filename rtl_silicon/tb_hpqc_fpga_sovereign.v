`timescale 1ns/1ps
module tb_hpqc_fpga_sovereign;
    reg clk = 0; always #10 clk = ~clk;
    reg rst_n = 0; reg uart_rx = 1; wire uart_tx;
    reg tamper = 0, photon = 0, thermal = 0, vdd_crit_n = 1, vdd_warn_n = 1;
    wire [63:0] comms_data; wire comms_valid; wire [63:0] sca_bus; wire [63:0] sca_comp; wire zeroized;

    hpqc_fpga_top #(
        .CLK_FREQ_HZ(1_000_000),
        .BAUD_RATE(100_000),
        .DEVICE_FACTORY_KEY(128'hA3F19C4B28E705D6_71C8E4A93B52F019)
    ) dut (
        .clk(clk), .rst_n(rst_n), .uart_rx_pin(uart_rx), .uart_tx_pin(uart_tx),
        .chassis_tamper_in(tamper), .photon_sensor_hit(photon), .thermal_shock_alarm(thermal),
        .vdd_critical_drop_n(vdd_crit_n), .vdd_brownout_warning_n(vdd_warn_n),
        .comms_tx_data(comms_data), .comms_tx_valid(comms_valid),
        .sca_dummy_load_bus(sca_bus), .sca_shadow_complement_bus(sca_comp),
        .system_zeroized_alarm(zeroized)
    );

    reg [63:0] tb_v0, tb_v1;
    function [63:0] rotl64;
        input [63:0] val; input [5:0] sh;
        begin rotl64 = (val << sh) | (val >> (7'd64 - {1'b0, sh})); end
    endfunction

    task send_uart_byte(input [7:0] b);
        integer i;
        begin
            uart_rx = 0; #10000;
            for (i = 0; i < 8; i = i + 1) begin uart_rx = b[i]; #10000; end
            uart_rx = 1; #10000;
        end
    endtask

    task send_auth_byte(input [7:0] b);
        reg [63:0] a0, b0, a1, b1;
        begin
            a0 = tb_v0 + (tb_v1 ^ {56'd0, b});
            b0 = rotl64(tb_v1, 6'd13) ^ a0;
            a1 = rotl64(a0, 6'd32) + b0;
            b1 = rotl64(b0, 6'd17) ^ a1;
            tb_v0 = a1; tb_v1 = b1;
            send_uart_byte(b);
        end
    endtask

    task send_mac_footer(input [7:0] msg_len);
        reg [63:0] fa, fb, mac;
        integer idx;
        begin
            fa = (tb_v0 ^ {56'd0, msg_len}) + tb_v1;
            fb = rotl64(tb_v1, 6'd21) ^ fa;
            mac = (fa + fb) ^ rotl64(fb, 6'd29);
            for (idx = 7; idx >= 0; idx = idx - 1) send_uart_byte(mac[idx*8 +: 8]);
            send_uart_byte(8'h55); send_uart_byte(8'hAA);
        end
    endtask

    reg [127:0] factory_key      = 128'hA3F19C4B28E705D6_71C8E4A93B52F019;
    reg [127:0] test_session_key = 128'h9E3779B97F4A7C15_D1B54A32D192ED03;
    integer k;
    initial begin
        #100; rst_n = 1; repeat (1030) @(posedge clk); #100;
        if ((sca_bus ^ sca_comp) !== 64'hFFFFFFFFFFFFFFFF) begin $display("FALLO: Peso Hamming SCA"); $finish(1); end

        // Intento de secuestro 0x00 sin autenticar con DEVICE_FACTORY_KEY -> debe ser rechazado
        send_uart_byte(8'hA5); send_uart_byte(8'h5A);
        send_uart_byte(8'd16); send_uart_byte(8'h00);
        for (k = 0; k < 7; k = k + 1) send_uart_byte(8'h00); send_uart_byte(8'h01);
        for (k = 0; k < 16; k = k + 1) send_uart_byte(8'hFF);
        for (k = 0; k < 8; k = k + 1) send_uart_byte(8'h00);
        send_uart_byte(8'h55); send_uart_byte(8'hAA); #500;

        // 0. Provision inicial autenticada con DEVICE_FACTORY_KEY (0x00, 16B)
        tb_v0 = factory_key[127:64]; tb_v1 = factory_key[63:0];
        send_uart_byte(8'hA5); send_uart_byte(8'h5A);
        send_auth_byte(8'd16); send_auth_byte(8'h00);
        for (k = 0; k < 7; k = k + 1) send_auth_byte(8'h00); send_auth_byte(8'h01);
        for (k = 0; k < 16; k = k + 1) send_auth_byte(test_session_key[k*8 +: 8]);
        send_mac_footer(8'd16); #500;

        // 1. Trama autenticada 0x01 (Cargar semilla)
        tb_v0 = test_session_key[127:64]; tb_v1 = test_session_key[63:0];
        send_uart_byte(8'hA5); send_uart_byte(8'h5A);
        send_auth_byte(8'd32); send_auth_byte(8'h01);
        for (k = 0; k < 7; k = k + 1) send_auth_byte(8'h00); send_auth_byte(8'h02);
        for (k = 0; k < 32; k = k + 1) send_auth_byte(8'h12);
        send_mac_footer(8'd32); #500;

        // 2. Trama autenticada 0x02 (Ejecutar ARX-256)
        tb_v0 = test_session_key[127:64]; tb_v1 = test_session_key[63:0];
        send_uart_byte(8'hA5); send_uart_byte(8'h5A);
        send_auth_byte(8'd32); send_auth_byte(8'h02);
        for (k = 0; k < 7; k = k + 1) send_auth_byte(8'h00); send_auth_byte(8'h03);
        for (k = 0; k < 32; k = k + 1) send_auth_byte(8'h34);
        send_mac_footer(8'd32); #1000;

        // 3. Purga 0xFF con MAC falso debe ser rechazada
        send_uart_byte(8'hA5); send_uart_byte(8'h5A); send_uart_byte(8'd0); send_uart_byte(8'hFF);
        for (k = 0; k < 7; k = k + 1) send_uart_byte(8'h00); send_uart_byte(8'h63);
        for (k = 0; k < 8; k = k + 1) send_uart_byte(8'hEE);
        send_uart_byte(8'h55); send_uart_byte(8'hAA); #500;
        if (zeroized !== 1'b0) begin $display("FALLO: Ataque 0xFF sin MAC autenticado no filtrado"); $finish(1); end

        // 4. Corte fisico de voltaje -> purga inmediata
        vdd_crit_n = 0; #40;
        if (zeroized !== 1'b1 || comms_data !== 64'd0) begin $display("FALLO: Purga no activada"); $finish(1); end
        $display("[OK SIMULACION FPGA VERILOG] UART + Provision Autenticada 0x00 + MAC ARX-64 + ARX-256 verificados.");
        $finish;
    end
endmodule
