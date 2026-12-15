    reg signed_auth_latch;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n || global_zeroize) signed_auth_latch <= 1'b0;
        else if (frame_valid && (cmd_opcode == 8'h02)) signed_auth_latch <= 1'b1;
        else if (arx_done) signed_auth_latch <= 1'b0;
    end

    hpqc_voltage_drop_ram_burner u_burner (
        .clk(clk), .rst_n(rst_n), .vdd_critical_drop_n(vdd_critical_drop_n || !por_rails_stable), .vdd_brownout_warning_n(vdd_brownout_warning_n),
        .signed_trigger_valid(signed_auth_latch), .hw_bus_request(alu_busy), .selective_volatile_wipe(selective_wipe), .ram_zeroize_crowbar_n(ram_crowbar_n)
    );
endmodule
