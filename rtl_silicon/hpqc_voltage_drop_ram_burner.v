module hpqc_voltage_drop_ram_burner (
    input  wire clk,
    input  wire rst_n,
    input  wire vdd_critical_drop_n,
    input  wire vdd_brownout_warning_n,
    input  wire signed_trigger_valid,
    input  wire hw_bus_request,
    output reg  selective_volatile_wipe,
    output reg  ram_zeroize_crowbar_n
);
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            ram_zeroize_crowbar_n   <= 1'b0;
            selective_volatile_wipe <= 1'b1;
        end else if (!vdd_critical_drop_n || (hw_bus_request && !signed_trigger_valid)) begin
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
