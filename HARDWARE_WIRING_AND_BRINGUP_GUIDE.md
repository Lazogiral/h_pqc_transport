# Biblia de Conexión Física y Primer Arranque (`HPQC-NEXUS V76.0.0`)

**Advertencia de Seguridad Eléctrica:** Todos los bancos de entrada/salida de la FPGA operan estrictamente a **`3.3 V` (`LVCMOS33`)**. Conectar una línea TX de `5.0 V` de un adaptador USB-Serie económico directamente a un pin de entrada de la FPGA destruirá el silicio.

---

## 1. Acondicionamiento de Señal UART (`5.0 V` Adaptador → `3.3 V` FPGA)

Si tu adaptador USB-Serie no tiene selector nativo de `3.3 V`, intercala este divisor resistivo en la línea que va desde el transmisor (`TX`) del adaptador hacia el receptor (`uart_rx_pin`) de la FPGA:

```text
  Adaptador USB-Serie                      Placa FPGA (3.3 V LVCMOS)
  ┌─────────────────┐                      ┌────────────────────────┐
  │       TX (5.0V) ├───[ R1 = 1.8 kΩ ]─┬──┤ uart_rx_pin (Pin 6/A9) │
  │                 │                   │  │                        │
  │                 │            [ R2 = 3.3 kΩ ]                    │
  │                 │                   │  │                        │
  │       RX (3.3V) ├───────────────────┼──┤ uart_tx_pin (Pin 9/D10)│
  │       GND       ├───────────────────┴──┤ GND (Tierra Comun)     │
  └─────────────────┘                      └────────────────────────┘
  Voltaje resultante en uart_rx_pin: 5.0 V × (3.3 kΩ / (1.8 kΩ + 3.3 kΩ)) = 3.23 V (Seguro)
```

---

## 2. Circuito Físico del Botón de Pánico (`SRAM Burner` + Cerrojo de Chasis)

El borrado instantáneo de memoria (`vdd_critical_drop_n`) es **activo en bajo (`0 V` = detonación en 1 ciclo de reloj)**. Conecta un pulsador **Normalmente Cerrado (`NC`)** en serie con el interruptor de tapa del chasis hacia tierra (`GND`): si alguien presiona el botón, abre la tapa o corta el cable, la línea sube a `3.3 V` o cae a `0 V` según la configuración de disparo inmediato sin rebotes eléctricos.

```text
                   +3.3 V (VCCIO FPGA)
                      │
               [ R3 = 10 kΩ ]  (Pull-Up estricto)
                      │
                      ├───────────────► vdd_critical_drop_n (Pin 21 Lattice / Pin B8 Xilinx)
                      │
               ┌──────┴──────┐
         [ C1 = 100 nF ]   [ Pulsador NC + Sensor Tapa Chasis ]
               └──────┬──────┘
                      │
                     GND
```

* **Condensador antirrebote (`C1 = 100 nF` cerámico):** Filtra picos electromagnéticos espurios de nanosegundos sin retrasar el disparo real (`τ = 10 kΩ × 100 nF = 1 ms`, o `R3 = 1 kΩ` para `100 µs`).
* **Desacoplo de alimentación (`C2 = 100 nF` + `C3 = 10 µF`):** Colocar junto a los pines de alimentación de `3.3 V` de la placa para evitar oscilaciones en el reloj principal.

---

## 3. Mapa Unificado de Pines Físicos (Kit Dual)

| Señal Lógica en `hpqc_fpga_top.v` | Dirección | Lattice iCE40 (`.pcf`) | Xilinx Artix-7 (`.xdc`) | Función Física |
| :--- | :--- | :--- | :--- | :--- |
| `clk` | Entrada | Pin `35` | Pin `E3` | Oscilador principal de reloj |
| `rst_n` | Entrada | Pin `10` | Pin `C2` | Reinicio maestro (activo en bajo) |
| `uart_rx_pin` | Entrada | Pin `6` | Pin `A9` | Recepción serie desde PC (`3.23 V` máx.) |
| `uart_tx_pin` | Salida | Pin `9` | Pin `D10` | Transmisión serie hacia PC (`3.3 V`) |
| `chassis_tamper_in` | Entrada | Pin `18` | Pin `D9` | Sensor físico de apertura de carcasa |
| `photon_sensor_hit` | Entrada | Pin `19` | Pin `C9` | Fotodiodo interno contra decapsulado |
| `thermal_shock_alarm` | Entrada | Pin `20` | Pin `B9` | Sensor de choque térmico / congelamiento |
| `vdd_critical_drop_n` | Entrada | Pin `21` | Pin `B8` | Botón de pánico y supervisor de voltaje |
| `vdd_brownout_warning_n` | Entrada | Pin `23` | Pin `A8` | Alerta temprana de caída de tensión |
| `system_zeroized_alarm` | Salida | Pin `11` | Pin `H5` | LED rojo: memoria purgada en silicio |
| `comms_tx_valid` | Salida | Pin `37` | Pin `J5` | LED verde: paquete autenticado saliendo |

---

## 4. Protocolo de Primer Arranque en 4 Pasos

1. **Verificación previa en modo simulado (sin placa conectada):**
   `cargo run --locked --bin nexus_live -- fpga-bridge sim`
2. **Síntesis del archivo binario de configuración de la placa:**
   `./build_fpga_bitstream.sh lattice` *(o `xilinx` según tu placa)*.
3. **Prueba real sobre el puerto USB-Serie físico (con divisor resistivo `1.8 kΩ / 3.3 kΩ` verificado con multímetro):**
   `cargo run --locked --bin nexus_live -- fpga-bridge /dev/ttyUSB0`
4. **Prueba de fuego del botón de pánico:** Presionar el pulsador NC y comprobar que el LED `system_zeroized_alarm` se enciende al instante y cualquier consulta posterior devuelve ceros.

---

## 5. Compatibilidad Multi-Placa (`V76.0.0`: Lattice iCEBreaker, UPduino v3.1, iCE40HX8K y Xilinx Artix-7)
* **Resistencias *Pull-Up* Internas Activadas (`-pullup yes` / `PULLUP true`):** Todas las entradas de sensores (`chassis_tamper_n`, `photon_sensor_n`, `thermal_sensor_n`, `vdd_critical_drop_n`, `vdd_brownout_warning_n`) usan lógica segura activa en bajo con *pull-up* interno, evitando falsas alarmas al encender la placa sin cables externos.
* **Polaridad de LEDs:** En placas **Lattice (`iCEBreaker` / `UPduino` / `HX8K`)** los LEDs son activos en bajo (`led_zeroized_alarm_n`, `led_comms_tx_valid_n`); en **Xilinx Artix-7** son activos en alto (`led_zeroized_alarm`, `led_comms_tx_valid`).
* **Puerto USB en Linux (`iCEBreaker`):** Al conectar la placa aparecen dos interfaces: `/dev/ttyUSB0` (programador SPI para `iceprog hpqc_icebreaker.bin`) y **`/dev/ttyUSB1`** (puerto serie UART para `nexus_live fpga-bridge /dev/ttyUSB1`). Asegúrate de tener permisos con `sudo usermod -aG dialout,plugdev $USER`.

---

## 6. Anexo de Componentes Electrónicos (Filtro de Supervivencia, Corrientes y CDC)

### 6.1 Lista de Materiales (BOM) de Protección Física

| Componente | Valor / Referencia | Función de Protección en el Circuito |
| :--- | :--- | :--- |
| **R1 / R2 (Divisor UART)** | `1.8 kΩ` y `3.3 kΩ` (1/4 W, 1%) | Reduce señales UART de `5.0 V` a `3.23 V` seguro para pines `LVCMOS33`. |
| **C_RC (Filtro Pasa-Bajos)** | `100 pF` cerámico (corte `1.37 MHz`, `t90 = 268 ns`) | Absorbe picos electromagnéticos de alta frecuencia en `uart_rx_pin` sin deformar `115403` baudios. |
| **U1 (Buffer Schmitt Trigger)** | `74LVC1G14` o `74HC14` (a `3.3 V`) | Aporta histéresis limpia (`0 → 1`) evitando disparos múltiples por ruido lento en el cable. |
| **R3 / R4 (Pull-Up Externos)** | `10 kΩ` (1/4 W) hacia `+3.3 V` | Fija estado lógico alto definido en `vdd_critical_drop_n` y `chassis_tamper_n` si se corta un cable. |
| **C1 (Antirrebote Pánico)** | `100 nF` (`0.1 µF`) cerámico | Elimina rebotes mecánicos del pulsador NC sin retrasar la purga de emergencia. |
| **Q1 + R_base (Driver Alarma)** | Transistor `2N2222` / `BC547` + `R_base = 2.2 kΩ` | Aísla LEDs externos o zumbador (*buzzer*); limita corriente de pin FPGA a `~1.2 mA` (`< 8 mA` máx.). |
| **D1 (Diodo Flyback)** | `1N4154` en paralelo a *buzzer* | Absorbe picos inductivos inversos al apagar un zumbador magnético de alarma. |
| **C2 / C3 (Desacoplo Reloj)** | `100 nF` + `10 µF` junto a `VCCIO` | Estabiliza alimentación del oscilador local y minimiza *jitter* de reloj. |

### 6.2 Esquema de Aislamiento para LED Externo o Zumbador de Alarma (`Q1 + R_base`)

```text
  Pin Alarma FPGA (3.3 V) ───[ R_base = 2.2 kΩ ]───► Base Q1 (2N2222 / BC547)
                                                        │ (Colector)
                                                   [ LED + 330 Ω / Buzzer ] ◄── +3.3 V / +5 V
                                                        │ (Emisor)
                                                       GND
```

### 6.3 Sincronización de Dominios de Reloj (`CDC`) y Metaestabilidad
* **Doble registro en serie (`rx_sync_0 → rx_sync_1`):** Implementado en `hpqc_uart_rx_tx.v` para que cualquier transición asíncrona del cable serie se estabilice durante dos ciclos de reloj antes de entrar a la máquina de estados, eliminando estados metaestables.

---

## 7. Control de Picos de Encendido (`POR`) y Enlace Completo de Comandos (`V76.0.0`)
* **Estabilizador de Arranque (`por_rails_stable` = `1,024` ciclos):** Evita que el pico inicial de carga de los condensadores de desacoplo al conectar el cable USB dispare los sensores destructivos antes de estabilizarse los `3.3 V`.
* **Comandos de Enlace Verificados:** `fpga-bridge` (sesión completa `0x01` + `0x02` con lectura de 32 bytes), `fpga-purge` (orden `0xFF` de borrado inmediato) y `uart-attack-sim` (campaña de 4 ataques por cable serie).

---

## 7. Control de Picos de Encendido (`POR`) y Enlace Completo de Comandos (`V76.0.0`)
* **Estabilizador de Arranque (`por_rails_stable` = `1,024` ciclos):** Evita que el pico inicial de carga de los condensadores de desacoplo al conectar el cable USB dispare los sensores destructivos antes de estabilizarse los `3.3 V`.
* **Comandos de Enlace Verificados:** `fpga-bridge` (sesión completa `0x01` + `0x02` con lectura de 32 bytes), `fpga-purge` (orden `0xFF` de borrado inmediato) y `uart-attack-sim` (campaña de 4 ataques por cable serie).
