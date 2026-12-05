# Plano de Silencio Electromagnético Físico (`HPQC-NEXUS V36.0.0` — NATO SDIP-27 Nivel A)

El software criptográfico protege los datos en RAM y en tránsito, pero **el hardware físico debe silenciarse electromagnéticamente** para impedir captura por sensores de campo cercano, antenas direccionales o análisis de la red eléctrica:

1. **Jaula de Faraday Aterrizada (`< 1 Ω` a tierra física):**
   * Gabinete continuo de aluminio anodizado o acero galvanizado con juntas de malla conductiva (*EMI gaskets*) en todas las tapas y bahías, conectado mediante trenza de cobre de baja impedancia a jabalina de tierra dedicada.
2. **Filtros EMI/RFI de Línea Eléctrica y Batería Aislada:**
   * Filtro pasa-bajos de doble etapa en la entrada AC/DC (atenuación `> 80 dB` entre `10 kHz` y `1 GHz`) o alimentación autónoma por batería interna dentro de la jaula Faraday para eliminar cualquier modulación de consumo en el cable de luz.
3. **Teclado Óptico Aislado + Generador de Ruido en Bus:**
   * Teclado con interruptores ópticos sin microcontrolador complejo ni memoria interna, conectado mediante fibra óptica o cable doblemente apantallado conectado a la tierra de la jaula.
4. **Enlace de Video Blindado / Óptico + Filtro de Polarización:**
   * Conversión HDMI/DisplayPort a fibra óptica dentro de la jaula Faraday o cable STP doblemente envuelto en cinta de cobre aterrizada, acompañado de filtro de polarización físico en el monitor para impedir reconstrucción óptica a distancia.
