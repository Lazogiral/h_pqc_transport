//! Puente Hardware-in-the-Loop (HIL) para Osciloscopio y ChipWhisperer (V26.0.0)
//! 100% libre de unsafe (#![deny(unsafe_code)]): delega el pulso GPIO físico al HAL de placa.

use core::sync::atomic::{compiler_fence, Ordering};

pub trait OscilloscopeTriggerPin {
    fn set_trigger_high(&mut self);
    fn set_trigger_low(&mut self);
}

/// Adaptador seguro basado en callbacks HAL del microcontrolador (STM32 / RISC-V)
pub struct HalCallbackTrigger {
    on_high: fn(),
    on_low: fn(),
}

impl HalCallbackTrigger {
    pub const fn new(on_high: fn(), on_low: fn()) -> Self {
        Self { on_high, on_low }
    }
}

impl OscilloscopeTriggerPin for HalCallbackTrigger {
    fn set_trigger_high(&mut self) {
        compiler_fence(Ordering::SeqCst);
        (self.on_high)();
        compiler_fence(Ordering::SeqCst);
    }

    fn set_trigger_low(&mut self) {
        compiler_fence(Ordering::SeqCst);
        (self.on_low)();
        compiler_fence(Ordering::SeqCst);
    }
}

pub fn measure_with_hardware_trigger<T, P, F>(trigger: &mut P, critical_op: F) -> T
where
    P: OscilloscopeTriggerPin,
    F: FnOnce() -> T,
{
    trigger.set_trigger_high();
    let result = critical_op();
    trigger.set_trigger_low();
    result
}
