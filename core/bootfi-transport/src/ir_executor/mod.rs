mod compile;
mod execute;
mod types;

pub use compile::compile_strategy_ir;
pub use execute::{
    execute_strategy_ir_tcp, execute_strategy_ir_udp, mutate_strategy_ir_for_exploration,
    should_trigger_exploration,
};
pub use types::{
    resolve_ir_anchor_offset, should_trigger_ir, IrExecutionContext, IrExecutionMetrics,
    IrExecutionPlan, IrPreconnectPlan, IrWireChunk,
};

#[cfg(test)]
mod tests;
