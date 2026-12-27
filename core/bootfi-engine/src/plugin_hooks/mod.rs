mod hooks;

#[cfg(test)]
mod tests;

pub use hooks::{
    apply_plugin_packet_filter_udp, evaluate_plugin_policy_hooks, maybe_wrap_plugin_stream,
    request_plugin_strategy_ir, run_plugin_dns_filter, run_plugin_dns_resolve,
    try_emit_plugin_event, PluginDnsPreResult, PluginDnsResolveInput, PluginPolicyHookInput,
    PluginStrategyDecision, PluginStrategyInput, PluginStreamWrapInput,
};
