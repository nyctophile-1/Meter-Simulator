# Dashboard command metrics

Exchanges/sec counts requests handled by the brain, including associations and response-block requests. RF endpoint-13 custom requests now participate in the same per-NIC and fleet counters. A custom request producing many packets contributes one exchange.

Successful commands/sec counts one completed DLMS command session after the requested GET, SET or ACTION succeeds and MAYA sends the final release response. Multiple operations and response blocks in an association contribute at most one completed command. The latest operation must have completed successfully; a failed operation can be retried before release. Association/HLS exchanges and the preliminary invocation-counter read do not qualify. Missing release, an unfinished block transfer, an error result or an unsent release response contributes zero. Repeated send notifications and repeated releases do not count again. A new association or a TCP disconnect clears pending completion.

For TCP, completion follows a successful response write/flush. For MQTT, every release-response fragment must publish successfully first; QoS 0 confirms a local send only. RF custom commands have no external DLMS release handshake and continue to count once after all custom response packets publish successfully. Exchanges/sec and its sampling remain unchanged.

This is a MAYA-side completion metric, not an HES command-status or persistence check. It does not prove that HES received the release response, validated the data or saved it. Separate completed sessions from a retried HES workflow cannot be deduplicated without HES command identity.

Command and exchange rates use counter differences over the trailing 60-second history (available elapsed time during startup). Lifetime totals do not become a startup burst. Push rates retain their latest-sample interval. Counters reset on process restart.
