# Draft: Extend native runner with migration replay and measurement

Build on open #11 native Rust runner; do not introduce a second test CLI. Add adapter for pinned compiler invocations, separate compile and guest execution outcomes, enforce timeout and bounded captured output, record process exit status and exact artifact digest. Compare normalized expected diagnostics and deterministic output. Resource measurements are optional and must record host constraints; absent metrics are not zeros. Negative fixtures: missing executable, zero-step CI, wrong artifact, failed compile, timeout, unsupported profile and unexpected pass. Reuse atto-benchmarks #16 and conformance #1264; do not grant runner new host capabilities.

## Gate
Reconcile existing Atto and legacy work before implementation. Exact-head executed evidence required; no implementation or tests claimed.
