# Pair runbook

Corporate proxies: relay TLS trusts the operating system certificate store, so a TLS-inspecting proxy (for example Zscaler) whose root is installed in the OS does not break `gentle-remote pair`. Session content stays E2EE v2. Explicit `HTTPS_PROXY` support is a pending follow-up (L24).

Steps: see [crates/host/README.md](../../crates/host/README.md).
