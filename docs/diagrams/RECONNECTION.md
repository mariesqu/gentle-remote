# Reconnection
```mermaid
flowchart TD
 A[Disconnected] --> B[Backoff with jitter]
 B --> C[Authenticate and negotiate]
 C -->|Failure| B
 C -->|Success| D[Subscribe with epoch and revision]
 D --> E{Replay available?}
 E -->|Yes| F[Replay missing deltas]
 E -->|No| G[Fresh snapshot]
 F --> H[Live updates]
 G --> H
```
Revoked devices fail closed. Do not automatically replay non-idempotent commands.