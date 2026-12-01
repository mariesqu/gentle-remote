# Session lifecycle
```mermaid
stateDiagram-v2
 [*] --> Idle
 Idle --> Running: Prompt
 Running --> AwaitingApproval: Permission request
 AwaitingApproval --> Running: Resolve once
 Running --> Idle: Complete or abort
 Idle --> Closed: Close
 Running --> Closed: Explicit shutdown
```
Mobile disconnect does not change session lifecycle. Runtime is authoritative.