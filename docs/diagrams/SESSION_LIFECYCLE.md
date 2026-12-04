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
 Idle --> Ended: Terminal closed
 Running --> Ended: Terminal closed
 AwaitingApproval --> Ended: Terminal closed
```
Mobile disconnect does not change session lifecycle. The Gentle Shell session is authoritative. Closing the terminal ends it (Ended); only the persisted Pi session file survives.