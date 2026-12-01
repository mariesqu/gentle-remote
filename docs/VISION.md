# Vision and requirements
## Long-term vision (north star)
This is the full product direction, not the first release; see [v1 scope](#v1-scope).

Continue the exact same Gentle Shell terminal session from Android/iOS over cellular. Discover hosts, workspaces and sessions; create/restore sessions, stream responses, steer/abort, review Git changes, monitor subagents, select profiles/models, answer permission requests, use Engram and GenUI, receive background notifications. Support multiple hosts/devices, revocation and self-hosted relay. Browser and headless host are future extensions beyond this vision's first iterations. No general-purpose network access. Terminal and mobile are views of one authoritative Gentle Shell session. Remote access is opt-in and scoped by device/workspace. Release requires security and interoperability evidence.

## v1 scope
Decided 2026-12-01. The first release proves the north star end to end with the smallest secure surface.

In v1:
- One host machine running Gentle Shell CLI sessions, Android only.
- Self-hosted relay with our own token issuer.
- Pairing with local host confirmation, device revocation.
- Session list, subscribe (live transcript), prompt, steer, abort.
- Answering permission requests, gated by device unlock and bound to the exact request.
- Reconnect, resync and a clear host-offline state.
- One capability: a paired device may operate sessions in its allowlisted workspaces.

Gentle Desktop is not planned (ADR-0015).

Deferred to post-v1: iOS, push notifications, multiple hosts, session create/restore, Git review, subagent monitoring, model and profile selection, Engram, GenUI, finer-grained roles, headless host, hosted relay.
