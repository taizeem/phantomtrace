# Architecture

## Data flow

    capture -> parsing -> TCP tracking -> stream reconstruction
                       -> flow analysis
    events -> detection (+ custom rules) -> correlation -> evidence store
    evidence/alerts -> Redis -> FastAPI/WebSockets -> React

## Decisions

1. Modular monolith first. Split processes only for a demonstrated need.
2. Bounded queues between stages. Overload must be measured, not hidden.
3. Only packet capture gets elevated privileges. The API never runs as root.
4. All network data is untrusted input.
5. Dependencies are added in the phase that first uses them.