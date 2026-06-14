# Limitations

## Local CreateService Attribution

Local service creation may not emit a clean `RCreateServiceW` client event in
`Microsoft-Windows-RPC` ETW on every Windows build or call path.

When this happens, the tool does not claim exact attribution. It reports nearby
SCMR calls as candidates.

## Remote Service Creation

For remote service creation, the target host normally cannot know the remote
process PID. The target can observe service creation and network/RPC context,
but exact remote process attribution requires telemetry from the source host.

## Recommended Complements

Use this project alongside:

- Security `4688` process creation
- Security `4697` service installation auditing
- Sysmon process, registry, and service events
- EDR telemetry
- API-level instrumentation if you control the endpoint

## Medium-Confidence Attribution

`--allow-nearby-attribution` promotes nearby SCMR clients into the `Caller`
field with `confidence=medium`.

This can be useful in quiet lab runs, but it can misattribute observers such as
service management GUIs that refresh service state around the same time.
