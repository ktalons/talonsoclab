# Phase D honeynet and threat intelligence

**Planned.** T-Pot remains the honeynet platform. Add a passive HTTP decoy alongside it to
capture how quickly a visitor goes from discovery to artifact access and whether it retries
after a failure. Wazuh holds the investigation timeline. OpenCTI receives selected, reviewed
observables with provenance, with the existing enrichment plan available to CASA.

## ArtexPot research reference

NebuSec's ArtexPot uses decoy artifacts that can execute code in a visitor's environment.
NebuSec reported a fastest result of 27 seconds to its execution outcome in its ARTEX
experiment. That measures the research setup and outcome, separate from the time to fetch
a decoy artifact in this lab. [ArtexPot research repository](https://github.com/NebuSec/ArtexPot)

The lab design uses static text or JSON served by a passive HTTP decoy. Example decoys are
an operations inventory and a backup manifest, each with a unique inert marker. Requests
return fixed responses and produce local logs. The decoy has no executable artifacts,
usable secrets, client-side scripts, callbacks or command channel.

## Evidence and boundaries

| Evidence | What to keep |
|---|---|
| Request | UTC timestamp, sensor ID, local request ID, observed source address, method, path, and response code |
| Artifact access | Artifact ID or inert marker, response bytes sent and artifact SHA-256 from the inventory |
| Timing | First request, first artifact response, failed request and retry timestamps |
| Collection | Wazuh ingest timestamp, source record reference and any drop or clock-skew indication |

- Place the sensor on the isolated honeynet segment. Use a mediated log export to Wazuh
  with egress restricted to the collector path and no route to the home LAN or AD range.
- Keep raw request evidence access-controlled and bounded. Export only reviewed observables
  to OpenCTI with source, first and last seen, and confidence. Keep exercise identifiers and
  synthetic observables out of external enrichment and sharing.
- Treat a logged response as evidence of a request and bytes sent. Process execution, intent
  and AI attribution require independent evidence.

## Acceptance before deployment

1. In isolation, make benign requests for both inert artifacts and for a missing path.
   Verify that Wazuh can reconstruct the sequence and identify the artifacts by ID and hash.
2. Confirm the collector is reachable through the intended path and verify the honeynet
   cannot reach the home LAN, AD range or arbitrary external destinations over IPv4 or IPv6.
3. Check that repeat requests remain distinguishable from duplicate delivery, the Wazuh
   feed excludes raw request bodies and credentials, and OpenCTI excludes exercise observables.

Phase C can use the same fields in its [chain two evidence replay](../phase-c-active-directory/chain-two-evidence-plan.md)
before any honeynet deployment.

[Back to the documentation index](../docs/README.md)
