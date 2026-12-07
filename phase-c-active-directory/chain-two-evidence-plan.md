# Phase C chain two investigation plan

**Planned.** Active Directory Certificate Services (AD CS) remains the focus of the second
chain. Add a blind, synthetic telemetry replay to test whether a defender can reconstruct
certificate activity when requests overlap, one attempt fails, and the alert arrives after
the underlying events. The classic chain supplies the first live baseline. Finalize the
second chain's live criteria after M2 closes and the CA audit fields are verified.

## Timing and exercise parameters

Sysdig reported a 31-second gap between a failed login and a corrective action in its
JADEPUFFER investigation. NebuSec reported a fastest 27-second time to code execution in
its ARTEX experiment. Both observations motivate testing sub-minute timelines. The values
below are proposed exercise inputs and scoring tolerances. [Sysdig research](https://www.sysdig.com/blog/jadepuffer-agentic-ransomware-for-automated-database-extortion) · [NebuSec research](https://github.com/NebuSec/ArtexPot)

| Parameter | Proposed exercise setting |
|---|---|
| Observation window | Five minutes from the first event, with the decisive activity clustered inside 90 seconds |
| Activity burst | Three to five synthetic records within a 10-second window across two interleaved activity streams |
| Retry | One failed request followed by a related successful request 15 to 35 seconds later, with a distinct request ID |
| Decoy signal | One passive artifact response in the opening 30 seconds, plus a separate benign decoy visit |
| Collection variance | One late record delayed 10 to 20 seconds and one duplicate delivery, preserving original event times |
| Benign control | Routine certificate issuance and unrelated authentication in the same window |
| Timeline scoring | Critical events within five seconds of ground truth where clock quality supports it, with ordering within each activity stream and concurrent activity identified as such |

Use fixed event fixtures with synthetic accounts and artifacts. Change the schedule and
identifiers in a held-out fixture. Replay records into an exercise dataset or analyze the
export offline. The fixture contains event data only and sends no traffic to the range.

## Breadcrumbs to preserve

| Source | What to preserve | What it supports |
|---|---|---|
| Passive HTTP decoy | Sensor and request IDs, UTC event time, observed source, path, status and artifact ID or hash | Distinguish discovery, artifact responses and unrelated visits |
| CA Security log and CA request record | Events 4886 (request received), 4887 (issued) and 4888 (denied). Preserve CA identity, request ID, requester, template, and serial or thumbprint wherever the source provides them | Pair each request with its disposition on the same CA. Relate separate requests using corroborating fields and timing |
| DC Security log | Event 4768, including account, client address, result and certificate fields where populated | Corroborate certificate-backed Kerberos authentication using certificate identifiers when available |
| Endpoint and Wazuh | Relevant Security or Sysmon records, event provider, host or agent ID, channel and record ID. Keep source event time, Wazuh arrival time and alert rule or record ID separately | Trace an alert back to its sources and measure which records were available when |

Verify field availability against actual CA and DC records before relying on these joins
in a live run. Use host, channel and event record identifiers for deduplication where
available. Keep missing fields explicit. Only use cert identifiers when the values are
comparable across sources. Treat shared IPs and timing as leads that need corroboration.
Network sensor evidence is optional and depends on measured visibility into the internal
switch. [Microsoft audit policy event reference](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration) · [Microsoft event 4768 reference](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4768)

## Blind scoring and deliverables

1. Seal the expected event timeline, stream assignments, benign controls and scoring
   rubric before the replay. Give the analyst the evidence export and initial SIEM lead.
2. Save the analyst's queries and timeline before revealing ground truth. Score whether
   the analyst paired the correct requests and dispositions, identified the retry and
   overlapping activity, linked issuance to authentication where supported, and excluded
   the benign controls. Record misses and false joins with the evidence behind them.
3. Record first observable event, first indexed event, first alert and first analyst
   finding on their respective clocks. Report event-to-ingest and event-to-alert delays
   only when timestamp provenance and clock offsets support the calculation.
4. Keep the fixture, expected timeline, analyst findings and alert export traceable by
   run ID. Label replay results synthetic and use live, rule-bound evidence for detection
   coverage claims. The [Phase D honeynet plan](../phase-d-honeynet/README.md) owns the
   passive decoy deployment.

[Back to the documentation index](../docs/README.md)
