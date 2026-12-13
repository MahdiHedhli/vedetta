# Can process history make a network alert more useful?

**Deferred research · 2026-12-12**

Keep Vedetta focused on passive network visibility and the [current connector priorities](../docs/roadmap.md). If endpoint context becomes worth testing, start with a local, observation-only comparison on synthetic records. This note adds no sensor, kernel hook, enforcement policy or telemetry field.

## What a network sensor can tell us

Suppose a build tool reads a protected configuration file, starts a helper and contacts a service. A scheduled backup can produce a similar sequence. A DNS observation alone cannot tell the operator which process was responsible, whether the destination was expected or whether any sensitive bytes left the machine.

The [native sensor](../docs/sensor-architecture.md) can observe devices and DNS activity. Process ancestry and file access require an observation on the endpoint itself. An optional Linux source could help explain activity on that host. It could never supply process history for every device on the segment. Devices without the source must keep today's coverage.

## What eBPF-Jev measured

Alexey Fateev's [eBPF-Jev design](https://github.com/alesha-pro/llm.asm/blob/b7b1cfe28b4c7f555f1d60673007d7a731feb464/05-ebpf-jev/README.md#L1-L10) in `alesha-pro/llm.asm` uses a 21,280-byte INT8 recurrent model. It carries 32 bytes of hidden state per task across fork and exec. The [kernel benchmark](https://github.com/alesha-pro/llm.asm/blob/b7b1cfe28b4c7f555f1d60673007d7a731feb464/05-ebpf-jev/README.md#L66-L74) reports 5.65 µs median and 12.25 µs p99 for the hook across 10,000 UDP connect calls in a Linux VM. That measures one hook. Total sensor cost, memory per active task and performance on a Raspberry Pi 4 remain open questions.

The [upstream evaluation](https://github.com/alesha-pro/llm.asm/blob/b7b1cfe28b4c7f555f1d60673007d7a731feb464/05-ebpf-jev/ml/out/eval_report.md#L1-L15) covers 3,840 synthetic workflows from 24 held-out families. Here is the difference between the model's decision and the final policy at the published operating point.

| Decision on the same synthetic set | Recall | False denials per 1,000 benign workflows |
| --- | ---: | ---: |
| Small tree ensemble alone | 50% | 0 |
| Stateless neural model alone | 50% | 0 |
| Recurrent model alone | 75% | 0 |
| Recurrent model plus mandatory blocking rule | 100% | 500 |

The rule denies every unapproved connection after a protected file open. Adding it caught the remaining positives and denied half of the benign workflows. The [separate application-specific result](https://github.com/alesha-pro/llm.asm/blob/b7b1cfe28b4c7f555f1d60673007d7a731feb464/05-ebpf-jev/README.md#L62-L64) used 1,536 workflows after alignment. Keep those results separate. Neither dataset estimates a home network's false-alert rate. Vedetta has not reproduced these measurements.

## A comparison worth running later

**Question.** At the same false-alert budget, does retaining process history explain more previously ambiguous events than a simple local rule?

1. Construct [synthetic fixtures](../docs/data-sanitization.md) for approved backups, software updates, builds and unexpected outbound activity. Include indistinguishable pairs, missing events and child processes. Hold out entire workflow families. Assign labels independently of the detector.
2. Replay identical inputs offline. Compare the existing network evidence alone, a short rule using endpoint events, a stateless score and a recurrent score. Evaluate the extra sensor data separately from the benefit of remembering history. Count would-be alerts only. Never deny a connection in this study.
3. Report additional true findings, false alerts per 1,000 benign workflows, duplicates, abstentions and the explanation shown to the operator. Break results down by family. Check whether an operator can distinguish an approved backup from an unexpected connection without seeing filenames or command lines.
4. If offline results justify a separate proposal, measure CPU, memory, event loss and p95/p99 latency against a no-observer baseline on modest Linux hardware. Verify that missing or stale endpoint evidence leaves normal discovery and DNS findings unchanged.

## Privacy and decision criteria

Keep raw paths, process trees, command lines, credentials, destinations and stable host identifiers out of the research output. Use a short-lived local correlation key, coarse time window, reason category, confidence and evidence age. Keep these observations out of community exports under the [existing privacy boundary](../PRIVACY.md). A time match alone cannot establish process attribution or prove data loss.

Prefer the simpler rule if it explains the same cases at the chosen false-alert budget. Revisit a separate opt-in Linux source only if it adds explainable findings on held-out families within the [project's resource and privacy constraints](../.specify/memory/constitution.md). Any implementation would need its own specification and review. Core and the native network sensor retain their existing permissions.
