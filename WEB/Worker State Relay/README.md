# Worker State Relay

| Field | Details |
|---|---|
| **Category** | Web |
| **Difficulty** | Medium |
| **Points** | 300 pts |
| **Author** | `@Mua254` |
| **Flag** | `sensei{worker_state_boundary}` |

## Synopsis

Players correlate a synthetic worker timeline and replay four fixed transitions: a producer request publishes a symbolic label, an exceptional end omits the simulated reset, the request boundary is recorded, and a later pre-initialization diagnostic consumes the label on the same worker. The last step releases the expected flag. The service was a Python simulator, not PHP.

## Skills Required

- Reading structured logs and following request/worker identifiers.
- Basic HTTP and JSON interaction.

## Skills Learned

- Why persistent worker state must be reset reliably at request boundaries.
- How a stale request-owned value can be consumed by a later request on the same worker before initialization.
- How to distinguish sibling vulnerabilities rather than flattening them into one exploit.

## Enumeration

Inspect `/api/dashboard`, `/api/state`, and the supplied `dist/worker_evidence.json`. Use the console buttons or submit fixed JSON actions to `/api/step`; `/api/reset` clears the session. The dashboard is synthetic and the allowed identifiers are finite enums.

## Vulnerability Analysis

“PHP2Shell” refers here to two separately tracked PHP-core issues. CVE-2026-109618 concerns an out-of-memory/`longjmp` path that can interrupt request processing while state is invalid and allow later shutdown handling to consume it. CVE-2026-109619 concerns request-owned internal state surviving in worker-global locations after a request boundary, then being consumed by a later request before normal initialization. This challenge models only the latter producer-boundary-consumer ordering. It creates no OOM condition, pointer, freed allocation, memory corruption, or execution path. [1] [2] [3]

The vendor-fixed releases are PHP 8.2.35, 8.3.36, 8.4.27, and 8.5.12. The PHP project identifies upgrading as the complete mitigation. [1] [2] [4]

## Exploitation

The evidence shows request-A on `worker-02` publishing context, followed by an exceptional end and a request boundary. The next relevant event is request-B's startup diagnostic on that same worker, before ordinary initialization. A request on `worker-01` is a deliberate distractor because its worker state is separate.

Replay the evidence through these exact symbolic requests:

```json
{"action":"publish","record_id":"request-A","worker_id":"worker-02"}
{"action":"exceptional_end","record_id":"request-A","worker_id":"worker-02"}
{"action":"release_boundary","request_id":"request-A","worker_id":"worker-02"}
{"action":"consume_preinit","record_id":"request-B","worker_id":"worker-02","consumer":"preinit-diagnostic"}
```

Run `python3 solver/solve.py --url http://...:8081` for a loopback-only HTTP walkthrough.giving a flag sensei{worker_state_boundary}

## Mitigation / Lessons Learned

- **Vulnerability class:** stale request-owned state crossing a persistent-worker request boundary; the sibling CVE also involves OOM/`longjmp` cleanup state.
- **Fix:** upgrade to a patched PHP release. Review exceptional exits and request lifecycle cleanup. Do not treat worker recycling as a complete fix.
- **Simulation limitation:** this is a symbolic state-machine exercise, not a PHP memory-safety reproduction.

## References

- [1] PHP Group, CVE-2026-109618 advisory: https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w
- [2] PHP Group, CVE-2026-109619 advisory: https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp
- [3] Palo Alto Networks Unit 42, “CVE-2026-109618 and CVE-2026-109619”: https://unit42.paloaltonetworks.com/cve-2026-109618-cve-2026-109619/
- [4] PHP, 2026 release archive: https://www.php.net/archive/2026.php

>    @MUA254 | CYBERSENSEI-EH
