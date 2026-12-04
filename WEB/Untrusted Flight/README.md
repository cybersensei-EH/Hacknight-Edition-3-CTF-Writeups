# Untrusted Flight

| Field | Details |
|---|---|
| **Category** | Web |
| **Difficulty** | Medium |
| **Points** | 200 pts |
| **Author** | `@MUA254` |
| **Flag** | `sensei{flight_boundary_desync}` |

## Synopsis

A fixed symbolic relay console asks players to inspect a manifest, establish an anonymous request trace, identify one retained frame/action pair, and attest to the observed order of the decode boundary and authorization checkpoint. The accepted path returns one static global flag shared by all participants. The challenge is a safe simulator; it is not vulnerable React or Next.js software.

## Skills Required

- Reading JSON evidence and using HTTP/JSON APIs.
- Basic understanding of authentication and request-processing order.

## Skills Learned

- Why a request decoder or deserializer reached before authorization is security-sensitive.
- How to derive a valid state transition from fixed evidence instead of guessing payloads.
- How the real React advisory differs from this bounded abstraction.

## Enumeration

Open `/`, or inspect `GET /api/manifest` and `GET /api/status`. The manifest contains fixed records; `/api/probe`, `/api/dispatch`, `/api/audit`, and `/api/claim` are the only state-changing endpoints. Inputs are small JSON objects whose values must be allowlisted symbols.

## Vulnerability Analysis

React's advisory for CVE-2025-55182 describes unauthenticated RCE in React Server Components arising from unsafe deserialization of HTTP requests to Server Function endpoints. It lists affected `react-server-dom-*` releases 19.0.0, 19.1.0, 19.1.1, and 19.2.0 and patched releases 19.0.1, 19.1.2, and 19.2.1. NVD maps the issue to CWE-502. The separate Next.js advisory tracks downstream App Router impact as CVE-2025-66478; it should not be mistaken for a different upstream deserialization mechanism. [1] [2] [3]

The exercise does not implement those protocols or vulnerabilities. Its teaching model is the visible ordering: an anonymous probe reaches the fixed boundary before an authorization checkpoint. It then allows only one preconfigured symbolic pair and a constant callback outcome. No input is interpreted as code.

## Exploitation

First query the manifest and find the frame/action records whose state is `retained`. Then establish the trace:

```http
POST /api/probe
Content-Type: application/json

{"entry":"function_endpoint","identity":"anonymous"}
```

The manifest's retained records are `FRM-90E2` and `ACT-8D44`:

```http
POST /api/dispatch
Content-Type: application/json

{"frame":"FRM-90E2","action":"ACT-8D44"}
```

After the fixed callback is recorded, the trace establishes that the boundary precedes authorization. Submit that enum and claim:

```http
POST /api/audit
Content-Type: application/json

{"ordering":"boundary_before_authorization"}

POST /api/claim
Content-Type: application/json

{"receipt":"finalize"}
```

The successful claim response contains the same static global flag for every participant; no team identifier is appended. Keep the writeup table's flag redacted until event rules permit publication.

## Full Solver

```sh
python3 solver/solve.py --url http://...:8083
```

The helper uses the simulator's HTTP API only and refuses non-loopback URLs.

## Mitigation / Lessons Learned

- **Vulnerability:** CWE-502, deserialization of untrusted data (for the upstream CVE).
- **Fix:** Upgrade React Server Components packages to a patched version and follow the framework vendor's downstream guidance. Treat authentication and authorization as necessary but do not rely on them to make unsafe decoding safe.
- **Simulation limitation:** the state machine is pedagogical, not an exploit or an authentic reproduction.

## References

- [1] React, “Critical Security Vulnerability in React Server Components”: https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components
- [2] NIST NVD, “CVE-2025-55182 Detail”: https://nvd.nist.gov/vuln/detail/CVE-2025-55182
- [3] Next.js, “Security Advisory: CVE-2025-66478”: https://nextjs.org/blog/CVE-2025-66478

>    @MUA254 | CYBERSENSEI-EH
