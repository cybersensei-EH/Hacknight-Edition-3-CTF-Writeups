# Unattached Claim

| Field | Details |
|---|---|
| **Category** | `Web` |
| **Difficulty** | `Hard` |
| **Points** | `400 pts` |
| **Author** | `@Mua254` | |
| **Flag** | `sensei{REDACTED}` |

## Synopsis

The player is signed in as a Pine claims analyst and receives a partner handoff from Ember. The handoff is legitimately visible as metadata and exposes a restricted report reference. The report endpoint authorizes the workspace in the parent path but does not ensure that the report belongs to that workspace. The intended solve keeps the player's Pine workspace ID and substitutes only the report ID from the Ember handoff, revealing the shared global flag.

## Skills Required

- Reading JSON API requests and responses in a browser or HTTP client.
- Tracking object IDs across profile, workspace, inbox, receipt, and report endpoints.
- Understanding object-level authorization and nested resource relationships.

## Skills Learned

- Authentication does not prove that a user is authorized for every referenced object.
- A permission check on a parent does not automatically authorize an unrelated child object.
- UUID-like or opaque identifiers do not fix missing ownership checks.
- A cross-tenant IDOR can be demonstrated by keeping the authorized parent and swapping only the child reference.

## Environment Setup

For a local test instance, 
```bash
HOST_PORT=8080 docker compose up -d --build
```

Target: `http://127.0.0.1:8080`. The loopback-only solver runs with:

```bash
python3 solver/solve.py --host 127.0.0.1 --port 8080
```

**Tools used:** browser developer tools, `curl` or Python `urllib`, and Docker Compose for local startup.

## Enumeration

### Initial reconnaissance

The web page is a fixed signed-in claims portal. The interface exposes controls for account, workspace, inbox, receipt metadata, and report lookup. The relevant API routes are:

```text
GET /api/me
GET /api/workspaces/<workspace_id>/summary
GET /api/inbox
GET /api/receipts/<receipt_id>
GET /api/workspaces/<workspace_id>/reports/<report_id>
```

No login bypass is required. The challenge is about what the authenticated user is allowed to access by object ID.

### Following the references

`GET /api/me` identifies Jun Vale and Pine workspace `ws_pine_7a4c`. The Pine workspace summary lists the user's own report. The inbox contains a partner handoff for case `CLM-8841`. Opening its receipt returns an `attachment_ref` with workspace `ws_ember_32cd` and report `rpt_ember_claim_91e7`. The receipt says metadata-only; it does not grant access to Ember's workspace or report body.

## Vulnerability Analysis

### Finding the bug

The affected handler is `get_report()` in `src/app.py`, serving `/api/workspaces/<workspace_id>/reports/<report_id>`. It checks that the requested workspace is the current user's Pine workspace. It then retrieves the report globally by the supplied report ID. The code does not verify that `report["workspace_id"]` matches the authorized `workspace_id` before returning the child.

**Root cause:** Object-level authorization is applied to the parent workspace but not to the referenced report. This is an IDOR, also described as Broken Object Level Authorization (BOLA), and is commonly associated with CWE-639.

## Exploitation

### Step 1 — Establish the authorized parent

Read the profile and note the workspace ID. Opening the summary confirms that the user is a member of Pine workspace `ws_pine_7a4c`.

### Step 2 — Find a foreign child reference through an authorized workflow

Load the inbox and inspect the partner handoff receipt. The receipt metadata reveals `rpt_ember_claim_91e7`. The ID is opaque, but the important point is that knowing or guessing an ID is separate from being authorized to read the object.

### Step 3 — Compare the parent and child checks

The API maintains a short-lived browser session, so preserve the cookie while following the required portal workflow. These requests reproduce the prerequisite context and then compare a foreign parent with the authorized Pine parent:

```bash
BASE=http://127.0.0.1:8080
JAR=$(mktemp)
trap 'rm -f "$JAR"' EXIT
curl -sS -c "$JAR" -b "$JAR" "$BASE/api/me"
curl -sS -c "$JAR" -b "$JAR" "$BASE/api/workspaces/ws_pine_7a4c/summary"
curl -sS -c "$JAR" -b "$JAR" "$BASE/api/inbox"
curl -sS -c "$JAR" -b "$JAR" "$BASE/api/receipts/rcpt_handoff_81b2"
curl -i -sS -c "$JAR" -b "$JAR" \
  "$BASE/api/workspaces/ws_ember_32cd/reports/rpt_ember_claim_91e7"
curl -i -sS -c "$JAR" -b "$JAR" \
  "$BASE/api/workspaces/ws_pine_7a4c/reports/rpt_ember_claim_91e7"
```

The first report request returns `404` because the user does not belong to Ember's workspace. The second keeps Pine as the parent and changes only the child report ID; it returns the Ember report. The response shows `requested_workspace_id` as Pine while the report's own `workspace_id` is Ember. That mismatch proves that authorization was checked on the parent without verifying the child-parent relationship.

For the vulnerable response's shortened shape, the important evidence is `requested_workspace_id: "ws_pine_7a4c"` alongside `report.workspace_id: "ws_ember_32cd"`; the complete JSON also includes the runtime flag and an authorization trace.

### Getting the flag

The restricted report response contains the runtime shared global flag. The complete solver performs the profile, workspace, inbox, and receipt requests first, then sends the mismatched nested report request. It verifies that the response report belongs to a different workspace before printing the flag.

Example output with local test configuration:

```text
[+] Signed in: Jun Vale (tn_pine_4a)
[+] Own workspace: ws_pine_7a4c
[+] Authorized metadata reveals partner report rpt_ember_claim_91e7 in ws_ember_32cd
[+] Server accepted requested workspace ws_pine_7a4c but returned report owned by ws_ember_32cd
[+] Flag: sensei{nested_claim_ownership}
```

The same static global flag is used in local and event deployments; no team ID or flag override is supplied. The supplied `solver/solve.py` defaults to loopback and rejects external hosts.

## Mitigation / Lessons Learned

**Vulnerability:** CWE-639 — Authorization Bypass Through User-Controlled Key; API1:2023 Broken Object Level Authorization. Scope the child lookup to objects belonging to the authorized workspace, for example `reports_for(current_user, workspace_id).get(report_id)`, or explicitly check the child object's tenant/workspace before returning it. Enforce the policy for every read and write operation. Complex identifiers can reduce guessing but must not replace authorization checks.

## References

- [OWASP Cheat Sheet — Insecure Direct Object Reference Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html) — IDOR ingredients, object-level authorization, and scoped lookups.
- [OWASP API Security — API1:2023 Broken Object Level Authorization](https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/) — per-object access checks for API operations.
- [PortSwigger Web Security Academy — Insecure direct object references](https://portswigger.net/web-security/access-control/idor) — direct references and horizontal privilege escalation.
- [CWE-639 — Authorization Bypass Through User-Controlled Key](https://cwe.mitre.org/data/definitions/639.html) — weakness classification.

> “A valid parent does not make every child yours.”
>
> @MUA254 | CYBERSENSEI-EH
