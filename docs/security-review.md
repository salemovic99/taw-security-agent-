# Security review

**Scope:** the code at version `cb03387` (Phases 1 to 5). **Method:** an AI reviewer, separate from the one that wrote the
code but of the same kind, read the code. Each result was then compared with the code again and corrected.

**This is not a penetration test.** Nothing was run, neither for the review nor for the corrections. The regression tests in
`backend/tests/test_phase6_security.py` have not been run either. A person who did not develop the platform should still
test the running system (see [testing.md](testing.md), section 6).

## Results

| # | Severity | Problem | Correction |
|---|---|---|---|
| 1 | High | Submitted evidence could keep secrets: configuration lines such as `snmp-server community …`, pairs such as `{"name": "password", "value": "…"}`, and JSON inside a text. Some configuration commands were not recognized at all | Strict rules for every submitted text, more patterns, and a [procedure](administrator-guide.md) to remove a secret |
| 2 | Medium | A prepared text could keep the backend busy for a very long time while it searched for secrets | Patterns with limited repetition; integration settings limited to 16 KB |
| 3 | Medium | An administrator with a custom role could add permissions to that role, and so to themselves | Refused: another administrator must do it |
| 4 | Low to medium | Risk score and level were visible with `findings:read` alone, also through sorting and filters | Empty without `risk:read` for that site |
| 5 | Low | Old AI answers stayed readable after losing a permission, and were given to the model again. Confidential documents could reach later readers | Answers store the permissions they need, which are checked for reading and for the history. Permission for documents is checked again before storing |
| 6 | Low | Evaluations could be requested without limit | Once every two minutes for each site; old requests expire |
| 7 | Low | Database errors wrote submitted values to the log | Values are hidden; characters that cannot be stored give a clear error |
| 8 | Low | After a rejected AI answer, words from that answer became part of the next instructions | Only fixed sentences |
| 9 | Low | IPv6 addresses in AI answers were not compared with the sources | Compared now. Whole numbers are still not checked |
| 10 | Low | A task could be verified with evidence of another device | Refused |
| 11 | Low, unconfirmed | Many line breaks in a text might prevent a PDF | Line breaks are removed in tables |
| 12 | Low, development only | A prepared sign-in link could lead to another website | Refused |

In addition, access logs no longer contain search texts and sign-in codes.

AI answers from before correction 5 do not state their permissions, so they are hidden. Ask the question again.

## Still open

| Point | Why |
|---|---|
| Removing secrets works with patterns. An unusual notation can get through | Nobody can list all of them. People must not paste secrets |
| Whole numbers in AI facts are not checked | Too many correct answers would be rejected. People review results |
| The person who submits evidence can resolve the finding with it | A decision for the owner (Q19) |
| All services share one Redis password | A compromised worker could create a session. Separate accounts are possible later |
| Other containers in the internal networks can reach the backend directly and state a false client address | They still need a valid session |
| Docker can show the same client address for everybody, depending on the server. Then all people share one rate limit, and audit records show the wrong address | Check on the pilot server: compare the address in the audit log with your own |

## No problem found in

Sign-in and sessions, request tokens, refusal of the development sign-in in production, permission checks of the endpoints
for each site, approvals by a second person, database queries, CSV formulas, script injection, database rights and triggers,
permission checks in background jobs, and the separation of the container networks.

## Not covered

- behaviour of the running system, TLS and the real Entra ID,
- known vulnerabilities in the libraries and images ([testing.md](testing.md), section 5),
- every page of the frontend in full, and the adapters with synthetic data,
- the code of Phase 6 itself, including these corrections.
