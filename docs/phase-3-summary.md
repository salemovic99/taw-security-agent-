# Phase 3 summary

## Test results

**None.** Nothing was built or run where the code was written. The first build covers Phases 1, 2 and 3 together.

## Completed

- **Policies:** four kinds of checks (compliance report, asset detail, device configuration, minimum software version),
  limited to asset types and zones. Versions need the approval of a second person.
- **Evaluations:** automatic every two minutes, or on request. Results are pass, fail, unknown or not applicable.
- **Vulnerabilities:** advisories are compared with installed software and firmware. People confirm or reject matches.
- **Findings:** one finding for each problem and asset, with evidence, history, comments, owner, due date and export.
- **Risk:** a fixed formula with version 1 of the weights, provisional results, analyst reviews.
- **Risk exceptions:** request, approval by another person, automatic end.
- **Remediation:** tasks with assignment and verification. They move their finding along.
- **Pages:** Security Findings, Finding Details, Vulnerability Management, Endpoint Compliance, Security Policies,
  Security Evaluations, Risk Management, Risk Exceptions, Remediation Tasks.
- **Synthetic data:** four published policies and a second advisory. No new migration was needed.

## Not included

- **Communication between zones.** Its table exists, but no source reports actual traffic, so nothing can be compared.
- **Changing the risk weights.** They can be read, not edited. `risk:configure` has no effect yet.
- **A run history of the analysis.** Automatic runs appear only in the worker log. Requested runs are in the audit log.
- **Resolving findings automatically.** This is intended: a person must check each one.
- **A page for submitting evidence.** Findings can use evidence from the next synchronization. Other evidence can be
  submitted only through the API.
- Editing a task on its page. The API accepts it.

## Check first

1. The results of `test_phase3_unit.py` and `test_phase3_integration.py`.
2. The two proposals in [decisions.md](decisions.md): status changes (Q4) and risk factors (Q11).
3. Whether enough people have the right roles. One person cannot write and approve a policy, or request and approve an
   exception.
4. The criticality of important assets. Without it, every risk stays provisional.

## Questions

| # | Question | Needed for |
|---|---|---|
| Q3 | Are the limits Critical ≥ 85, High ≥ 65, Medium ≥ 40 correct? | Accepting Phase 3 |
| Q4 | Are the status changes and their roles correct? | Accepting Phase 3 |
| Q11 | Are the sources of the risk factors correct? | Accepting Phase 3 |
| Q12 | May a risk exception last up to 365 days? | Accepting Phase 3 |

## Next

Build, test and review Phases 1 to 3. Phase 4 (AI) starts after acceptance and needs an approved embedding model (Q2).
