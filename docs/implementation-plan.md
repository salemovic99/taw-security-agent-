# Implementation plan

Each phase starts after the previous one has been reviewed and accepted. Every phase also needs passing tests, updated
documentation and an updated traceability matrix.

## Phase 1: Foundation (written, not yet verified)

The owner asked to start Phase 2 before these points were checked. They remain open.

- [ ] `docker compose -f compose.test.yaml run --rm --build backend-tests` passes, with no skipped tests.
- [ ] The migration creates 46 tables, matches the models, and can be reversed.
- [ ] The development stack starts and all services report healthy.
- [ ] The Playwright tests pass.
- [ ] A Tawabel account can sign in through Entra ID on a test server and has no access until it gets a role.
- [ ] The questions in `decisions.md` that concern Phase 1 are answered.

## Phase 2: Infrastructure management (written, not yet verified)

The owner asked to start Phase 3 before these points were checked. They remain open.

Organizations, sites, zones, assets, topology, evidence storage and mock adapters.

- [ ] Inventory and zones can be searched, filtered, sorted and exported, limited to permitted sites.
- [ ] Synchronizing the same mock data twice changes nothing.
- [ ] Two devices that used the same IP address at different times stay separate.
- [ ] Observed and inferred links look different in the topology.
- [ ] Secrets in imported configurations never reach the database.
- [ ] Every adapter has mock data, health status, retry limits and stale-data detection. None can write.

## Phase 3: Security intelligence (written, not yet verified)

Policies, evaluations, vulnerabilities, findings, risk scoring and remediation.

- [ ] The same inputs and scoring version always give the same score, and boundary values are tested.
- [ ] Missing evidence gives a provisional result, never a low score.
- [ ] Only permitted status changes work, and each one is recorded.
- [ ] A finding needs new evidence and an authorized person to be resolved. A silent connector never resolves it.
- [ ] Repeated detections update one finding.

## Phase 4: AI intelligence (written, not yet verified)

The owner asked to start Phase 4 after opening the application, before the points above were checked. They remain open.

Ollama, LangChain, LangGraph, knowledge base and the seven AI modules.

- [ ] Nothing is sent to an external AI service.
- [ ] Every statement presented as a fact cites supplied evidence; output with invalid citations is rejected.
- [ ] Retrieval never returns a document the user may not read.
- [ ] A prompt-injection test set cannot change scope, call tools or reveal other data.
- [ ] Workflows have step and time limits.

## Phase 5: Operations (written, not yet verified)

The owner asked to start Phase 5. The open points of the earlier phases remain open.

Notifications, reports, integration health, audit log viewer and dashboard.

- [ ] Each dashboard number leads to exactly the records it counts.
- [ ] All ten reports state scope, coverage, data age and limitations, in PDF and CSV.
- [ ] CSV exports cannot run formulas in spreadsheet programs.
- [ ] A notification is delivered once, even when its job is repeated.

## Phase 6: Testing and deployment (written, not yet verified)

The owner asked to start Phase 6. The tests, scripts, guides and the pilot plan are written, and the code was reviewed for
security. Every criterion below needs a run or a decision by the owner, so all of them are open. See
[phase-6-summary.md](phase-6-summary.md).

- [ ] An authorization test covers every endpoint for every role.
- [ ] A backup has been restored on another machine and checked.
- [ ] Load, dependency and security reviews are complete, and important results are fixed.
- [ ] The HQ pilot has been approved, with read-only accounts and a rollback plan.
