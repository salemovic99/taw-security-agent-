# Phase 4 summary

## Test results

The backend tests ran once, on the owner's Mac: 276 of 277 passed, for Phases 1 to 4 together. The failure was a site report that
did not state its limits. It has been fixed, but the tests have not been repeated. The page tests and the AI with a real
model have not been reported yet.

## Completed

- **Local AI:** Ollama, LangChain and LangGraph, with a separate worker. No data leaves the server.
- **Workflow:** the nine steps of the specification as a fixed graph with limits for steps, time and size.
- **Seven modules:** security analysis, risk analysis and remediation advice for a finding; network policies,
  vulnerabilities and a report for a site; an assistant for questions.
- **Checks:** facts need citations, and details must occur in the cited source. What does not pass is discarded.
- **Knowledge base:** text documents with approval by a second person, and search limited by permission.
- **Pages:** AI Security Analyst, Knowledge Base, and an AI section on each finding.
- **Data:** migration 0003 adds the author of a document. Three synthetic documents.
- **Tests:** unit tests, integration tests with a scripted model, prompt-injection cases, page tests.

## Not included

- **Tests with a real model.** The tests prove the rules around the model, not the quality of its answers. Compare some
  results with your own judgement before relying on them.
- **PDF and Word files.** Only text can be added: paste it, or load a `.txt` or `.md` file.
- **Changing a document.** Add a new version as a new document and retire the old one.
- **Automatic analyses.** They start only when somebody asks.
- **Reports as files.** The reporting module writes text. PDF and CSV follow in Phase 5.
- **Analyses in Arabic.** The assistant answers in the language of the question; analyses are in English.
- **Trends** compare the last 30 days with the 30 days before. A longer history follows in Phase 5.

## Check first

1. The results of `test_phase4_unit.py` and `test_phase4_integration.py`.
2. The local AI, following section 4 of [installation.md](installation.md).
3. One analysis of a finding: do the facts match the sources?
4. A question about something that is not recorded. The answer must say so.

## Questions

| # | Question | Needed for |
|---|---|---|
| Q2 | Are `qwen2.5:7b` and `bge-m3` approved? | Accepting Phase 4 |
| Q13 | Should auditors be able to read AI results? | Accepting Phase 4 |
| Q14 | How long should conversations be kept? | Production |

## Next

Build, test and review Phase 4. Phase 5 (reports, notifications, dashboard) starts after acceptance.
