# Phase 5 summary

## Test results

**None.** Nothing was built or run where the code was written. The first build is still to come.

## Completed

- **Security overview:** the new start page with all required numbers. Each one opens the list of the records it counts.
- **Search** across assets, findings, vulnerabilities, tasks, policies and documents.
- **Ten reports** as PDF and CSV, with scope, coverage, data age, risk, remediation and known limitations.
- **Notifications** inside the application for eight kinds of events, with personal settings for each site.
- **Integration health:** filters, a report, and a notification for each outage.
- **Audit log:** a page with filters, details and export.
- **Settings:** notifications, name of the organization, and the values of the server configuration (read only).
- **Tests:** unit tests, integration tests (including every overview number against its list for six roles), page tests.

No database migration was needed. The backend image has two new libraries (`fpdf2` and `uharfbuzz`) and a font package; the
frontend has `recharts`.

## Not included

- **Email, Teams or n8n messages.** They need an approved server or service (Q15).
- **Automatic reports.** Somebody has to request each one (Q16).
- **Reports about the past.** Lists show the state at creation. Only events and changes are limited to the period.
- **Automatic deletion** of old reports, notifications and audit records (Q5, Q17).
- **A page for each security event.** The overview shows the latest events and links to their asset.
- **Changing server settings in the browser.** They are in `.env`.

## Limits

- A PDF shows at most 200 rows for each table and shortens long texts. The CSV file has up to 2,000 rows, and the report
  says when there are more.
- Reports are in English. Arabic names in records are displayed.

## Check first

1. The results of `test_phase5_unit.py` and `test_phase5_integration.py`.
2. A PDF with an Arabic name: are the letters joined and in the right order?
3. The overview for a Security Analyst and for a Management Viewer.
4. Who receives which notifications by default (`backend/app/services/notifications.py`, `RULES`).

## Questions

| # | Question | Needed for |
|---|---|---|
| Q5 | How long must audit logs and evidence be kept? | Production |
| Q15 | Should notifications also go to email or Teams? | Later |
| Q16 | Should some reports be created automatically? | Later |
| Q17 | How long are reports and notifications kept? | Production |

## Next

Build, test and review Phase 5. Phase 6 (testing and deployment) starts after acceptance.
