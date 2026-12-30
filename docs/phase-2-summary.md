# Phase 2 summary

## Test results

**None.** As in Phase 1, nothing was built or run where the code was written. Phase 1 has not been built either, so the
first build covers both phases.

## Completed

- **Sites:** list, create, edit, deactivate. The organization can be edited through the API.
- **Zones:** list with search, filters, sorting and export; create, edit, retire. Checks for VLAN conflicts and gateways
  outside the subnet.
- **Assets:** the same list functions, details page, manual entry, and marking of stale data.
- **Topology:** a diagram and a table of connections. Inferred connections are dashed and can be confirmed or rejected.
- **Evidence:** sanitized before storage, stored only when something changed, and accepted from people through the API.
- **Integrations:** mock adapters for UniFi, Zabbix, Intune, Defender, Syslog, vendor advisories, configuration exports
  and n8n. Schedule, manual start, limited retries, health and history.
- **Migration 0002:** one index for finding the latest evidence of a source.

## How devices are recognized

In this order: the source's own id, serial number, MAC address, hostname. An IP address alone never identifies a device,
and neither do the random MAC addresses that phones use. If two identifiers contradict each other, or several devices fit,
a separate asset is created. The platform does not merge assets on a guess, so some duplicates may need attention.

New observations replace older technical details. Names, criticality, location and other details set by people are kept.
A device that is no longer reported becomes stale; it is never deleted.

## Not included

- **Connections to real systems.** The adapters have only mock data, and production refuses to enable them. Live adapters
  need the vendor documentation, read-only accounts, a decision on Microsoft licences, and a controlled outbound network
  for the worker.
- Matching vulnerability advisories to assets (Phase 3). Advisories are kept as evidence.
- A page of its own for endpoint compliance (Phase 3). The API exists, and each asset shows its compliance.
- Merging duplicate assets by hand, and drawing connections by hand.
- A page for submitting evidence. The API accepts it.

## Check first

1. The results of `test_repeating_a_synchronization_changes_nothing` and the device identity tests.
2. The field names in `backend/app/integrations/mock.py`. They imitate the real products from memory.
3. Whether the sanitizer removes everything it should from a **sample** of your device configurations. Try it with a copy
   in which the real secrets have been replaced first.
4. The topology diagram in light and dark mode.

## Questions

| # | Question | Needed for |
|---|---|---|
| Q8 | Which system should be connected first, and which version is it? | The first live adapter |
| Q9 | Is 72 hours right for calling a device stale? Set `STALE_AFTER_HOURS` to change it. | Accepting Phase 2 |
| Q10 | Which Microsoft licences are available? Intune and Defender need separate ones for API access. | Live adapters |
