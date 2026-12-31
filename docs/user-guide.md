# User guide

TAW Guardian AI shows which devices exist in the network, where they do not follow the security rules, and what is being
done about it. It only reads from other systems. It never changes a device: people do that in the usual change process.

## Sign in

Open the address you received and choose **Sign in with Microsoft**. The first time, you see "You do not have a role
yet". Ask an administrator for one. After 30 minutes without activity you have to sign in again.

The menu shows only what your role permits. **My access** lists your roles and permissions.

## Find your way

| Page | What it is for |
|---|---|
| Security overview | The most important numbers. Click one to see the records behind it |
| Search at the top | Devices, findings, vulnerabilities, tasks, policies and documents |
| Asset inventory, Network topology, Network zones | What exists and how it is connected |
| Security findings | Problems that somebody has to look at |
| Vulnerabilities | Known weaknesses that may concern a device. A person must confirm or reject each one |
| Endpoint compliance, Security evaluations | Results of the automatic checks |
| Risk management, Risk exceptions | How serious a finding is, and which risks were accepted for a time |
| Remediation tasks | Who does what until when |
| AI security analyst, Knowledge base | Explanations and questions, and the documents that the AI may use |
| Reports, Notifications | Files for others, and what concerns you |

## Understand the data

- **Stale** means that no source has confirmed the information for some time (72 hours by default). It may be outdated.
- **Unknown** means that information is missing. It never means that everything is fine.
- **Observed** connections were reported by a device. **Inferred** connections are guesses.
- **Provisional** risk scores were calculated with missing information.

## Work on a finding

1. Open it, and read the evidence and the risk.
2. Set it to **In review**. If it is real, confirm it. If not, choose **False positive** and give a reason.
3. Add a remediation task with a responsible person and a date.
4. That person starts the task, makes the change outside this platform with the usual approval, and completes the task.
5. A second person verifies the task.
6. Resolve the finding. This needs a reason and evidence that is newer than the last detection, for example from the next
   synchronization.

If the problem comes back, the finding opens again by itself. Nothing is resolved automatically.

**Cannot be repaired now?** Request a risk exception with a reason and an end date. Somebody else must approve it. When it
ends, the finding opens again.

Which buttons you see depends on your role:

| Role | Main tasks |
|---|---|
| Security Analyst | Review findings, assess risks, write policies, plan tasks, create reports |
| IT Technician | Maintain the inventory, carry out assigned tasks |
| IT Manager | Approve policies and documents, plan and verify tasks, request exceptions |
| Risk Approver | Decide about risk exceptions |
| Auditor | Read everything, including the audit log |
| Management Viewer | Overview, findings, risks and some reports |
| Administrator | Users, roles, sites, integrations. Cannot approve risk exceptions |

## Use the AI

- Open a finding and choose **Analyze finding**, or ask a question under **AI security analyst**. An answer can take
  several minutes.
- Each fact names its source. Open the source before you act on an important statement.
- The AI can be wrong, even with a correct source. It decides nothing and changes nothing.
- It uses only data that you may read, and it runs on the company's own server. Your conversations are private.
- Do not enter passwords.

## Create a report

Under **Reports**, choose a report, a site and a period, then **Create report**. The links appear when it is ready. PDF is
for reading. CSV has more rows and opens in Excel. Read **Known limitations** before you pass on a report, and treat it as
confidential.

## Notifications

They appear under **Notifications** only, not by email. Under **Settings** you choose the events and the lowest severity
for each site.

## If something does not work

| Message | What to do |
|---|---|
| "You do not have permission to do this" | Ask an administrator. The attempt was recorded; that is normal |
| "The AI answer did not pass the checks" | Try again once, then report it |
| An error with a reference | Send the reference to an administrator |
| Data looks wrong | Correct it in the source system. The next synchronization brings it here |
