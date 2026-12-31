"use client";

import { useState, type FormEvent } from "react";

import { RecordForm } from "@/components/record-form";
import { useSession } from "@/components/session";
import { Button, Card, ErrorMessage, Loading, PageHeader, Select } from "@/components/ui";
import { useAction } from "@/components/use-action";
import { api, useApi, type NotificationSettings, type Platform } from "@/lib/api";
import { label, SEVERITIES } from "@/lib/labels";

const EVENTS: Record<string, string> = {
  finding_detected: "New finding",
  finding_reopened: "Finding reopened",
  task_assigned: "Task assigned to me",
  task_overdue: "My task is overdue",
  exception_requested: "Risk exception needs a decision",
  exception_decided: "Decision about my risk exception",
  exception_ending: "My risk exception ends soon",
  integration_failing: "Integration stopped working",
};

export default function SettingsPage() {
  const { can, canSomewhere } = useSession();
  return (
    <>
      <PageHeader title="Settings" description="Your notifications, the organization and the platform." />
      <div className="space-y-4">
        {canSomewhere("notifications:read") && <Notifications />}
        {can("organizations:read") && <Organization />}
        {can("organizations:read") && <PlatformSettings />}
      </div>
    </>
  );
}

function Notifications() {
  const { data, error, reload } = useApi<NotificationSettings[]>("/notification-settings");
  if (error) return <ErrorMessage error={error} onRetry={reload} />;
  if (!data) return <Loading />;
  return data.map((settings) => <SiteNotifications key={settings.site_id} settings={settings} />);
}

function SiteNotifications({ settings }: { settings: NotificationSettings }) {
  const { siteName } = useSession();
  const [saved, setSaved] = useState(false);
  const action = useAction(() => setSaved(true));
  const name = siteName(settings.site_id);

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    void action.run(() =>
      api("/notification-settings", "PUT", {
        site_id: settings.site_id,
        is_enabled: form.has("is_enabled"),
        minimum_severity: form.get("minimum_severity"),
        events: Object.fromEntries(Object.keys(settings.events).map((event) => [event, form.has(event)])),
      }),
    );
  }

  return (
    <Card aria-label={`Notifications for ${name}`} className="text-sm">
      <form onSubmit={submit} onChange={() => setSaved(false)} className="space-y-3">
        <h2 className="font-medium">Notifications for {name}</h2>
        {action.error && <ErrorMessage error={action.error} />}
        <label className="flex items-center gap-2">
          <input type="checkbox" name="is_enabled" defaultChecked={settings.is_enabled} className="accent-primary" />
          Receive notifications in this application
        </label>
        <div className="grid gap-2 sm:grid-cols-2">
          {Object.entries(settings.events).map(([event, value]) => (
            <label key={event} className="flex items-center gap-2">
              <input type="checkbox" name={event} defaultChecked={value} className="accent-primary" />
              {EVENTS[event] ?? label(event)}
            </label>
          ))}
        </div>
        <label className="block space-y-1">
          <span>Lowest severity for findings</span>
          <Select name="minimum_severity" className="max-w-xs" defaultValue={settings.minimum_severity}>
            {SEVERITIES.map((value) => (
              <option key={value} value={value}>
                {label(value)}
              </option>
            ))}
          </Select>
        </label>
        <div className="flex items-center gap-3">
          <Button type="submit" disabled={action.busy}>
            Save
          </Button>
          {saved && <span role="status">Saved.</span>}
        </div>
      </form>
    </Card>
  );
}

type OrganizationRecord = { id: string; code: string; name: string; description: string | null };

function Organization() {
  const { can } = useSession();
  const { data, error, reload } = useApi<OrganizationRecord[]>("/organizations");
  const [editing, setEditing] = useState(false);
  if (error) return <ErrorMessage error={error} onRetry={reload} />;
  if (!data) return <Loading />;
  const organization = data[0];
  if (editing) {
    return (
      <RecordForm
        title="Edit organization"
        fields={[
          { name: "name", label: "Name", required: true },
          { name: "description", label: "Description", maxLength: 2000 },
        ]}
        record={organization}
        path={`/organizations/${organization.id}`}
        onSaved={reload}
        onClose={() => setEditing(false)}
      />
    );
  }
  return (
    <Card aria-label="Organization" className="space-y-2 text-sm">
      <h2 className="font-medium">Organization</h2>
      <p>
        {organization.name} ({organization.code})
        {organization.description && <span className="block text-muted-foreground">{organization.description}</span>}
      </p>
      {can("organizations:manage") && (
        <Button size="sm" variant="outline" onClick={() => setEditing(true)}>
          Edit organization
        </Button>
      )}
    </Card>
  );
}

function PlatformSettings() {
  const { data, error, reload } = useApi<Platform>("/platform-settings");
  if (error) return <ErrorMessage error={error} onRetry={reload} />;
  if (!data) return <Loading />;
  const rows = [
    ["Environment", label(data.environment)],
    ["Sign-in", data.sign_in === "entra" ? "Microsoft Entra ID" : "Synthetic users (development only)"],
    ["Sign-out after inactivity", `${data.session_idle_minutes} minutes`],
    ["Longest session", `${data.session_absolute_hours} hours`],
    ["Data is stale after", `${data.stale_after_hours} hours`],
    ["Language model", data.ai_model],
    ["Model for document search", data.ai_embedding_model],
  ];
  return (
    <Card aria-label="Platform" className="text-sm">
      <h2 className="font-medium">Platform</h2>
      <p className="mb-3 text-muted-foreground">These values come from the configuration of the server.</p>
      <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {rows.map(([name, value]) => (
          <div key={name}>
            <dt className="text-muted-foreground">{name}</dt>
            <dd>{value}</dd>
          </div>
        ))}
      </dl>
    </Card>
  );
}
