"use client";

import { useSession } from "@/components/session";
import { Card, PageHeader } from "@/components/ui";
import { formatDate } from "@/lib/utils";

function Permissions({ codes }: { codes: string[] }) {
  return (
    <ul className="mt-2 flex flex-wrap gap-1.5">
      {codes.map((code) => (
        <li key={code} className="rounded bg-muted px-2 py-0.5 font-mono text-xs">
          {code}
        </li>
      ))}
    </ul>
  );
}

export default function MyAccessPage() {
  const { me } = useSession();
  const hasAccess = me.organization_permissions.length > 0 || me.site_permissions.length > 0;
  const siteName = (id: string) => me.sites.find((site) => site.id === id)?.name ?? "Unknown site";

  return (
    <>
      <PageHeader title="My access" description="Your account and what it can do in TAW Guardian AI." />
      <div className="space-y-4">
        <Card>
          <dl className="grid gap-4 text-sm sm:grid-cols-2 lg:grid-cols-4">
            {[
              ["Name", me.user.display_name ?? "Not set"],
              ["Email", me.user.email],
              ["Last sign-in (Riyadh)", formatDate(me.user.last_login_at)],
              ["User ID", me.user.id],
            ].map(([label, value]) => (
              <div key={label}>
                <dt className="text-muted-foreground">{label}</dt>
                <dd className="mt-0.5 break-all">{value}</dd>
              </div>
            ))}
          </dl>
        </Card>

        {!hasAccess && (
          <Card>
            <h2 className="font-medium">You do not have a role yet</h2>
            <p className="mt-1 text-sm text-muted-foreground">
              Your sign-in worked. Ask an administrator to give you a role, and send them the user ID above.
            </p>
          </Card>
        )}
        {me.organization_permissions.length > 0 && (
          <Card>
            <h2 className="font-medium">All sites</h2>
            <Permissions codes={me.organization_permissions} />
          </Card>
        )}
        {me.site_permissions.map((entry) => (
          <Card key={entry.site_id}>
            <h2 className="font-medium">{siteName(entry.site_id)}</h2>
            <Permissions codes={entry.permissions} />
          </Card>
        ))}
      </div>
    </>
  );
}
