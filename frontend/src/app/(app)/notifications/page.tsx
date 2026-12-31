"use client";

import type { ColumnDef } from "@tanstack/react-table";
import Link from "next/link";

import { DataTable, ListControls, useList } from "@/components/data-table";
import { useSession } from "@/components/session";
import { Badge, Button, ErrorMessage, PageHeader } from "@/components/ui";
import { useAction } from "@/components/use-action";
import { api, NOTIFICATIONS_READ, type Notification } from "@/lib/api";
import { formatDate } from "@/lib/utils";

function target(item: Notification) {
  if (item.finding_id) return `/findings/${item.finding_id}`;
  if (item.task_id) return "/remediation?mine=true";
  return "/integrations";
}

export default function NotificationsPage() {
  const { siteName } = useSession();
  const list = useList<Notification>("/notifications");
  const action = useAction(() => {
    list.reload();
    window.dispatchEvent(new Event(NOTIFICATIONS_READ));
  });
  const markRead = (item: Notification) => action.run(() => api(`/notifications/${item.id}/read`, "POST"));

  const columns: ColumnDef<Notification>[] = [
    {
      id: "title",
      header: "Notification",
      cell: ({ row: { original: item } }) => (
        <>
          <Link
            href={target(item)}
            className="text-primary hover:underline"
            onClick={() => {
              if (!item.is_read) void markRead(item);
            }}
          >
            {item.title}
          </Link>
          {item.message && <span className="block text-muted-foreground">{item.message}</span>}
        </>
      ),
    },
    { id: "site", header: "Site", cell: ({ row }) => siteName(row.original.site_id) },
    { id: "time", header: "Received", cell: ({ row }) => formatDate(row.original.created_at) },
    {
      id: "state",
      header: "",
      cell: ({ row: { original: item } }) =>
        item.is_read ? (
          <Badge>Read</Badge>
        ) : (
          <Button
            size="sm"
            variant="outline"
            disabled={action.busy}
            aria-label={`Mark as read: ${item.title}`}
            onClick={() => markRead(item)}
          >
            Mark as read
          </Button>
        ),
    },
  ];

  return (
    <>
      <PageHeader title="Notifications" description="Events that concern you. New ones are collected every two minutes." />
      <div className="mb-4 flex flex-wrap items-center gap-3 text-sm">
        <Button
          variant="outline"
          disabled={action.busy}
          onClick={() => action.run(() => api("/notifications/read-all", "POST"))}
        >
          Mark all as read
        </Button>
        <Link href="/settings" className="text-primary hover:underline">
          Choose what you receive
        </Link>
      </div>
      {action.error && <ErrorMessage error={action.error} />}
      <ListControls
        list={list}
        filters={[
          {
            name: "is_read",
            label: "State",
            options: [
              { value: "false", label: "Unread" },
              { value: "true", label: "Read" },
            ],
          },
        ]}
      />
      <DataTable list={list} columns={columns} empty="No notifications." />
    </>
  );
}
