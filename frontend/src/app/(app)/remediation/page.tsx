"use client";

import type { ColumnDef } from "@tanstack/react-table";
import Link from "next/link";

import { TaskActions } from "@/app/(app)/remediation/task-actions";
import { DataTable, ListControls, useList } from "@/components/data-table";
import { useSession } from "@/components/session";
import { LevelBadge } from "@/components/status";
import { PageHeader } from "@/components/ui";
import type { Task } from "@/lib/api";
import { label, options } from "@/lib/labels";
import { formatDate } from "@/lib/utils";

export default function RemediationPage() {
  const { me } = useSession();
  const list = useList<Task>("/remediation-tasks", "due_at", { fromUrl: true });
  const columns: ColumnDef<Task>[] = [
    {
      id: "title",
      header: "Task",
      enableSorting: true,
      cell: ({ row }) => (
        <>
          <span className="font-medium">{row.original.title}</span>
          <span className="block text-xs text-muted-foreground">{row.original.task_code}</span>
          {row.original.recommended_action && <span className="block">{row.original.recommended_action}</span>}
        </>
      ),
    },
    {
      id: "finding",
      header: "Finding",
      cell: ({ row }) => (
        <Link href={`/findings/${row.original.finding_id}`} className="text-primary hover:underline">
          {row.original.finding_title}
        </Link>
      ),
    },
    { id: "priority", header: "Priority", cell: ({ row }) => <LevelBadge value={row.original.priority} /> },
    { id: "status", header: "Status", cell: ({ row }) => label(row.original.status) },
    { id: "person", header: "Assigned to", cell: ({ row }) => row.original.assigned_name ?? "Nobody" },
    {
      id: "due_at",
      header: "Due",
      enableSorting: true,
      cell: ({ row }) => (row.original.due_at ? formatDate(row.original.due_at) : "Not set"),
    },
    { id: "actions", header: "", cell: ({ row }) => <TaskActions task={row.original} onChanged={list.reload} /> },
  ];

  return (
    <>
      <PageHeader title="Remediation tasks" description="Work that solves confirmed findings. Add tasks on the page of a finding." />
      <ListControls
        list={list}
        searchLabel="Search task or finding"
        filters={[
          { name: "mine", label: "Assigned", options: [{ value: "true", label: "To me" }] },
          {
            name: "status",
            label: "Status",
            options: options(["open", "in_progress", "completed", "verified", "cancelled"]),
          },
          { name: "overdue", label: "Due date", options: [{ value: "true", label: "Overdue" }] },
          { name: "site_id", label: "Site", options: me.sites.map((site) => ({ value: site.id, label: site.name })) },
        ]}
      />
      <DataTable list={list} columns={columns} empty="No tasks match these filters." />
    </>
  );
}
