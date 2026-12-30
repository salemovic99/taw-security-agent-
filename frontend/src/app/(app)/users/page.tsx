"use client";

import type { ColumnDef } from "@tanstack/react-table";
import { useMemo, useState } from "react";

import { UserAccess } from "@/app/(app)/users/user-access";
import { DataTable, ListControls, useList } from "@/components/data-table";
import { Badge, Button, PageHeader } from "@/components/ui";
import type { User } from "@/lib/api";
import { formatDate } from "@/lib/utils";

const FILTERS = [
  {
    name: "is_active",
    label: "Status",
    options: [
      { value: "true", label: "Active" },
      { value: "false", label: "Deactivated" },
    ],
  },
];

export default function UsersPage() {
  const list = useList<User>("/users", "display_name");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const selected = list.data?.items.find((user) => user.id === selectedId);

  const columns = useMemo<ColumnDef<User>[]>(
    () => [
      {
        id: "display_name",
        header: "Name",
        enableSorting: true,
        cell: ({ row }) => row.original.display_name ?? "Not set",
      },
      { id: "email", header: "Email", enableSorting: true, cell: ({ row }) => row.original.email },
      {
        id: "is_active",
        header: "Status",
        cell: ({ row }) =>
          row.original.is_active ? <Badge tone="good">Active</Badge> : <Badge tone="off">Deactivated</Badge>,
      },
      {
        id: "last_login_at",
        header: "Last sign-in",
        enableSorting: true,
        cell: ({ row }) => formatDate(row.original.last_login_at),
      },
      {
        id: "access",
        header: "",
        cell: ({ row }) => (
          <Button
            variant="outline"
            size="sm"
            aria-label={`Show access of ${row.original.email}`}
            onClick={() => setSelectedId(row.original.id)}
          >
            Access
          </Button>
        ),
      },
    ],
    [],
  );

  return (
    <>
      <PageHeader title="Users" description="People who have signed in with their Microsoft account." />
      <ListControls list={list} filters={FILTERS} searchLabel="Search by name or email" />
      <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_24rem]">
        <DataTable list={list} columns={columns} empty="No users match these filters." />
        {selected && (
          <UserAccess key={selected.id} user={selected} onChanged={list.reload} onClose={() => setSelectedId(null)} />
        )}
      </div>
    </>
  );
}
