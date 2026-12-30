"use client";

import {
  flexRender,
  getCoreRowModel,
  useReactTable,
  type ColumnDef,
  type SortingState,
} from "@tanstack/react-table";
import { ArrowDown, ArrowUp } from "lucide-react";
import { useEffect, useMemo, useState } from "react";

import { UserAccess } from "@/app/(app)/users/user-access";
import { Badge, Button, Empty, ErrorMessage, Input, Loading, PageHeader, Select } from "@/components/ui";
import { useApi, type Page, type User } from "@/lib/api";
import { formatDate } from "@/lib/utils";

const PAGE_SIZE = 25;

export default function UsersPage() {
  const [search, setSearch] = useState("");
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState("");
  const [sorting, setSorting] = useState<SortingState>([{ id: "display_name", desc: false }]);
  const [offset, setOffset] = useState(0);
  const [selectedId, setSelectedId] = useState<string | null>(null);

  useEffect(() => {
    const timer = setTimeout(() => {
      setQuery(search.trim());
      setOffset(0);
    }, 300);
    return () => clearTimeout(timer);
  }, [search]);

  const params = new URLSearchParams({ limit: String(PAGE_SIZE), offset: String(offset) });
  if (query) params.set("q", query);
  if (status) params.set("is_active", status);
  if (sorting[0]) {
    params.set("sort", sorting[0].id);
    params.set("order", sorting[0].desc ? "desc" : "asc");
  }
  const { data, error, reload } = useApi<Page<User>>(`/users?${params}`);
  const selected = data?.items.find((user) => user.id === selectedId);

  const columns = useMemo<ColumnDef<User>[]>(
    () => [
      { accessorKey: "display_name", header: "Name", cell: ({ row }) => row.original.display_name ?? "Not set" },
      { accessorKey: "email", header: "Email" },
      {
        accessorKey: "is_active",
        header: "Status",
        enableSorting: false,
        cell: ({ row }) =>
          row.original.is_active ? <Badge tone="good">Active</Badge> : <Badge tone="off">Deactivated</Badge>,
      },
      {
        accessorKey: "last_login_at",
        header: "Last sign-in",
        cell: ({ row }) => formatDate(row.original.last_login_at),
      },
      {
        id: "access",
        header: "",
        enableSorting: false,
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

  const table = useReactTable({
    data: data?.items ?? [],
    columns,
    state: { sorting },
    onSortingChange: (change) => {
      setSorting(change);
      setOffset(0);
    },
    manualSorting: true,
    enableSortingRemoval: false,
    getCoreRowModel: getCoreRowModel(),
  });

  return (
    <>
      <PageHeader title="Users" description="People who have signed in with their Microsoft account." />
      <div className="mb-3 flex flex-wrap gap-2">
        <Input
          type="search"
          aria-label="Search by name or email"
          placeholder="Search by name or email"
          className="max-w-xs"
          maxLength={100}
          value={search}
          onChange={(event) => setSearch(event.target.value)}
        />
        <Select
          aria-label="Filter by status"
          className="w-40"
          value={status}
          onChange={(event) => {
            setStatus(event.target.value);
            setOffset(0);
          }}
        >
          <option value="">Any status</option>
          <option value="true">Active</option>
          <option value="false">Deactivated</option>
        </Select>
      </div>

      {error && <ErrorMessage error={error} onRetry={reload} />}
      <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_24rem]">
        <div className="overflow-x-auto rounded-lg border bg-card">
          <table className="w-full text-left text-sm">
            <thead className="border-b bg-muted text-muted-foreground">
              {table.getHeaderGroups().map((group) => (
                <tr key={group.id}>
                  {group.headers.map((header) => {
                    const direction = header.column.getIsSorted();
                    const label = flexRender(header.column.columnDef.header, header.getContext());
                    return (
                      <th
                        key={header.id}
                        className="px-3 py-2 font-medium"
                        aria-sort={direction ? (direction === "desc" ? "descending" : "ascending") : undefined}
                      >
                        {header.column.getCanSort() ? (
                          <button
                            type="button"
                            className="inline-flex items-center gap-1"
                            onClick={header.column.getToggleSortingHandler()}
                          >
                            {label}
                            {direction === "asc" && <ArrowUp className="size-3.5" aria-hidden />}
                            {direction === "desc" && <ArrowDown className="size-3.5" aria-hidden />}
                          </button>
                        ) : (
                          label
                        )}
                      </th>
                    );
                  })}
                </tr>
              ))}
            </thead>
            <tbody>
              {table.getRowModel().rows.map((row) => (
                <tr key={row.id} className="border-b last:border-0">
                  {row.getVisibleCells().map((cell) => (
                    <td key={cell.id} className="px-3 py-2">
                      {flexRender(cell.column.columnDef.cell, cell.getContext())}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
          {!data && !error && <Loading />}
          {data?.items.length === 0 && <Empty>No users match these filters.</Empty>}
          {data && data.total > 0 && (
            <div className="flex items-center gap-2 border-t px-3 py-2 text-sm text-muted-foreground">
              <span className="mr-auto">
                {Math.min(offset + 1, data.total)}–{Math.min(offset + PAGE_SIZE, data.total)} of {data.total}
              </span>
              <Button
                variant="outline"
                size="sm"
                disabled={offset === 0}
                onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
              >
                Previous
              </Button>
              <Button
                variant="outline"
                size="sm"
                disabled={offset + PAGE_SIZE >= data.total}
                onClick={() => setOffset(offset + PAGE_SIZE)}
              >
                Next
              </Button>
            </div>
          )}
        </div>
        {selected && (
          <UserAccess key={selected.id} user={selected} onChanged={reload} onClose={() => setSelectedId(null)} />
        )}
      </div>
    </>
  );
}
