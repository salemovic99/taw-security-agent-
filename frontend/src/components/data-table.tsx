"use client";

import { flexRender, getCoreRowModel, useReactTable, type ColumnDef, type SortingState } from "@tanstack/react-table";
import { ArrowDown, ArrowUp, X } from "lucide-react";
import { useSearchParams } from "next/navigation";
import { useEffect, useState } from "react";

import { Button, Empty, ErrorMessage, Input, Loading, Select } from "@/components/ui";
import { useApi, type Page } from "@/lib/api";
import { label } from "@/lib/labels";
import { formatDate } from "@/lib/utils";

const PAGE_SIZE = 25;

export type Option = { value: string; label: string };
export type Filter = { name: string; label: string; options: Option[] };

/** Search, filters, sorting and paging of one list endpoint. All of it happens on the server. */
export function useList<T>(
  path: string,
  defaultSort?: string,
  initial: { desc?: boolean; filters?: Record<string, string>; fromUrl?: boolean } = {},
) {
  // Links from the overview and the search carry their filters in the address. They replace the usual ones.
  const address = useSearchParams();
  const [linked] = useState(() => (initial.fromUrl && address.size > 0 ? Object.fromEntries(address) : null));
  const [search, setSearch] = useState(linked?.q ?? "");
  const [query, setQuery] = useState(linked?.q ?? "");
  const [filters, setFilters] = useState<Record<string, string>>(() => {
    if (!linked) return initial.filters ?? {};
    return Object.fromEntries(Object.entries(linked).filter(([name]) => name !== "q"));
  });
  const [sorting, setSorting] = useState<SortingState>(defaultSort ? [{ id: defaultSort, desc: initial.desc ?? false }] : []);
  const [offset, setOffset] = useState(0);

  useEffect(() => {
    const timer = setTimeout(() => {
      setQuery(search.trim());
      setOffset(0);
    }, 300);
    return () => clearTimeout(timer);
  }, [search]);

  const selection = new URLSearchParams();
  if (query) selection.set("q", query);
  for (const [name, value] of Object.entries(filters)) if (value) selection.set(name, value);

  const params = new URLSearchParams(selection);
  params.set("limit", String(PAGE_SIZE));
  params.set("offset", String(offset));
  if (sorting[0]) {
    params.set("sort", sorting[0].id);
    params.set("order", sorting[0].desc ? "desc" : "asc");
  }
  const result = useApi<Page<T>>(`${path}?${params}`);

  return {
    ...result,
    search,
    setSearch,
    filters,
    setFilter: (name: string, value: string) => {
      setFilters((current) => ({ ...current, [name]: value }));
      setOffset(0);
    },
    sorting,
    setSorting: (value: SortingState | ((old: SortingState) => SortingState)) => {
      setSorting(value);
      setOffset(0);
    },
    offset,
    setOffset,
    /** The same search and filters, for an export of all pages. */
    exportUrl: `/api/v1${path}/export.csv?${selection}`,
  };
}

type List<T> = ReturnType<typeof useList<T>>;

export function ListControls<T>({ list, filters, searchLabel }: { list: List<T>; filters: Filter[]; searchLabel?: string }) {
  // A filter from a link that has no control of its own must still be visible and removable.
  const others = Object.entries(list.filters).filter(
    ([name, value]) => value && !filters.some((filter) => filter.name === name),
  );
  return (
    <div className="mb-3 flex flex-wrap gap-2">
      {searchLabel && (
        <Input
          type="search"
          aria-label={searchLabel}
          placeholder={searchLabel}
          className="max-w-xs"
          maxLength={100}
          value={list.search}
          onChange={(event) => list.setSearch(event.target.value)}
        />
      )}
      {filters.map((filter) => (
        <Select
          key={filter.name}
          aria-label={`Filter by ${filter.label.toLowerCase()}`}
          className="w-auto"
          value={list.filters[filter.name] ?? ""}
          onChange={(event) => list.setFilter(filter.name, event.target.value)}
        >
          <option value="">{filter.label}: any</option>
          {filter.options.map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </Select>
      ))}
      {others.map(([name, value]) => {
        const text = `${label(name)}: ${/^\d{4}-\d\d-\d\dT/.test(value) ? formatDate(value) : label(value)}`;
        return (
          <Button key={name} variant="outline" aria-label={`Remove filter ${text}`} onClick={() => list.setFilter(name, "")}>
            {text} <X aria-hidden />
          </Button>
        );
      })}
    </div>
  );
}

type TableProps<T> = { list: List<T>; columns: ColumnDef<T>[]; empty: string };

/** A column can be sorted only when it sets enableSorting: true. Its id must be a sort key of the API. */
export function DataTable<T>({ list, columns, empty }: TableProps<T>) {
  const { data, error, offset, setOffset } = list;
  const table = useReactTable({
    data: data?.items ?? [],
    columns,
    defaultColumn: { enableSorting: false },
    state: { sorting: list.sorting },
    onSortingChange: list.setSorting,
    manualSorting: true,
    // Without this the table resets its own page on every new array, which renders again without end.
    manualPagination: true,
    enableSortingRemoval: false,
    getCoreRowModel: getCoreRowModel(),
  });

  if (error) return <ErrorMessage error={error} onRetry={list.reload} />;
  return (
    <div className="overflow-x-auto rounded-lg border bg-card">
      <table className="w-full text-left text-sm">
        <thead className="border-b bg-muted text-muted-foreground">
          {table.getHeaderGroups().map((group) => (
            <tr key={group.id}>
              {group.headers.map((header) => {
                const direction = header.column.getIsSorted();
                const content = flexRender(header.column.columnDef.header, header.getContext());
                return (
                  <th
                    key={header.id}
                    className="whitespace-nowrap px-3 py-2 font-medium"
                    aria-sort={direction ? (direction === "desc" ? "descending" : "ascending") : undefined}
                  >
                    {header.column.getCanSort() ? (
                      <button
                        type="button"
                        className="inline-flex items-center gap-1"
                        onClick={header.column.getToggleSortingHandler()}
                      >
                        {content}
                        {direction === "asc" && <ArrowUp className="size-3.5" aria-hidden />}
                        {direction === "desc" && <ArrowDown className="size-3.5" aria-hidden />}
                      </button>
                    ) : (
                      content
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
      {!data && <Loading />}
      {data?.items.length === 0 && <Empty>{empty}</Empty>}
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
  );
}
