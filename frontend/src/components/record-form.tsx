"use client";

import { useState, type FormEvent } from "react";

import type { Option } from "@/components/data-table";
import { Button, Card, ErrorMessage, Input, Select } from "@/components/ui";
import { api } from "@/lib/api";

export type Field = {
  name: string;
  label: string;
  type?: "text" | "number" | "checkbox";
  options?: Option[];
  required?: boolean;
  placeholder?: string;
  hint?: string;
  min?: number;
  max?: number;
  maxLength?: number;
  pattern?: string;
};
type Value = string | number | boolean | null;
type Values = Record<string, unknown>;

function read(form: FormData, field: Field): Value {
  if (field.type === "checkbox") return form.get(field.name) !== null;
  const text = String(form.get(field.name) ?? "").trim();
  if (text === "") return null;
  return field.type === "number" ? Number(text) : text;
}

type Props = {
  title: string;
  fields: Field[];
  /** Present when editing. Only changed fields are sent. */
  record?: Values;
  path: string;
  /** Sent along when creating, but not shown. */
  hidden?: Record<string, string>;
  onSaved: () => void;
  onClose: () => void;
};

/** Creates a record with POST, or changes one with PATCH. */
export function RecordForm({ title, fields, record, path, hidden, onSaved, onClose }: Props) {
  const [error, setError] = useState<Error | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const entries = fields.map((field) => [field.name, read(form, field)] as const);
    const body = Object.fromEntries(
      record
        ? entries.filter(([name, value]) => value !== (record[name] ?? null))
        : entries.filter(([, value]) => value !== null),
    );
    if (Object.keys(body).length === 0) return onClose();
    setBusy(true);
    setError(null);
    try {
      await api(path, record ? "PATCH" : "POST", { ...hidden, ...body });
      onSaved();
      onClose();
    } catch (reason) {
      setError(reason as Error);
      setBusy(false);
    }
  }

  return (
    <Card aria-label={title} className="mb-4">
      <form onSubmit={submit} className="space-y-4 text-sm">
        <h2 className="font-medium">{title}</h2>
        {error && <ErrorMessage error={error} />}
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {fields.map((field) => {
            const initial = record?.[field.name];
            if (field.type === "checkbox") {
              return (
                <label key={field.name} className="flex items-center gap-2 self-end pb-2">
                  <input type="checkbox" name={field.name} defaultChecked={Boolean(initial)} className="accent-primary" />
                  {field.label}
                </label>
              );
            }
            const shared = {
              name: field.name,
              required: field.required,
              defaultValue: initial == null ? "" : String(initial),
            };
            return (
              <label key={field.name} className="block space-y-1">
                <span>
                  {field.label}
                  {!field.required && <span className="text-muted-foreground"> (optional)</span>}
                </span>
                {field.options ? (
                  <Select {...shared}>
                    <option value="">{field.required ? "Choose" : "Not set"}</option>
                    {field.options.map((option) => (
                      <option key={option.value} value={option.value}>
                        {option.label}
                      </option>
                    ))}
                  </Select>
                ) : (
                  <Input
                    {...shared}
                    type={field.type ?? "text"}
                    min={field.min}
                    max={field.max}
                    maxLength={field.maxLength ?? 150}
                    pattern={field.pattern}
                    title={field.hint}
                    placeholder={field.placeholder}
                  />
                )}
                {field.hint && <span className="block text-xs text-muted-foreground">{field.hint}</span>}
              </label>
            );
          })}
        </div>
        <div className="flex gap-2">
          <Button type="submit" disabled={busy}>
            Save
          </Button>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
        </div>
      </form>
    </Card>
  );
}
