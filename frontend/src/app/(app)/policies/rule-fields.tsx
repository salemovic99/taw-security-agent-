"use client";

import { useState } from "react";

import { Input, Select } from "@/components/ui";
import { ASSET_TYPES, label, SEVERITIES, ZONE_TYPES } from "@/lib/labels";

const CHECKS = {
  compliance: "Compliance report",
  asset: "Asset detail",
  configuration: "Device configuration",
  software: "Minimum software version",
};
type Check = keyof typeof CHECKS;
const FIELDS: Partial<Record<Check, string[]>> = {
  compliance: [
    "compliance_status",
    "enrollment_status",
    "protection_status",
    "firewall_status",
    "encryption_status",
    "update_status",
  ],
  asset: ["management_status", "availability_status", "operating_system"],
};
const area = "min-h-20 w-full rounded-md border bg-background p-2 text-sm";

const split = (value: FormDataEntryValue | null, separator: RegExp) =>
  String(value ?? "")
    .split(separator)
    .map((part) => part.trim())
    .filter(Boolean);

/** Reads the fields below into the body that the API expects. */
export function readRule(form: FormData) {
  const check = form.get("check") as Check;
  const rule = {
    compliance: () => ({ check, field: form.get("field"), allowed: split(form.get("allowed"), /,/) }),
    asset: () => ({ check, field: form.get("field"), allowed: split(form.get("allowed"), /,/) }),
    configuration: () => ({
      check,
      must_contain: split(form.get("must_contain"), /\n/),
      must_not_contain: split(form.get("must_not_contain"), /\n/),
    }),
    software: () => ({ check, product: form.get("product"), minimum_version: form.get("minimum_version") }),
  }[check]();
  return {
    rule,
    applicability: { asset_types: form.getAll("asset_types"), zone_types: form.getAll("zone_types") },
    default_severity: form.get("default_severity"),
    change_summary: String(form.get("change_summary") ?? "").trim() || null,
  };
}

export function RuleFields() {
  const [check, setCheck] = useState<Check>("compliance");
  return (
    <div className="grid gap-3 sm:grid-cols-2">
      <label className="space-y-1">
        <span>What to check</span>
        <Select name="check" value={check} onChange={(event) => setCheck(event.target.value as Check)}>
          {Object.entries(CHECKS).map(([value, text]) => (
            <option key={value} value={value}>
              {text}
            </option>
          ))}
        </Select>
      </label>
      <label className="space-y-1">
        <span>Severity of a failure</span>
        <Select name="default_severity" defaultValue="medium">
          {SEVERITIES.map((value) => (
            <option key={value} value={value}>
              {label(value)}
            </option>
          ))}
        </Select>
      </label>
      {FIELDS[check] && (
        <>
          <label className="space-y-1">
            <span>Detail</span>
            <Select name="field" key={check}>
              {FIELDS[check].map((value) => (
                <option key={value} value={value}>
                  {label(value)}
                </option>
              ))}
            </Select>
          </label>
          <label className="space-y-1">
            <span>Accepted values, separated by commas</span>
            <Input name="allowed" required placeholder="enabled" />
          </label>
        </>
      )}
      {check === "configuration" && (
        <>
          <label className="space-y-1">
            <span>Required lines, one per line</span>
            <textarea name="must_contain" className={area} />
          </label>
          <label className="space-y-1">
            <span>Forbidden lines, one per line</span>
            <textarea name="must_not_contain" className={area} placeholder="service telnet" />
          </label>
        </>
      )}
      {check === "software" && (
        <>
          <label className="space-y-1">
            <span>Product</span>
            <Input name="product" required maxLength={255} />
          </label>
          <label className="space-y-1">
            <span>Oldest accepted version</span>
            <Input name="minimum_version" required pattern="v?[0-9]+(\.[0-9]+)*" placeholder="130.0" />
          </label>
        </>
      )}
      <Choices name="asset_types" title="Only these asset types (none selected: all)" values={ASSET_TYPES} />
      <Choices name="zone_types" title="Only these zones (none selected: all)" values={ZONE_TYPES} />
      <label className="space-y-1 sm:col-span-2">
        <span>Summary of the change (optional)</span>
        <Input name="change_summary" maxLength={2000} />
      </label>
    </div>
  );
}

function Choices({ name, title, values }: { name: string; title: string; values: string[] }) {
  return (
    <fieldset>
      <legend className="mb-1">{title}</legend>
      <div className="flex max-h-32 flex-wrap gap-x-4 gap-y-1 overflow-y-auto rounded-md border p-2">
        {values.map((value) => (
          <label key={value} className="flex items-center gap-1.5">
            <input type="checkbox" name={name} value={value} className="accent-primary" />
            {label(value)}
          </label>
        ))}
      </div>
    </fieldset>
  );
}
