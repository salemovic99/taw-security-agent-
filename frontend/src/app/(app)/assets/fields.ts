import type { Field } from "@/components/record-form";
import { ASSET_TYPES, options } from "@/lib/labels";

/** Decided by people. Synchronization never changes these after a device is created. */
export const MANAGED_FIELDS: Field[] = [
  { name: "display_name", label: "Name", required: true },
  { name: "asset_type", label: "Type", required: true, options: options(ASSET_TYPES) },
  { name: "asset_tag", label: "Asset tag", maxLength: 100 },
  { name: "criticality", label: "Criticality", type: "number", min: 0, max: 100, hint: "0 to 100, where 100 is vital" },
  { name: "lifecycle_status", label: "Lifecycle", options: options(["planned", "in_use", "spare", "retired"]) },
  { name: "physical_location", label: "Location" },
];

/** Maintained by integrations, once one reports the device. */
export const TECHNICAL_FIELDS: Field[] = [
  { name: "hostname", label: "Hostname", maxLength: 255 },
  { name: "primary_ip", label: "IP address", placeholder: "192.0.2.10" },
  { name: "primary_mac", label: "MAC address", placeholder: "00:00:5e:00:53:01" },
  { name: "vendor", label: "Vendor", maxLength: 100 },
  { name: "model", label: "Model" },
  { name: "serial_number", label: "Serial number" },
  { name: "operating_system", label: "Operating system", maxLength: 100 },
  { name: "os_version", label: "OS version", maxLength: 100 },
  { name: "firmware_version", label: "Firmware version", maxLength: 100 },
];
