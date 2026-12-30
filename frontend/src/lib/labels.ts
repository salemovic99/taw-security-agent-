const SPECIAL: Record<string, string> = {
  access_point: "Access point",
  cctv: "CCTV",
  cctv_camera: "CCTV camera",
  iot_device: "IoT device",
  ip_phone: "IP phone",
  nas: "NAS",
  nvr: "NVR",
  pbx: "PBX",
  ups: "UPS",
};

/** Turns a stored value such as "not_applicable" into text. Missing values are said to be unknown. */
export function label(value: string | null | undefined) {
  if (!value) return "Unknown";
  const text = value.replaceAll("_", " ");
  return SPECIAL[value] ?? text.charAt(0).toUpperCase() + text.slice(1);
}

export const ASSET_TYPES = [
  "gateway",
  "firewall",
  "switch",
  "access_point",
  "desktop",
  "laptop",
  "server",
  "virtual_machine",
  "printer",
  "ip_phone",
  "pbx",
  "cctv_camera",
  "nvr",
  "nas",
  "iot_device",
  "ups",
  "unknown_device",
];
export const ZONE_TYPES = ["corporate", "wireless", "cctv", "voice", "guest", "server", "management"];

export const SEVERITIES = ["critical", "high", "medium", "low", "informational"];
export const RISK_LEVELS = ["critical", "high", "medium", "low"];
export const FINDING_STATUSES = [
  "new",
  "in_review",
  "confirmed",
  "remediation_planned",
  "in_progress",
  "awaiting_validation",
  "resolved",
  "false_positive",
  "risk_accepted",
  "reopened",
];

export const options = (values: string[]) => values.map((value) => ({ value, label: label(value) }));
