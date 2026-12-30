import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

const dateTime = new Intl.DateTimeFormat("en-GB", {
  dateStyle: "medium",
  timeStyle: "short",
  timeZone: "Asia/Riyadh",
});

/** The API sends UTC. The interface always shows Riyadh time. */
export function formatDate(value: string | null) {
  return value ? dateTime.format(new Date(value)) : "Never";
}
