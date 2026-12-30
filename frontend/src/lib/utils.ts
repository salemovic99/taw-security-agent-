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

/** The end of a chosen day in Riyadh (UTC+3 all year), as the API expects it. */
export function endOfDay(date: string) {
  return `${date}T23:59:59+03:00`;
}

/** The API sends UTC. The interface always shows Riyadh time. */
export function formatDate(value: string | null) {
  return value ? dateTime.format(new Date(value)) : "Never";
}
