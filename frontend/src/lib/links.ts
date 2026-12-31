import type { Metric } from "@/lib/api";

const PAGES: Record<string, string> = {
  "/assets": "/assets",
  "/findings": "/findings",
  "/vulnerability-matches": "/vulnerabilities",
  "/endpoint-compliance": "/compliance",
  "/security-evaluations": "/evaluations",
  "/remediation-tasks": "/remediation",
  "/risk-exceptions": "/exceptions",
  "/integrations": "/integrations",
};

/** The page that lists exactly the records that a number counts. */
export function metricHref(metric: Metric) {
  return `${PAGES[metric.resource]}?${new URLSearchParams(metric.params)}`;
}
