import { expect, test, type Page } from "@playwright/test";

async function signIn(page: Page, label: string) {
  await page.goto("/login");
  await page.getByLabel("Synthetic user").selectOption({ label });
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("button", { name: "Sign out" })).toBeVisible();
}

test("a number on the overview opens the records it counts", async ({ page }) => {
  await signIn(page, "Security Analyst");
  const tile = page.getByRole("link", { name: /^Open findings \d+$/ });
  const count = (await tile.innerText()).match(/\d+/)?.[0];
  await tile.click();
  await expect(page).toHaveURL(/\/findings\?status=open/);
  await expect(page.getByText(`of ${count}`, { exact: false }).first()).toBeVisible();
});

test("a filter from a link is visible and can be removed", async ({ page }) => {
  await signIn(page, "Security Analyst");
  await page.goto("/evaluations?category=network");
  await page.getByRole("button", { name: "Remove filter Category: Network" }).click();
  await expect(page.getByRole("button", { name: /^Remove filter/ })).toHaveCount(0);
});

test("the search finds a device", async ({ page }) => {
  await signIn(page, "Security Analyst");
  await page.getByRole("textbox", { name: "Search everything" }).fill("core switch");
  await page.getByRole("button", { name: "Start search" }).click();
  await page.getByRole("region", { name: "Assets" }).getByRole("link", { name: "HQ Core Switch" }).click();
  await expect(page).toHaveURL(/\/assets\//);
});

test("a report can be created and downloaded", async ({ page }) => {
  await signIn(page, "Security Analyst");
  await page.goto("/reports");
  await page.getByLabel("Report", { exact: true }).selectOption({ label: "Asset Inventory Report" });
  await page.getByRole("button", { name: "Create report" }).click();
  const link = page.getByRole("link", { name: "Download Asset Inventory Report as PDF" }).first();
  await expect(link).toBeVisible({ timeout: 30_000 });
  const download = page.waitForEvent("download");
  await link.click();
  expect((await download).suggestedFilename()).toMatch(/^asset-inventory-.*\.pdf$/);
});

test("only auditors and administrators see the audit log", async ({ page }) => {
  await signIn(page, "Security Analyst");
  await expect(page.getByRole("link", { name: "Audit log" })).toHaveCount(0);
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page).toHaveURL(/\/login/);
  await signIn(page, "Auditor");
  await page.getByRole("link", { name: "Audit log" }).click();
  await expect(page.getByRole("heading", { name: "Audit log" })).toBeVisible();
  await expect(page.getByText("auth.", { exact: false }).first()).toBeVisible();
});
