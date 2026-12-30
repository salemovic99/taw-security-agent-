import { expect, test, type Page } from "@playwright/test";

// Needs the running worker: the mock integrations are synchronized within about a minute of seeding.

async function signIn(page: Page, label: string) {
  await page.goto("/login");
  await page.getByLabel("Synthetic user").selectOption({ label });
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "My access" })).toBeVisible();
}

test.beforeAll(async ({ browser }) => {
  test.setTimeout(180_000);
  const page = await browser.newPage();
  await signIn(page, "Auditor");
  await expect(async () => {
    await page.goto("/assets");
    await expect(page.getByRole("link", { name: "HQ File Server" })).toBeVisible({ timeout: 3_000 });
    await expect(page.getByRole("link", { name: "HQ Gateway" })).toBeVisible({ timeout: 3_000 });
  }).toPass({ timeout: 150_000, intervals: [5_000] });
  await page.close();
});

test("the inventory can be searched and leads to details", async ({ page }) => {
  await signIn(page, "Security Analyst");
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Asset inventory" }).click();
  await page.getByRole("searchbox").fill("core switch");
  await expect(page.getByRole("link", { name: "HQ Gateway" })).toHaveCount(0);
  await page.getByRole("link", { name: "HQ Core Switch" }).click();
  const sources = page.getByRole("region", { name: "Sources" });
  await expect(sources.getByText("UniFi Network (mock)")).toBeVisible();
  await expect(sources.getByText("Zabbix (mock)")).toBeVisible();
});

test("the inventory can be exported", async ({ page }) => {
  await signIn(page, "Auditor");
  await page.goto("/assets");
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export CSV" }).click();
  expect((await download).suggestedFilename()).toBe("assets.csv");
});

test("inferred connections are marked and only some roles can review them", async ({ page }) => {
  await signIn(page, "Auditor");
  await page.goto("/topology");
  await expect(page.getByRole("cell", { name: "Inferred" }).first()).toBeVisible();
  await expect(page.getByRole("cell", { name: "Observed" }).first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Confirm" })).toHaveCount(0);
});

test("a VLAN cannot be used twice in a site", async ({ page }) => {
  await signIn(page, "IT Technician");
  await page.goto("/zones");
  await page.getByRole("button", { name: "Add zone" }).click();
  const form = page.getByRole("region", { name: "New zone" });
  await form.getByLabel("Site").selectOption({ label: "Headquarters (synthetic)" });
  await form.getByLabel("Name").fill("Duplicate");
  await form.getByLabel("Type").selectOption({ label: "Guest" });
  await form.getByLabel("VLAN").fill("10");
  await form.getByRole("button", { name: "Save" }).click();
  await expect(form.getByRole("alert")).toContainText("VLAN 10 is already used");
});

test("an administrator can request a synchronization", async ({ page }) => {
  await signIn(page, "Administrator");
  await page.goto("/integrations");
  await page.getByRole("button", { name: "Synchronize UniFi Network (mock)" }).click();
  await expect(page.getByText("The synchronization was requested.")).toBeVisible();
});
