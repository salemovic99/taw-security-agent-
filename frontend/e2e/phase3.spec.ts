import { expect, test, type Page } from "@playwright/test";

// Needs the running worker: findings appear a few minutes after seeding.

async function signIn(page: Page, label: string) {
  await page.goto("/login");
  await page.getByLabel("Synthetic user").selectOption({ label });
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "My access" })).toBeVisible();
}

const TELNET = "Telnet must be disabled on switches";

test.beforeAll(async ({ browser }) => {
  test.setTimeout(400_000);
  const page = await browser.newPage();
  await signIn(page, "Auditor");
  await expect(async () => {
    await page.goto("/findings");
    await expect(page.getByRole("link", { name: TELNET })).toBeVisible({ timeout: 3_000 });
  }).toPass({ timeout: 360_000, intervals: [10_000] });
  await page.close();
});

test("an auditor sees a finding but cannot change it", async ({ page }) => {
  await signIn(page, "Auditor");
  await page.goto("/findings");
  await page.getByRole("link", { name: TELNET }).click();
  await expect(page.getByRole("region", { name: "Risk" }).getByText("Asset criticality")).toBeVisible();
  await expect(page.getByText("You cannot change the status now.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Add task" })).toHaveCount(0);
});

test("an analyst comments on a finding", async ({ page }) => {
  await signIn(page, "Security Analyst");
  await page.goto("/findings");
  await page.getByRole("link", { name: TELNET }).click();
  const comments = page.getByRole("region", { name: "Comments" });
  const text = `Checked ${Date.now()}`;
  await comments.getByLabel("New comment").fill(text);
  await comments.getByRole("button", { name: "Add" }).click();
  await expect(comments.getByText(text)).toBeVisible();
});

test("a policy cannot be published by its author", async ({ page }) => {
  await signIn(page, "Administrator");
  await page.goto("/policies");
  await page.getByRole("button", { name: "Add policy" }).click();
  const form = page.getByRole("region", { name: "New policy" });
  const name = `Demo policy ${Date.now()}`;
  await form.getByLabel("Name", { exact: true }).fill(name);
  await form.getByLabel("Code", { exact: true }).fill(`DEMO-${Date.now()}`);
  await form.getByLabel("Accepted values, separated by commas").fill("compliant");
  await form.getByRole("button", { name: "Save draft" }).click();
  await page.getByRole("searchbox").fill(name);
  await page.getByRole("button", { name: `Versions of ${name}` }).click();
  await expect(page.getByText("Somebody else must approve your version.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Approve and publish" })).toHaveCount(0);
});

for (const [path, heading] of [
  ["/vulnerabilities", "Vulnerabilities"],
  ["/compliance", "Endpoint compliance"],
  ["/evaluations", "Security evaluations"],
  ["/risk", "Risk management"],
  ["/exceptions", "Risk exceptions"],
  ["/remediation", "Remediation tasks"],
]) {
  test(`${heading} opens without an error`, async ({ page }) => {
    await signIn(page, "Auditor");
    await page.goto(path);
    await expect(page.getByRole("heading", { name: heading })).toBeVisible();
    await expect(page.getByRole("table")).toBeVisible();
    await expect(page.getByRole("alert").filter({ hasText: /\w/ })).toHaveCount(0);
  });
}
