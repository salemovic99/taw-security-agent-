import { expect, test, type Page } from "@playwright/test";

// These tests do not need a language model: they check the pages, not the answers.

async function signIn(page: Page, label: string) {
  await page.goto("/login");
  await page.getByLabel("Synthetic user").selectOption({ label });
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "My access" })).toBeVisible();
}

test("an auditor reads documents but cannot use the AI", async ({ page }) => {
  await signIn(page, "Auditor");
  await expect(page.getByRole("link", { name: "AI security analyst" })).toHaveCount(0);
  await page.goto("/knowledge");
  await page.getByRole("button", { name: "Open Switch management standard (synthetic)" }).click();
  await expect(page.getByText("Telnet is not permitted")).toBeVisible();
  await expect(page.getByRole("button", { name: "Add document" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Retire document" })).toHaveCount(0);
});

test("a document cannot be approved by its author", async ({ page }) => {
  await signIn(page, "Administrator");
  await page.goto("/knowledge");
  await page.getByRole("button", { name: "Add document" }).click();
  const form = page.getByRole("region", { name: "New document" });
  const title = `Demo document ${Date.now()}`;
  await form.getByLabel("Title", { exact: true }).fill(title);
  await form.getByLabel("Text", { exact: true }).fill("Example text");
  await form.getByRole("button", { name: "Save draft" }).click();
  await page.getByRole("searchbox").fill(title);
  await page.getByRole("button", { name: `Open ${title}` }).click();
  await expect(page.getByText("Somebody else must approve your document.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Approve", exact: true })).toHaveCount(0);
});

test("an analyst can start a conversation", async ({ page }) => {
  await signIn(page, "Security Analyst");
  await page.goto("/analyst");
  await page.getByRole("button", { name: "New conversation", exact: true }).first().click();
  await expect(page.getByLabel("Your question")).toBeVisible();
  await expect(page.getByRole("button", { name: "Review network policies" })).toBeVisible();
});
