import { expect, test, type Page } from "@playwright/test";

async function signIn(page: Page, label: string) {
  await page.goto("/login");
  await page.getByLabel("Synthetic user").selectOption({ label });
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "My access" })).toBeVisible();
}

test("a visitor is sent to the login page and back", async ({ page }) => {
  await page.goto("/users");
  await expect(page).toHaveURL(/\/login\?next=%2Fusers/);
  await page.getByLabel("Synthetic user").selectOption({ label: "Administrator" });
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Users" })).toBeVisible();
});

test("the login page never leaves this site", async ({ page, baseURL }) => {
  await page.goto("/login?next=https://example.com/");
  await page.getByLabel("Synthetic user").selectOption({ label: "Auditor" });
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).toHaveURL(`${baseURL}/`);
});

test("a user without a role sees how to get access", async ({ page }) => {
  await signIn(page, "User without a role");
  await expect(page.getByText("You do not have a role yet")).toBeVisible();
  await expect(page.getByRole("link", { name: "Users" })).toHaveCount(0);
});

test("an administrator grants and removes a role", async ({ page }) => {
  await signIn(page, "Administrator");
  await page.getByRole("link", { name: "Users" }).click();
  await page.getByRole("button", { name: "Show access of no.access@example.test" }).click();
  const panel = page.getByRole("region", { name: "Access of no.access@example.test" });
  await panel.getByLabel("Role").selectOption({ label: "IT Technician" });
  await panel.getByLabel("Site").selectOption({ label: "Headquarters (synthetic)" });
  await panel.getByRole("button", { name: "Add role" }).click();
  const remove = panel.getByRole("button", { name: "Remove IT Technician" });
  await expect(remove).toBeVisible();

  page.once("dialog", (dialog) => dialog.accept());
  await remove.click();
  await expect(panel.getByText("No roles, so no access.")).toBeVisible();
});

test("an auditor can look but not change", async ({ page }) => {
  await signIn(page, "Auditor");
  await page.getByRole("link", { name: "Roles and permissions" }).click();
  await expect(page.getByRole("button", { name: "Administrator" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Create role" })).toHaveCount(0);
});

test("signing out ends the session", async ({ page }) => {
  await signIn(page, "Auditor");
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page).toHaveURL(/\/login/);
  await page.goto("/");
  await expect(page).toHaveURL(/\/login/);
});
