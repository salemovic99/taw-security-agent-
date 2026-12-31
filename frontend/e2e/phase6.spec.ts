import { expect, test } from "@playwright/test";

const ROLES = [
  "Administrator",
  "Security Analyst",
  "IT Technician",
  "IT Manager",
  "Risk Approver",
  "Auditor",
  "Management Viewer",
];

for (const role of ROLES) {
  test(`every page in the menu works for ${role}`, async ({ page }) => {
    test.setTimeout(180_000);
    const crashes: string[] = [];
    page.on("pageerror", (error) => crashes.push(`${page.url()}: ${error.message}`));
    await page.goto("/login");
    await page.getByLabel("Synthetic user").selectOption({ label: role });
    await page.getByRole("button", { name: "Sign in" }).click();
    const menu = page.getByRole("navigation", { name: "Main" });
    await expect(menu).toBeVisible();
    const targets = await menu
      .getByRole("link")
      .evaluateAll((links) => links.map((link) => link.getAttribute("href") ?? "/"));
    expect(targets.length).toBeGreaterThan(3);

    for (const target of targets) {
      const refused: string[] = [];
      const watch = (response: { status(): number; url(): string }) => {
        if (response.url().includes("/api/") && response.status() >= 400) {
          refused.push(`${target}: ${response.status()} ${new URL(response.url()).pathname}`);
        }
      };
      page.on("response", watch);
      await page.goto(target, { waitUntil: "networkidle" });
      await expect(page.getByRole("heading", { level: 1 }), target).toBeVisible();
      page.off("response", watch);
      // The menu must not lead to pages that ask for data the person may not see.
      expect(refused).toEqual([]);
    }
    expect(crashes).toEqual([]);
  });
}
