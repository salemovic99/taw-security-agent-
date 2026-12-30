import { ShieldCheck } from "lucide-react";

import { LoginForm } from "@/app/login/login-form";
import { Card } from "@/components/ui";

type Search = Promise<Record<string, string | string[] | undefined>>;

export default async function LoginPage({ searchParams }: { searchParams: Search }) {
  const { next, error } = await searchParams;
  return (
    <main className="grid min-h-screen place-items-center p-4">
      <Card className="w-full max-w-sm p-6">
        <ShieldCheck className="size-8 text-primary" aria-hidden />
        <h1 className="mt-4 text-xl font-semibold">TAW Guardian AI</h1>
        <p className="mt-1 mb-6 text-sm text-muted-foreground">Network security posture for Tawabel IT.</p>
        <LoginForm
          next={typeof next === "string" ? next : "/"}
          error={typeof error === "string" ? error : undefined}
        />
      </Card>
    </main>
  );
}
