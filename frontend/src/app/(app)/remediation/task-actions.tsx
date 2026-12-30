"use client";

import { Button, ErrorMessage } from "@/components/ui";
import { useAction } from "@/components/use-action";
import { api, type Task } from "@/lib/api";

const WORDS: Record<string, string> = {
  completed: "Mark as done",
  verified: "Verify",
  cancelled: "Cancel task",
};

/** Buttons for the changes that the API allows this user to make. */
export function TaskActions({ task, onChanged }: { task: Task; onChanged: () => void }) {
  const action = useAction(onChanged);

  function change(status: string) {
    let comment: string | null = null;
    if (status === "cancelled") {
      comment = window.prompt("Why is this task cancelled? (at least 5 characters)");
      if (!comment) return;
    }
    void action.run(() => api(`/remediation-tasks/${task.id}/status`, "POST", { status, comment }));
  }

  return (
    <div className="flex flex-wrap gap-2">
      {task.allowed_changes.map((status) => {
        const text = status === "in_progress" ? (task.status === "completed" ? "Send back" : "Start") : WORDS[status];
        return (
          <Button
            key={status}
            size="sm"
            variant="outline"
            disabled={action.busy}
            aria-label={`${text}: ${task.title}`}
            onClick={() => change(status)}
          >
            {text}
          </Button>
        );
      })}
      {action.error && <ErrorMessage error={action.error} />}
    </div>
  );
}
