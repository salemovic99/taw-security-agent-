"use client";

import { useState, type FormEvent } from "react";

import { TaskActions } from "@/app/(app)/remediation/task-actions";
import { useSession } from "@/components/session";
import { LevelBadge } from "@/components/status";
import { Button, Card, ErrorMessage, Input, Loading, Select } from "@/components/ui";
import { useAction } from "@/components/use-action";
import { api, useApi, type Finding, type Page, type Person, type Task } from "@/lib/api";
import { label, RISK_LEVELS } from "@/lib/labels";
import { endOfDay, formatDate } from "@/lib/utils";

type Props = { finding: Finding; onChanged: () => void };

export function TaskPanel({ finding, onChanged }: Props) {
  const { canInSite } = useSession();
  const tasks = useApi<Page<Task>>(`/remediation-tasks?finding_id=${finding.id}&limit=50`);
  const [adding, setAdding] = useState(false);
  const mayAdd =
    canInSite("remediation:manage", finding.site_id) &&
    ["confirmed", "remediation_planned", "in_progress"].includes(finding.status);
  const refresh = () => {
    tasks.reload();
    onChanged();
  };

  return (
    <Card aria-label="Remediation" className="space-y-3">
      <h2 className="font-medium">Remediation tasks</h2>
      {tasks.error && <ErrorMessage error={tasks.error} onRetry={tasks.reload} />}
      {!tasks.data && !tasks.error && <Loading />}
      {tasks.data?.items.length === 0 && <p className="text-muted-foreground">No tasks.</p>}
      <ul className="space-y-3">
        {tasks.data?.items.map((task) => (
          <li key={task.id} className="space-y-1">
            <p>
              <span className="mr-2 font-medium">{task.title}</span>
              <LevelBadge value={task.priority} />
            </p>
            <p className="text-muted-foreground">
              {task.task_code}, {label(task.status).toLowerCase()}, {task.assigned_name ?? "not assigned"}
              {task.due_at && `, due ${formatDate(task.due_at)}`}
            </p>
            <TaskActions task={task} onChanged={refresh} />
          </li>
        ))}
      </ul>
      {mayAdd &&
        (adding ? (
          <TaskForm
            finding={finding}
            onDone={() => {
              setAdding(false);
              refresh();
            }}
          />
        ) : (
          <Button size="sm" variant="outline" onClick={() => setAdding(true)}>
            Add task
          </Button>
        ))}
    </Card>
  );
}

function TaskForm({ finding, onDone }: { finding: Finding; onDone: () => void }) {
  const people = useApi<Person[]>(`/remediation-assignees?site_id=${finding.site_id}`);
  const action = useAction(onDone);

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const text = (name: string) => String(form.get(name) ?? "").trim() || null;
    const due = text("due");
    void action.run(() =>
      api("/remediation-tasks", "POST", {
        finding_id: finding.id,
        title: text("title"),
        recommended_action: text("action"),
        assigned_to: text("person"),
        priority: text("priority"),
        change_ticket_reference: text("ticket"),
        due_at: due && endOfDay(due),
      }),
    );
  }

  return (
    <form onSubmit={submit} className="grid gap-2 border-t pt-3 sm:grid-cols-2" aria-label="New task">
      {(action.error ?? people.error) && <ErrorMessage error={(action.error ?? people.error)!} />}
      <Input name="title" aria-label="Task title" placeholder="Title" required maxLength={255} className="sm:col-span-2" />
      <Input name="action" aria-label="Recommended action" placeholder="Recommended action" maxLength={5000} className="sm:col-span-2" />
      <Select name="person" aria-label="Assigned to" defaultValue="">
        <option value="">Not assigned</option>
        {people.data?.map((person) => (
          <option key={person.id} value={person.id}>
            {person.display_name ?? person.email}
          </option>
        ))}
      </Select>
      <Select name="priority" aria-label="Priority" defaultValue="medium">
        {RISK_LEVELS.map((level) => (
          <option key={level} value={level}>
            {label(level)}
          </option>
        ))}
      </Select>
      <Input name="due" type="date" aria-label="Task due date" />
      <Input name="ticket" aria-label="Change ticket" placeholder="Change ticket" maxLength={100} />
      <Button type="submit" disabled={action.busy}>
        Save task
      </Button>
    </form>
  );
}
