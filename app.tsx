// bb-plugin-secret-broker — frontend entry.
//
// One pendingInteraction renderer, "vault-form", shows the three forms the
// backend opens with bb.ui.requestInput: capture a secret, unlock or create the
// vault, and approve a command's use of secrets. Values typed here go to the
// plugin backend only. bb stores nothing but the short description the backend
// chooses, so the transcript never holds a value.
import { useState } from "react";
import type { FormEvent, ReactNode } from "react";
import { definePluginApp } from "@get-bb/plugin-sdk/app";
import type { PluginPendingInteractionProps } from "@get-bb/plugin-sdk/app";
import { z } from "zod";
import { Button } from "@/components/ui/button";
import { Icon } from "@/components/ui/icon";
import { Input } from "@/components/ui/input";

const payloadSchema = z.discriminatedUnion("kind", [
  z.object({
    kind: z.literal("capture"),
    name: z.string(),
    purpose: z.string(),
    hosts: z.array(z.string()),
    needsUnlock: z.boolean(),
    creating: z.boolean(),
    error: z.string().nullable(),
  }),
  z.object({
    kind: z.literal("unlock"),
    creating: z.boolean(),
    error: z.string().nullable(),
  }),
  z.object({
    kind: z.literal("approve"),
    handles: z.array(z.string()),
    command: z.string(),
    hosts: z.array(z.string()),
  }),
]);
type Payload = z.infer<typeof payloadSchema>;

/** Props that stop browsers and password managers from saving or filling the field. */
const NO_AUTOFILL = {
  autoComplete: "off",
  spellCheck: false,
  "data-1p-ignore": true,
  "data-lpignore": "true",
  "data-form-type": "other",
} as const;

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="flex flex-col gap-1 text-sm">
      <span className="text-muted-foreground">{label}</span>
      {children}
    </label>
  );
}

function Frame({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="flex flex-col gap-3 rounded-lg border border-border bg-card p-4">
      <div className="flex items-center gap-2 text-sm font-medium">
        <Icon name="Lock" className="size-4" />
        {title}
      </div>
      {children}
    </div>
  );
}

function ErrorLine({ message }: { message: string | null }) {
  return message === null ? null : (
    <p role="alert" className="text-sm text-destructive">
      {message}
    </p>
  );
}

function CaptureOrUnlockForm({
  payload,
  title,
  submit,
  cancel,
}: {
  payload: Extract<Payload, { kind: "capture" | "unlock" }>;
  title: string;
  submit: PluginPendingInteractionProps["submit"];
  cancel: PluginPendingInteractionProps["cancel"];
}) {
  const capture = payload.kind === "capture";
  const askMaster = capture ? payload.needsUnlock : true;
  const creating = payload.creating;
  const [value, setValue] = useState("");
  const [master, setMaster] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);

  const onSubmit = (event: FormEvent) => {
    event.preventDefault();
    setLocalError(null);
    if (capture && value === "") return setLocalError("Enter the secret value.");
    if (askMaster && master === "") return setLocalError("Enter the master password.");
    if (askMaster && creating && master !== confirm) return setLocalError("The passwords do not match.");
    setBusy(true);
    const answer = capture
      ? { value, ...(askMaster ? { masterPassword: master } : {}) }
      : { masterPassword: master };
    submit(answer).catch((cause: unknown) => {
      setBusy(false);
      setLocalError(cause instanceof Error ? cause.message : String(cause));
    });
  };

  return (
    <form onSubmit={onSubmit} autoComplete="off">
      <Frame title={title}>
        {capture ? (
          <p className="text-sm text-muted-foreground">
            {payload.purpose}
            {payload.hosts.length > 0 ? ` Intended for: ${payload.hosts.join(", ")}.` : ""} The agent never sees the
            value; it only gets <code>secret://{payload.name}</code>.
          </p>
        ) : creating ? (
          <p className="text-sm text-muted-foreground">
            No vault exists yet. Choose a master password. It is not stored anywhere, so keep it safe: without it the
            vault cannot be opened.
          </p>
        ) : null}
        {capture ? (
          <Field label="Secret value">
            <Input type="password" value={value} onChange={(e) => setValue(e.target.value)} autoFocus {...NO_AUTOFILL} />
          </Field>
        ) : null}
        {askMaster ? (
          <Field label={creating ? "New master password" : "Vault master password"}>
            <Input
              type="password"
              value={master}
              onChange={(e) => setMaster(e.target.value)}
              autoFocus={!capture}
              {...NO_AUTOFILL}
            />
          </Field>
        ) : null}
        {askMaster && creating ? (
          <Field label="Repeat the master password">
            <Input type="password" value={confirm} onChange={(e) => setConfirm(e.target.value)} {...NO_AUTOFILL} />
          </Field>
        ) : null}
        <ErrorLine message={localError ?? payload.error} />
        <div className="flex gap-2">
          <Button type="submit" disabled={busy}>
            {capture ? "Save securely" : creating ? "Create vault" : "Unlock"}
          </Button>
          <Button type="button" variant="ghost" disabled={busy} onClick={() => void cancel()}>
            Decline
          </Button>
        </div>
      </Frame>
    </form>
  );
}

function ApproveForm({
  payload,
  submit,
}: {
  payload: Extract<Payload, { kind: "approve" }>;
  submit: PluginPendingInteractionProps["submit"];
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const answer = (decision: "allow-once" | "allow-thread" | "deny") => {
    setBusy(true);
    submit({ decision }).catch((cause: unknown) => {
      setBusy(false);
      setError(cause instanceof Error ? cause.message : String(cause));
    });
  };
  return (
    <Frame title="Allow a command to use secrets?">
      <p className="text-sm text-muted-foreground">The agent wants to run this command with these secrets injected:</p>
      <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-all rounded-md bg-muted p-2 text-xs">
        {payload.command}
      </pre>
      <ul className="list-disc pl-5 text-sm">
        {payload.hosts.map((line) => (
          <li key={line}>
            <code>{line}</code>
          </li>
        ))}
      </ul>
      <p className="text-xs text-muted-foreground">
        Hosts are what you said the secret is for. They are shown for your judgement and not enforced yet. Read the
        command: a command can print a transformed value that output scrubbing will not catch.
      </p>
      <ErrorLine message={error} />
      <div className="flex flex-wrap gap-2">
        <Button disabled={busy} onClick={() => answer("allow-once")}>
          Allow once
        </Button>
        <Button variant="outline" disabled={busy} onClick={() => answer("allow-thread")}>
          Allow for this thread
        </Button>
        <Button variant="ghost" disabled={busy} onClick={() => answer("deny")}>
          Deny
        </Button>
      </div>
    </Frame>
  );
}

function VaultForm({ interaction, submit, cancel }: PluginPendingInteractionProps) {
  const parsed = payloadSchema.safeParse(interaction.payload);
  if (!parsed.success) {
    return (
      <Frame title="Secret Broker">
        <ErrorLine message="This request has an unexpected format. Decline it and ask the agent to try again." />
        <div>
          <Button variant="ghost" onClick={() => void cancel()}>
            Decline
          </Button>
        </div>
      </Frame>
    );
  }
  const payload = parsed.data;
  if (payload.kind === "approve") return <ApproveForm payload={payload} submit={submit} />;
  return <CaptureOrUnlockForm payload={payload} title={interaction.title} submit={submit} cancel={cancel} />;
}

export default definePluginApp((app) => {
  app.slots.pendingInteraction({ id: "vault-form", component: VaultForm });
});
