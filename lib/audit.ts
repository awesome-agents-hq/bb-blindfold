// Append-only (bounded) journal of every vault action. It records handles and
// actions, never values. It covers all entry points: tool, CLI and form.

export type AuditAction =
  | "store"
  | "use"
  | "deny"
  | "approve"
  | "unlock"
  | "lock"
  | "unlock-failed"
  | "create-vault";

export interface AuditEntry {
  at: string;
  action: AuditAction;
  threadId?: string;
  handles?: string[];
  /** Short non-secret context, for example the program name of a command. */
  detail?: string;
}

export interface KeyValueStore {
  get<T>(key: string): Promise<T | undefined | null>;
  set(key: string, value: unknown): Promise<void>;
}

const KEY = "audit";
const MAX_ENTRIES = 1000;

export class AuditLog {
  private readonly kv: KeyValueStore;
  private tail: Promise<unknown> = Promise.resolve();

  constructor(kv: KeyValueStore) {
    this.kv = kv;
  }

  record(entry: Omit<AuditEntry, "at">): Promise<void> {
    const write = async () => {
      const current = (await this.kv.get<AuditEntry[]>(KEY)) ?? [];
      current.push({ at: new Date().toISOString(), ...entry });
      await this.kv.set(KEY, current.slice(-MAX_ENTRIES));
    };
    const next = this.tail.then(write, write);
    this.tail = next.catch(() => {});
    return next;
  }

  async recent(limit: number): Promise<AuditEntry[]> {
    const current = (await this.kv.get<AuditEntry[]>(KEY)) ?? [];
    return current.slice(-limit);
  }
}
