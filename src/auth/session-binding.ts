/**
 * Binds an MCP session id to the token subject that opened it.
 *
 * A session id is a bearer credential of sorts: whoever presents it reaches
 * the session's transport. In oauth mode every request also carries a token,
 * so the server can check that the token's subject is the one that created
 * the session. The table is bounded; when it overflows, the oldest entries
 * are dropped and their sessions become "unbound" — they are re-bound by the
 * next caller, never attributed to someone else.
 */
export type BindingCheck = 'ok' | 'mismatch' | 'unbound';

export class SessionBinding {
  private readonly subjects = new Map<string, string>();

  constructor(private readonly maxEntries: number = 1000) {
    if (!Number.isInteger(maxEntries) || maxEntries < 1) {
      throw new Error('SessionBinding maxEntries must be a positive integer');
    }
  }

  bind(sessionId: string, sub: string): void {
    // Re-insert so the entry moves to the end of the eviction order.
    this.subjects.delete(sessionId);
    this.subjects.set(sessionId, sub);
    while (this.subjects.size > this.maxEntries) {
      const oldest = this.subjects.keys().next().value;
      if (oldest === undefined) break;
      this.subjects.delete(oldest);
    }
  }

  check(sessionId: string, sub: string): BindingCheck {
    const bound = this.subjects.get(sessionId);
    if (bound === undefined) return 'unbound';
    return bound === sub ? 'ok' : 'mismatch';
  }

  release(sessionId: string): void {
    this.subjects.delete(sessionId);
  }

  get size(): number {
    return this.subjects.size;
  }
}
