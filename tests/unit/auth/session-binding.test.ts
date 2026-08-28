import { describe, it, expect } from 'vitest';
import { SessionBinding } from '../../../src/auth/session-binding';

describe('SessionBinding', () => {
  it('binds a session to a subject and verifies it (T1)', () => {
    const b = new SessionBinding();
    b.bind('s1', 'alice');
    expect(b.check('s1', 'alice')).toBe('ok');
    expect(b.check('s1', 'bob')).toBe('mismatch');
  });

  it('reports unknown sessions as unbound, never as a mismatch (T2)', () => {
    const b = new SessionBinding();
    expect(b.check('nope', 'alice')).toBe('unbound');
  });

  it('release forgets the session', () => {
    const b = new SessionBinding();
    b.bind('s1', 'alice');
    b.release('s1');
    expect(b.check('s1', 'alice')).toBe('unbound');
    expect(b.size).toBe(0);
  });

  it('is bounded and evicts the oldest entries first (T3)', () => {
    const b = new SessionBinding(3);
    b.bind('s1', 'a');
    b.bind('s2', 'b');
    b.bind('s3', 'c');
    b.bind('s4', 'd');
    expect(b.size).toBe(3);
    expect(b.check('s1', 'a')).toBe('unbound');
    expect(b.check('s4', 'd')).toBe('ok');
  });

  it('re-binding moves a session to the newest position', () => {
    const b = new SessionBinding(2);
    b.bind('s1', 'a');
    b.bind('s2', 'b');
    b.bind('s1', 'a'); // refresh
    b.bind('s3', 'c'); // evicts s2, not s1
    expect(b.check('s1', 'a')).toBe('ok');
    expect(b.check('s2', 'b')).toBe('unbound');
  });

  it('eviction never attributes a session to someone else (T4)', () => {
    const b = new SessionBinding(1);
    b.bind('s1', 'alice');
    b.bind('s2', 'bob'); // evicts s1
    // s1 is now unbound; bob asking about s1 is "unbound", not "ok".
    expect(b.check('s1', 'bob')).toBe('unbound');
    expect(b.check('s2', 'alice')).toBe('mismatch');
  });

  it('rejects a nonsensical bound', () => {
    expect(() => new SessionBinding(0)).toThrow();
    expect(() => new SessionBinding(1.5)).toThrow();
  });
});
