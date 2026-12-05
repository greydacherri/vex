// One signing flow at a time. Held from "Sign" until the updated kit (leaf marked revealed) has
// been stored in the session, so two flows can never pick the same leaf from the same kit, and a
// flow whose session was replaced (closed, reopened, rotated, migrated) can never overwrite it.
export class SigningBusyError extends Error {
  constructor(msg = 'Another signature is in progress. Finish or cancel it first.') { super(msg); this.name = 'SigningBusyError'; }
}
export class StaleSessionError extends Error {
  constructor(msg = 'The open vault changed while signing. Nothing was recorded; start again.') { super(msg); this.name = 'StaleSessionError'; }
}

export class SigningLock {
  #holder = null;

  get busy() { return this.#holder !== null; }

  /** Returns a token for `session`; throws SigningBusyError if a flow already holds the lock. */
  acquire(session) {
    if (this.#holder) throw new SigningBusyError();
    const token = Object.freeze({ session });
    this.#holder = token;
    return token;
  }

  /** Throws unless `token` still holds the lock and its session is still the current one. */
  check(token, currentSession) {
    if (this.#holder !== token) throw new SigningBusyError('This signing flow no longer holds the lock.');
    if (!currentSession || currentSession !== token.session) throw new StaleSessionError();
  }

  /** Releases only if `token` is the holder (a stale token cannot free someone else's lock). */
  release(token) {
    if (this.#holder === token) this.#holder = null;
  }
}
