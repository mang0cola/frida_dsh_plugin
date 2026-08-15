import type { ScriptEvent } from './types.js'

interface Waiter {
  resolve: () => void
  timer?: ReturnType<typeof setTimeout>
  signal?: AbortSignal
  onAbort?: () => void
}

/** Bounded cursor-based buffer for potentially high-volume Frida messages. */
export class EventBuffer {
  readonly #capacity: number
  readonly #items: ScriptEvent[] = []
  readonly #waiters = new Set<Waiter>()
  #nextSeq = 1
  #closed = false

  constructor(capacity: number) {
    this.#capacity = capacity
  }

  get cursor(): number {
    return this.#nextSeq - 1
  }

  push(event: Omit<ScriptEvent, 'seq'>): ScriptEvent {
    const item: ScriptEvent = { seq: this.#nextSeq++, ...event }
    this.#items.push(item)
    if (this.#items.length > this.#capacity) this.#items.shift()
    this.#wakeWaiters()
    return item
  }

  async read(cursor: number, limit: number, waitMs: number, signal?: AbortSignal): Promise<{
    events: ScriptEvent[]
    nextCursor: number
    droppedCount: number
  }> {
    this.#validateRead(cursor, limit, waitMs)
    let result = this.#snapshot(cursor, limit)
    if (result.events.length === 0 && waitMs > 0 && !this.#closed) {
      await this.#wait(waitMs, signal)
      result = this.#snapshot(cursor, limit)
    }
    return result
  }

  close(): void {
    this.#closed = true
    this.#wakeWaiters()
  }

  #snapshot(cursor: number, limit: number) {
    const earliest = this.#items[0]?.seq ?? this.#nextSeq
    const droppedCount = Math.max(0, earliest - (cursor + 1))
    const events = this.#items.filter(item => item.seq > cursor).slice(0, limit)
    const nextCursor = events.at(-1)?.seq ?? Math.max(cursor, earliest - 1)
    return { events: [...events], nextCursor, droppedCount }
  }

  #validateRead(cursor: number, limit: number, waitMs: number): void {
    if (!Number.isSafeInteger(cursor) || cursor < 0) throw new Error('cursor must be a non-negative integer')
    if (!Number.isSafeInteger(limit) || limit <= 0 || limit > this.#capacity) {
      throw new Error(`limit must be an integer between 1 and ${this.#capacity}`)
    }
    if (!Number.isSafeInteger(waitMs) || waitMs < 0 || waitMs > 30_000) {
      throw new Error('waitMs must be an integer between 0 and 30000')
    }
  }

  #wait(waitMs: number, signal?: AbortSignal): Promise<void> {
    if (signal?.aborted) return Promise.reject(new Error('tool call aborted'))
    return new Promise<void>((resolve, reject) => {
      const waiter: Waiter = { resolve }
      const finish = () => {
        this.#deleteWaiter(waiter)
        resolve()
      }
      waiter.resolve = finish
      waiter.timer = setTimeout(finish, waitMs)
      if (signal !== undefined) {
        waiter.signal = signal
        waiter.onAbort = () => {
          this.#deleteWaiter(waiter)
          reject(new Error('tool call aborted'))
        }
        signal.addEventListener('abort', waiter.onAbort, { once: true })
      }
      this.#waiters.add(waiter)
    })
  }

  #deleteWaiter(waiter: Waiter): void {
    if (!this.#waiters.delete(waiter)) return
    if (waiter.timer !== undefined) clearTimeout(waiter.timer)
    if (waiter.signal !== undefined && waiter.onAbort !== undefined) {
      waiter.signal.removeEventListener('abort', waiter.onAbort)
    }
  }

  #wakeWaiters(): void {
    for (const waiter of [...this.#waiters]) waiter.resolve()
  }
}
