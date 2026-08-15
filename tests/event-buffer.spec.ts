import { describe, expect, it, vi } from 'vitest'
import { EventBuffer } from '../src/event-buffer.js'

describe('EventBuffer', () => {
  it('reports cursor gaps after bounded history is overwritten', async () => {
    const buffer = new EventBuffer(2)
    buffer.push({ timestamp: 1, type: 'send', payload: 'one' })
    buffer.push({ timestamp: 2, type: 'send', payload: 'two' })
    buffer.push({ timestamp: 3, type: 'send', payload: 'three' })

    await expect(buffer.read(0, 2, 0)).resolves.toMatchObject({
      droppedCount: 1,
      nextCursor: 3,
      events: [{ seq: 2 }, { seq: 3 }],
    })
  })

  it('long-polls until a new event arrives', async () => {
    vi.useFakeTimers()
    try {
      const buffer = new EventBuffer(4)
      const pending = buffer.read(0, 4, 1_000)
      buffer.push({ timestamp: 1, type: 'log', payload: 'ready' })
      await expect(pending).resolves.toMatchObject({ nextCursor: 1, events: [{ payload: 'ready' }] })
    } finally {
      vi.useRealTimers()
    }
  })

  it('honors cancellation while waiting', async () => {
    const buffer = new EventBuffer(4)
    const controller = new AbortController()
    const pending = buffer.read(0, 4, 1_000, controller.signal)
    controller.abort()
    await expect(pending).rejects.toThrow('tool call aborted')
  })
})
