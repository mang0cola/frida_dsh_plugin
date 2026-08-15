import { describe, expect, it } from 'vitest'
import { FridaPythonBackend } from '../src/provider-frida-python.js'

describe('FridaPythonBackend lifecycle', () => {
  it('contains worker pipe failures and disposes cleanly', async () => {
    // Node rejects the Python-specific -u argument and exits immediately. This
    // exercises the same asynchronous stdin EPIPE path seen during DSH shutdown.
    const backend = new FridaPythonBackend(process.execPath)

    await expect(backend.resolveDevice({ alias: 'local', kind: 'local' })).rejects.toThrow()
    await expect(backend.dispose()).resolves.toBeUndefined()
  })
})
