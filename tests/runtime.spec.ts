import { describe, expect, it } from 'vitest'
import { resolveConfig } from '../src/config.js'
import { FridaRuntime } from '../src/runtime.js'
import type {
  ApplicationDescriptor,
  BackendScriptMessage,
  DeviceConfig,
  FridaBackend,
  FridaBackendDevice,
  FridaBackendScript,
  FridaBackendSession,
  FridaConfig,
  JsonValue,
  ProcessDescriptor,
  ScriptCreateRequest,
  SpawnRequest,
} from '../src/types.js'

class FakeScript implements FridaBackendScript {
  readonly listeners = new Set<(event: BackendScriptMessage) => void>()
  loaded = false
  unloaded = false
  result: unknown

  onMessage(listener: (event: BackendScriptMessage) => void): () => void {
    this.listeners.add(listener)
    return () => this.listeners.delete(listener)
  }

  async load(): Promise<void> { this.loaded = true }
  async unload(): Promise<void> { this.unloaded = true }
  async call(exportName: string, args: JsonValue[]): Promise<unknown> {
    return this.result ?? { exportName, args }
  }

  emit(message: unknown, data: Buffer | null = null): void {
    for (const listener of this.listeners) listener({ message, data })
  }
}

class FakeSession implements FridaBackendSession {
  readonly scripts: FakeScript[] = []
  readonly detachedListeners = new Set<(reason: string) => void>()
  detached = false

  onDetached(listener: (reason: string) => void): () => void {
    this.detachedListeners.add(listener)
    return () => this.detachedListeners.delete(listener)
  }

  async createScript(_source: string, _request: ScriptCreateRequest): Promise<FridaBackendScript> {
    const script = new FakeScript()
    this.scripts.push(script)
    return script
  }

  async detach(): Promise<void> {
    this.detached = true
    for (const listener of this.detachedListeners) listener('application-requested')
  }
}

class FakeDevice implements FridaBackendDevice {
  readonly id = 'fake-id'
  readonly name = 'Fake Device'
  readonly type = 'usb'
  readonly processes: ProcessDescriptor[] = [{ pid: 42, name: 'com.example.app' }]
  readonly applications: ApplicationDescriptor[] = [{ identifier: 'com.example.app', name: 'Example', pid: 42 }]
  readonly sessions: FakeSession[] = []
  readonly killed: number[] = []
  readonly resumed: number[] = []
  nextPid = 100

  async enumerateProcesses(): Promise<ProcessDescriptor[]> { return this.processes }
  async enumerateApplications(): Promise<ApplicationDescriptor[]> { return this.applications }
  async attach(): Promise<FridaBackendSession> {
    const session = new FakeSession()
    this.sessions.push(session)
    return session
  }
  async spawn(_program: string, _request: SpawnRequest): Promise<number> { return this.nextPid++ }
  async resume(pid: number): Promise<void> { this.resumed.push(pid) }
  async kill(pid: number): Promise<void> { this.killed.push(pid) }
}

class FakeBackend implements FridaBackend {
  readonly device = new FakeDevice()
  disposed = false
  async resolveDevice(_config: DeviceConfig): Promise<FridaBackendDevice> { return this.device }
  async dispose(): Promise<void> { this.disposed = true }
}

function runtime(profile: 'discovery' | 'templates' | 'full' = 'full', overrides: FridaConfig = {}) {
  const backend = new FakeBackend()
  const value = new FridaRuntime(backend, resolveConfig({
    capabilityProfile: profile,
    approvalMode: 'allow',
    devices: [{ alias: 'fake', kind: 'usb' }],
    defaultDevice: 'fake',
    targetAllowlist: ['com.example.*'],
    allowKill: true,
    operationTimeoutMs: 1_000,
    ...overrides,
  }))
  return { backend, runtime: value }
}

describe('FridaRuntime', () => {
  it('isolates handles by owner and captures bounded script events', async () => {
    const fixture = runtime()
    const owner = {}
    const other = {}
    const attached = await fixture.runtime.attach(owner, 'fake', { pid: 42 })
    const loaded = await fixture.runtime.loadScript(owner, {
      sessionId: attached.sessionId,
      source: 'rpc.exports = { echo(value) { return value; } };',
    })
    const script = fixture.backend.device.sessions[0]?.scripts[0]
    expect(script?.loaded).toBe(true)
    script?.emit({ type: 'send', payload: { hello: 'world' } }, Buffer.from('ok'))

    const events = await fixture.runtime.readEvents(owner, loaded.scriptId, loaded.nextCursor, 10, 0)
    expect(events.events).toHaveLength(1)
    expect(events.events[0]).toMatchObject({ type: 'send', data: { kind: 'bytes', size: 2 } })
    await expect(fixture.runtime.readEvents(other, loaded.scriptId, 0, 10, 0)).rejects.toThrow('another agent')

    await expect(fixture.runtime.callRpc(owner, loaded.scriptId, 'echo', ['value'])).resolves.toEqual({
      exportName: 'echo', args: ['value'],
    })

    script!.result = { value: 'x'.repeat(70_000) }
    await expect(fixture.runtime.callRpc(owner, loaded.scriptId, 'echo', [])).resolves.toMatchObject({
      kind: 'truncated-json', truncated: true,
    })
    script?.emit({ type: 'send', payload: 'x'.repeat(70_000) })
    const boundedEvents = await fixture.runtime.readEvents(owner, loaded.scriptId, events.nextCursor, 10, 0)
    expect(boundedEvents.events[0]?.payload).toMatchObject({ kind: 'truncated-json', truncated: true })
    await fixture.runtime.close(owner, 'session', attached.sessionId)
    expect(script?.unloaded).toBe(true)
    expect(fixture.backend.device.sessions[0]?.detached).toBe(true)
  })

  it('allows audited templates but rejects raw source outside full mode', async () => {
    const fixture = runtime('templates')
    const owner = {}
    const attached = await fixture.runtime.attach(owner, 'fake', { name: 'com.example.app' })
    await expect(fixture.runtime.loadScript(owner, {
      sessionId: attached.sessionId,
      template: 'enumerate-modules',
    })).resolves.toMatchObject({ state: 'loaded' })
    await expect(fixture.runtime.loadScript(owner, {
      sessionId: attached.sessionId,
      source: 'send(1)',
    })).rejects.toThrow('raw Frida scripts require')
  })

  it('resumes owned spawns and kills paused spawns during cleanup', async () => {
    const first = runtime()
    const owner = {}
    const spawned = await first.runtime.spawn(owner, 'fake', 'com.example.app', {})
    await expect(first.runtime.processControl(owner, spawned.sessionId, 'resume')).resolves.toMatchObject({ state: 'running' })
    expect(first.backend.device.resumed).toEqual([spawned.pid])

    const second = runtime()
    const paused = await second.runtime.spawn(owner, 'fake', 'com.example.app', {})
    await second.runtime.cleanupOwner(owner)
    expect(second.backend.device.killed).toEqual([paused.pid])
  })

  it('enforces profile, target, and resource limits in the runtime itself', async () => {
    const discovery = runtime('discovery')
    await expect(discovery.runtime.attach({}, 'fake', { pid: 42 })).rejects.toThrow('capabilityProfile')

    const full = runtime('full')
    full.backend.device.processes.push({ pid: 99, name: 'not.allowed' })
    await expect(full.runtime.attach({}, 'fake', { pid: 99 })).rejects.toThrow('targetAllowlist')

    const limited = runtime('full', { maxSessions: 1 })
    const firstAttach = limited.runtime.attach({}, 'fake', { pid: 42 })
    await expect(limited.runtime.attach({}, 'fake', { pid: 42 })).rejects.toThrow('maxSessions')
    await expect(firstAttach).resolves.toMatchObject({ state: 'attached' })
  })
})
