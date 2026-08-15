import { EventBuffer } from './event-buffer.js'
import { renderTemplate, TEMPLATE_IDS, type TemplateId } from './templates.js'
import type {
  ApplicationDescriptor,
  AttachResult,
  BinaryValue,
  CloseResult,
  DeviceDescriptor,
  EventReadResult,
  FridaBackend,
  FridaBackendDevice,
  FridaBackendScript,
  FridaBackendSession,
  JsonValue,
  LoadScriptResult,
  ProcessControlResult,
  ProcessDescriptor,
  ResolvedFridaConfig,
  ScriptEvent,
  SpawnRequest,
} from './types.js'

interface SessionState {
  id: string
  owner: object
  deviceAlias: string
  device: FridaBackendDevice
  backend: FridaBackendSession
  pid: number
  processName: string
  spawned: boolean
  suspended: boolean
  attached: boolean
  scripts: Set<string>
  lock: SerialQueue
  disconnectDetached: () => void
}

interface ScriptState {
  id: string
  owner: object
  sessionId: string
  name: string
  backend: FridaBackendScript
  events: EventBuffer
  disconnectMessage: () => void
  loaded: boolean
}

class SerialQueue {
  #tail: Promise<void> = Promise.resolve()

  async run<T>(operation: () => Promise<T>): Promise<T> {
    const previous = this.#tail
    let release: () => void = () => {}
    this.#tail = new Promise<void>(resolve => { release = resolve })
    await previous
    try {
      return await operation()
    } finally {
      release()
    }
  }
}

export interface TargetRequest {
  pid?: number
  name?: string
}

export interface LoadScriptRequest {
  sessionId: string
  name?: string
  source?: string
  template?: TemplateId
  templateArgs?: JsonValue
  runtime?: 'default' | 'qjs' | 'v8'
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

function globMatches(pattern: string, value: string): boolean {
  const expression = pattern
    .split('*')
    .map(part => part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
    .join('.*')
  return new RegExp(`^${expression}$`).test(value)
}

function normalizeBinary(data: Buffer, maxBytes: number): BinaryValue {
  const slice = data.subarray(0, maxBytes)
  return {
    kind: 'bytes',
    size: data.length,
    base64: slice.toString('base64'),
    truncated: slice.length < data.length,
  }
}

interface TruncatedJsonValue {
  kind: 'truncated-json'
  size: number
  preview: string
  truncated: true
}

function jsonValue(value: unknown, maxBinaryBytes: number, seen = new Set<object>(), depth = 0): JsonValue {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return value
  if (typeof value === 'number') return Number.isFinite(value) ? value : String(value)
  if (typeof value === 'bigint') return value.toString()
  if (Buffer.isBuffer(value)) return normalizeBinary(value, maxBinaryBytes) as unknown as JsonValue
  if (typeof value === 'undefined') return null
  if (depth >= 32) return '[maximum depth reached]'
  if (typeof value !== 'object') return String(value)
  if (seen.has(value)) return '[circular]'
  seen.add(value)
  try {
    if (Array.isArray(value)) return value.map(item => jsonValue(item, maxBinaryBytes, seen, depth + 1))
    const result: Record<string, JsonValue> = {}
    for (const [key, item] of Object.entries(value)) result[key] = jsonValue(item, maxBinaryBytes, seen, depth + 1)
    return result
  } finally {
    seen.delete(value)
  }
}

/** Keep every model-facing JSON value within the configured UTF-8 byte budget. */
function boundedJsonValue(value: unknown, maxBytes: number): JsonValue {
  const normalized = jsonValue(value, maxBytes)
  const serialized = JSON.stringify(normalized)
  const bytes = Buffer.from(serialized, 'utf8')
  if (bytes.length <= maxBytes) return normalized

  const base: TruncatedJsonValue = {
    kind: 'truncated-json',
    size: bytes.length,
    preview: '',
    truncated: true,
  }
  let lower = 0
  let upper = bytes.length
  let best = base
  while (lower <= upper) {
    const midpoint = Math.floor((lower + upper) / 2)
    const preview = bytes.subarray(0, midpoint).toString('utf8').replace(/\uFFFD+$/u, '')
    const candidate: TruncatedJsonValue = { ...base, preview }
    if (Buffer.byteLength(JSON.stringify(candidate), 'utf8') <= maxBytes) {
      best = candidate
      lower = midpoint + 1
    } else {
      upper = midpoint - 1
    }
  }
  return best as unknown as JsonValue
}

/** Stateful, provider-neutral Frida capability. Every live handle is agent-owned. */
export class FridaRuntime {
  readonly #backend: FridaBackend
  readonly config: ResolvedFridaConfig
  readonly #devices = new Map<string, Promise<FridaBackendDevice>>()
  readonly #sessions = new Map<string, SessionState>()
  readonly #scripts = new Map<string, ScriptState>()
  #nextSessionId = 1
  #nextScriptId = 1
  #pendingSessions = 0
  #disposed = false

  constructor(backend: FridaBackend, config: ResolvedFridaConfig) {
    this.#backend = backend
    this.config = config
  }

  get templateIds(): readonly TemplateId[] {
    return TEMPLATE_IDS
  }

  async listDevices(signal?: AbortSignal): Promise<DeviceDescriptor[]> {
    this.#assertLive()
    return await Promise.all(this.config.devices.map(async (configured): Promise<DeviceDescriptor> => {
      try {
        const device = await this.#device(configured.alias, signal)
        return { alias: configured.alias, id: device.id, name: device.name, type: device.type, status: 'available' }
      } catch (error: unknown) {
        return { alias: configured.alias, status: 'unavailable', error: errorMessage(error) }
      }
    }))
  }

  async enumerateProcesses(deviceAlias: string | undefined, scope: 'minimal' | 'full', signal?: AbortSignal): Promise<ProcessDescriptor[]> {
    const device = await this.#device(deviceAlias, signal)
    return await device.enumerateProcesses(scope, this.#signal(signal))
  }

  async enumerateApplications(deviceAlias: string | undefined, scope: 'minimal' | 'full', signal?: AbortSignal): Promise<ApplicationDescriptor[]> {
    const device = await this.#device(deviceAlias, signal)
    return await device.enumerateApplications(scope, this.#signal(signal))
  }

  async attach(owner: object, deviceAlias: string | undefined, target: TargetRequest, signal?: AbortSignal): Promise<AttachResult> {
    this.#requireProfile('templates', 'attach')
    const releaseCapacity = this.#reserveSessionCapacity()
    try {
      const alias = deviceAlias ?? this.config.defaultDevice
      const device = await this.#device(alias, signal)
      const process = await this.#resolveTarget(device, target, signal)
      this.#assertTargetAllowed(process.name)
      const backend = await device.attach(process.pid, this.#signal(signal))
      return this.#registerSession(owner, alias, device, backend, process.pid, process.name, false, false)
    } finally {
      releaseCapacity()
    }
  }

  async spawn(owner: object, deviceAlias: string | undefined, program: string, request: SpawnRequest, signal?: AbortSignal): Promise<AttachResult> {
    this.#requireProfile('full', 'spawn')
    const releaseCapacity = this.#reserveSessionCapacity()
    try {
      if (program.trim().length === 0) throw new Error('program must be a non-empty string')
      this.#assertTargetAllowed(program)
      const alias = deviceAlias ?? this.config.defaultDevice
      const device = await this.#device(alias, signal)
      const operationSignal = this.#signal(signal)
      const pid = await device.spawn(program, request, operationSignal)
      try {
        const backend = await device.attach(pid, operationSignal)
        return this.#registerSession(owner, alias, device, backend, pid, program, true, true)
      } catch (error: unknown) {
        try { await device.kill(pid, this.#signal()) } catch { /* best-effort cleanup of a paused spawn */ }
        throw error
      }
    } finally {
      releaseCapacity()
    }
  }

  async loadScript(owner: object, request: LoadScriptRequest, signal?: AbortSignal): Promise<LoadScriptResult> {
    this.#requireProfile('templates', 'load a script')
    const session = this.#ownedSession(owner, request.sessionId)
    return await session.lock.run(async () => {
      this.#assertSessionAttached(session)
      if (session.scripts.size >= this.config.maxScriptsPerSession) {
        throw new Error(`session ${session.id} reached maxScriptsPerSession (${this.config.maxScriptsPerSession})`)
      }
      const hasSource = request.source !== undefined
      const hasTemplate = request.template !== undefined
      if (hasSource === hasTemplate) throw new Error('exactly one of source or template is required')
      if (hasSource && this.config.capabilityProfile !== 'full') {
        throw new Error('raw Frida scripts require capabilityProfile "full"')
      }
      const source = request.source ?? renderTemplate(request.template as TemplateId, request.templateArgs)
      const sourceBytes = Buffer.byteLength(source, 'utf8')
      if (sourceBytes > this.config.maxScriptBytes) {
        throw new Error(`script is ${sourceBytes} bytes; maxScriptBytes is ${this.config.maxScriptBytes}`)
      }

      const scriptId = `frida-script-${this.#nextScriptId++}`
      const name = request.name?.trim() || request.template || scriptId
      const backend = await session.backend.createScript(source, { name, runtime: request.runtime ?? 'default' }, this.#signal(signal))
      const events = new EventBuffer(this.config.eventBufferSize)
      const state: ScriptState = {
        id: scriptId,
        owner,
        sessionId: session.id,
        name,
        backend,
        events,
        disconnectMessage: () => {},
        loaded: false,
      }
      state.disconnectMessage = backend.onMessage(event => this.#recordMessage(state, event.message, event.data))
      this.#scripts.set(scriptId, state)
      session.scripts.add(scriptId)
      try {
        await backend.load(this.#signal(signal))
        state.loaded = true
        events.push({ timestamp: Date.now(), type: 'lifecycle', payload: { state: 'loaded' } })
        return { scriptId, sessionId: session.id, name, state: 'loaded', nextCursor: events.cursor }
      } catch (error: unknown) {
        await this.#closeScriptState(state)
        throw error
      }
    })
  }

  async callRpc(owner: object, scriptId: string, exportName: string, args: JsonValue[], signal?: AbortSignal): Promise<JsonValue> {
    this.#requireProfile('templates', 'call script RPC')
    if (exportName.trim().length === 0) throw new Error('exportName must be a non-empty string')
    const script = this.#ownedScript(owner, scriptId)
    const session = this.#ownedSession(owner, script.sessionId)
    return await session.lock.run(async () => {
      this.#assertSessionAttached(session)
      if (!script.loaded) throw new Error(`script ${script.id} is not loaded`)
      return boundedJsonValue(
        await script.backend.call(exportName, args, this.#signal(signal)),
        this.config.maxEventDataBytes,
      )
    })
  }

  async readEvents(owner: object, scriptId: string, cursor: number, limit: number, waitMs: number, signal?: AbortSignal): Promise<EventReadResult> {
    const script = this.#ownedScript(owner, scriptId)
    const result = await script.events.read(cursor, limit, waitMs, signal)
    return { scriptId, ...result }
  }

  async processControl(owner: object, sessionId: string, action: 'resume' | 'kill', signal?: AbortSignal): Promise<ProcessControlResult> {
    this.#requireProfile('full', action)
    if (action === 'kill' && !this.config.allowKill) throw new Error('kill is disabled by configuration')
    const session = this.#ownedSession(owner, sessionId)
    return await session.lock.run(async () => {
      this.#assertSessionAttached(session)
      if (action === 'resume') {
        if (!session.spawned || !session.suspended) throw new Error(`session ${session.id} does not own a suspended spawned process`)
        await session.device.resume(session.pid, this.#signal(signal))
        session.suspended = false
        return { sessionId, pid: session.pid, action, state: 'running' }
      }
      await session.device.kill(session.pid, this.#signal(signal))
      session.suspended = false
      session.attached = false
      return { sessionId, pid: session.pid, action, state: 'killed' }
    })
  }

  async close(owner: object, resourceType: 'script' | 'session', resourceId: string): Promise<CloseResult> {
    if (resourceType === 'script') {
      const script = this.#ownedScript(owner, resourceId)
      const session = this.#ownedSession(owner, script.sessionId)
      await session.lock.run(() => this.#closeScriptState(script))
    } else {
      const session = this.#ownedSession(owner, resourceId)
      await this.#closeSessionState(session)
    }
    return { resourceType, resourceId, closed: true }
  }

  async cleanupOwner(owner: object): Promise<void> {
    const sessions = [...this.#sessions.values()].filter(session => session.owner === owner)
    await Promise.allSettled(sessions.map(session => this.#closeSessionState(session)))
  }

  async dispose(): Promise<void> {
    if (this.#disposed) return
    this.#disposed = true
    const failures: unknown[] = []
    const results = await Promise.allSettled([...this.#sessions.values()].map(session => this.#closeSessionState(session)))
    for (const result of results) if (result.status === 'rejected') failures.push(result.reason)
    try { await this.#backend.dispose() } catch (error: unknown) { failures.push(error) }
    this.#devices.clear()
    if (failures.length > 0) throw new AggregateError(failures, 'failed to dispose Frida resources')
  }

  #signal(parent?: AbortSignal): AbortSignal {
    const timeout = AbortSignal.timeout(this.config.operationTimeoutMs)
    return parent === undefined ? timeout : AbortSignal.any([parent, timeout])
  }

  async #device(aliasOrUndefined: string | undefined, signal?: AbortSignal): Promise<FridaBackendDevice> {
    this.#assertLive()
    const alias = aliasOrUndefined ?? this.config.defaultDevice
    const configured = this.config.devices.find(device => device.alias === alias)
    if (configured === undefined) throw new Error(`unknown Frida device alias ${JSON.stringify(alias)}`)
    const cached = this.#devices.get(alias)
    if (cached !== undefined) return await cached
    const pending = this.#backend.resolveDevice(configured, this.#signal(signal)).catch((error: unknown) => {
      this.#devices.delete(alias)
      throw error
    })
    this.#devices.set(alias, pending)
    return await pending
  }

  async #resolveTarget(device: FridaBackendDevice, target: TargetRequest, signal?: AbortSignal): Promise<ProcessDescriptor> {
    const hasPid = target.pid !== undefined
    const hasName = target.name !== undefined
    if (hasPid === hasName) throw new Error('exactly one of pid or name is required')
    const processes = await device.enumerateProcesses('minimal', this.#signal(signal))
    if (hasPid) {
      if (!Number.isSafeInteger(target.pid) || (target.pid as number) <= 0) throw new Error('pid must be a positive integer')
      const process = processes.find(item => item.pid === target.pid)
      if (process === undefined) throw new Error(`process ${target.pid} was not found on device ${device.name}`)
      return process
    }
    const name = (target.name as string).trim()
    if (name.length === 0) throw new Error('name must be a non-empty string')
    const matches = processes.filter(item => item.name === name)
    if (matches.length === 0) throw new Error(`process ${JSON.stringify(name)} was not found on device ${device.name}`)
    if (matches.length > 1) throw new Error(`process name ${JSON.stringify(name)} is ambiguous; attach by pid`)
    return matches[0] as ProcessDescriptor
  }

  #registerSession(
    owner: object,
    alias: string,
    device: FridaBackendDevice,
    backend: FridaBackendSession,
    pid: number,
    processName: string,
    spawned: boolean,
    suspended: boolean,
  ): AttachResult {
    const id = `frida-session-${this.#nextSessionId++}`
    const state: SessionState = {
      id,
      owner,
      deviceAlias: alias,
      device,
      backend,
      pid,
      processName,
      spawned,
      suspended,
      attached: true,
      scripts: new Set(),
      lock: new SerialQueue(),
      disconnectDetached: () => {},
    }
    state.disconnectDetached = backend.onDetached(reason => {
      state.attached = false
      state.suspended = false
      for (const scriptId of state.scripts) {
        const script = this.#scripts.get(scriptId)
        script?.events.push({ timestamp: Date.now(), type: 'detached', payload: { reason } })
      }
    })
    this.#sessions.set(id, state)
    return { sessionId: id, device: alias, pid, processName, state: 'attached', spawned, suspended }
  }

  #recordMessage(state: ScriptState, raw: unknown, data: Buffer | null): void {
    const normalized = jsonValue(raw, this.config.maxEventDataBytes)
    let type: ScriptEvent['type'] = 'send'
    if (typeof normalized === 'object' && normalized !== null && !Array.isArray(normalized)) {
      if (normalized.type === 'error') type = 'error'
      else if (normalized.type === 'log') type = 'log'
    }
    state.events.push({
      timestamp: Date.now(),
      type,
      payload: boundedJsonValue(normalized, this.config.maxEventDataBytes),
      ...(data === null ? {} : { data: normalizeBinary(data, this.config.maxEventDataBytes) }),
    })
  }

  async #closeScriptState(state: ScriptState): Promise<void> {
    if (!this.#scripts.has(state.id)) return
    this.#scripts.delete(state.id)
    this.#sessions.get(state.sessionId)?.scripts.delete(state.id)
    state.disconnectMessage()
    state.events.close()
    if (state.loaded) {
      state.loaded = false
      try { await state.backend.unload(this.#signal()) } catch { /* destroyed scripts are already closed */ }
    }
  }

  async #closeSessionState(state: SessionState): Promise<void> {
    await state.lock.run(async () => {
      if (!this.#sessions.has(state.id)) return
      for (const scriptId of [...state.scripts]) {
        const script = this.#scripts.get(scriptId)
        if (script !== undefined) await this.#closeScriptState(script)
      }
      state.disconnectDetached()
      if (state.spawned && state.suspended) {
        state.suspended = false
        try { await state.device.kill(state.pid, this.#signal()) } catch { /* best-effort cleanup of an owned paused process */ }
      }
      if (state.attached) {
        state.attached = false
        try { await state.backend.detach(this.#signal()) } catch { /* a remotely detached session is already closed */ }
      }
      this.#sessions.delete(state.id)
    })
  }

  #ownedSession(owner: object, id: string): SessionState {
    const state = this.#sessions.get(id)
    if (state === undefined) throw new Error(`unknown Frida session ${JSON.stringify(id)}`)
    if (state.owner !== owner) throw new Error(`Frida session ${JSON.stringify(id)} belongs to another agent`)
    return state
  }

  #ownedScript(owner: object, id: string): ScriptState {
    const state = this.#scripts.get(id)
    if (state === undefined) throw new Error(`unknown Frida script ${JSON.stringify(id)}`)
    if (state.owner !== owner) throw new Error(`Frida script ${JSON.stringify(id)} belongs to another agent`)
    return state
  }

  #assertSessionAttached(state: SessionState): void {
    if (!state.attached) throw new Error(`Frida session ${JSON.stringify(state.id)} is detached`)
  }

  #reserveSessionCapacity(): () => void {
    if (this.#sessions.size + this.#pendingSessions >= this.config.maxSessions) {
      throw new Error(`maxSessions (${this.config.maxSessions}) reached`)
    }
    this.#pendingSessions++
    let released = false
    return () => {
      if (released) return
      released = true
      this.#pendingSessions--
    }
  }

  #assertTargetAllowed(target: string): void {
    if (this.config.targetAllowlist.length === 0) return
    if (!this.config.targetAllowlist.some(pattern => globMatches(pattern, target))) {
      throw new Error(`target ${JSON.stringify(target)} is not allowed by targetAllowlist`)
    }
  }

  #requireProfile(minimum: 'templates' | 'full', operation: string): void {
    const current = this.config.capabilityProfile
    const allowed = minimum === 'templates' ? current !== 'discovery' : current === 'full'
    if (!allowed) throw new Error(`${operation} requires capabilityProfile ${JSON.stringify(minimum)} or higher`)
  }

  #assertLive(): void {
    if (this.#disposed) throw new Error('Frida runtime is disposed')
  }
}
