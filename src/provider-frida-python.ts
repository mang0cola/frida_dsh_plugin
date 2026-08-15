import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { createInterface, type Interface } from 'node:readline'
import type {
  ApplicationDescriptor,
  BackendScriptMessage,
  DeviceConfig,
  FridaBackend,
  FridaBackendDevice,
  FridaBackendScript,
  FridaBackendSession,
  JsonValue,
  ProcessDescriptor,
  ScriptCreateRequest,
  SpawnRequest,
} from './types.js'

interface WorkerError {
  type: string
  message: string
}

interface PendingRequest {
  resolve: (value: unknown) => void
  reject: (error: Error) => void
  aborted: boolean
  signal?: AbortSignal
  onAbort?: () => void
}

interface WorkerDeviceInfo {
  handle: string
  id: string
  name: string
  type: string
}

interface WorkerSessionInfo {
  handle: string
}

interface WorkerScriptInfo {
  handle: string
}

interface WorkerEvent {
  event: 'script-message' | 'session-detached'
  handle: string
  message?: unknown
  data?: string | null
  reason?: string
}

function objectValue(value: unknown): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new Error('invalid response from Frida Python worker')
  }
  return value as Record<string, unknown>
}

function decodeWorkerValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(decodeWorkerValue)
  if (typeof value !== 'object' || value === null) return value
  const record = value as Record<string, unknown>
  if (typeof record.__frida_bytes__ === 'string') return Buffer.from(record.__frida_bytes__, 'base64')
  return Object.fromEntries(Object.entries(record).map(([key, item]) => [key, decodeWorkerValue(item)]))
}

class PythonBridge {
  readonly #pythonExecutable: string
  readonly #pending = new Map<number, PendingRequest>()
  readonly #scriptListeners = new Map<string, Set<(event: BackendScriptMessage) => void>>()
  readonly #detachedListeners = new Map<string, Set<(reason: string) => void>>()
  #child: ChildProcessWithoutNullStreams | undefined
  #lines: Interface | undefined
  #nextRequestId = 1
  #stderr = ''
  #closing = false

  constructor(pythonExecutable: string) {
    this.#pythonExecutable = pythonExecutable
  }

  async request(operation: string, params: Record<string, unknown> = {}, signal?: AbortSignal): Promise<unknown> {
    if (signal?.aborted) throw new Error('Frida Python operation aborted')
    const child = this.#ensureStarted()
    const id = this.#nextRequestId++
    return await new Promise<unknown>((resolve, reject) => {
      const pending: PendingRequest = { resolve, reject, aborted: false }
      if (signal !== undefined) {
        pending.signal = signal
        pending.onAbort = () => {
          pending.aborted = true
          this.#write({ cancel: id })
        }
        signal.addEventListener('abort', pending.onAbort, { once: true })
      }
      this.#pending.set(id, pending)
      this.#write({ id, operation, params }, id, child)
    })
  }

  onScriptMessage(handle: string, listener: (event: BackendScriptMessage) => void): () => void {
    const listeners = this.#scriptListeners.get(handle) ?? new Set()
    listeners.add(listener)
    this.#scriptListeners.set(handle, listeners)
    return () => {
      listeners.delete(listener)
      if (listeners.size === 0) this.#scriptListeners.delete(handle)
    }
  }

  onSessionDetached(handle: string, listener: (reason: string) => void): () => void {
    const listeners = this.#detachedListeners.get(handle) ?? new Set()
    listeners.add(listener)
    this.#detachedListeners.set(handle, listeners)
    return () => {
      listeners.delete(listener)
      if (listeners.size === 0) this.#detachedListeners.delete(handle)
    }
  }

  async dispose(): Promise<void> {
    if (this.#child === undefined) return
    this.#closing = true
    try {
      // Shutdown is best-effort: the worker may already be exiting when Cordis
      // starts disposing services (for example after SIGINT).
      await this.request('dispose', {}, AbortSignal.timeout(5_000)).catch(() => undefined)
    } finally {
      const child = this.#child
      if (child.stdin.writable) child.stdin.end()
      if (child.exitCode === null && child.signalCode === null) {
        await Promise.race([
          new Promise<void>(resolve => child.once('exit', () => resolve())),
          new Promise<void>(resolve => setTimeout(resolve, 2_000)),
        ])
      }
      if (child.exitCode === null && child.signalCode === null) child.kill()
      this.#lines?.close()
      this.#child = undefined
      this.#lines = undefined
      this.#scriptListeners.clear()
      this.#detachedListeners.clear()
    }
  }

  #ensureStarted(): ChildProcessWithoutNullStreams {
    if (this.#child !== undefined) return this.#child
    if (this.#closing) throw new Error('Frida Python worker is disposed')
    const workerPath = fileURLToPath(new URL('../python/frida_worker.py', import.meta.url))
    const child = spawn(this.#pythonExecutable, ['-u', workerPath], {
      env: process.env,
      stdio: ['pipe', 'pipe', 'pipe'],
    })
    this.#child = child
    this.#lines = createInterface({ input: child.stdout })
    this.#lines.on('line', line => this.#handleLine(line))
    child.stderr.on('data', chunk => {
      this.#stderr = `${this.#stderr}${String(chunk)}`.slice(-4_096)
    })
    // Stream write failures (notably EPIPE during shutdown) are emitted
    // asynchronously and cannot be caught around stdin.write().
    child.stdin.on('error', error => this.#failAll(error))
    child.once('error', error => this.#failAll(error))
    child.once('exit', (code, signal) => {
      if (this.#closing && this.#pending.size === 0) return
      const detail = this.#stderr.trim()
      this.#failAll(new Error(
        `Frida Python worker exited (${signal ?? code ?? 'unknown'})${detail.length === 0 ? '' : `: ${detail}`}`,
      ))
    })
    return child
  }

  #write(
    value: unknown,
    requestId?: number,
    child: ChildProcessWithoutNullStreams | undefined = this.#child,
  ): void {
    const fail = (error: unknown): void => {
      const normalized = error instanceof Error ? error : new Error(String(error))
      if (requestId === undefined) this.#failAll(normalized)
      else this.#settle(requestId, undefined, normalized)
    }
    if (child?.stdin.writable !== true) {
      if (requestId !== undefined) fail(new Error('Frida Python worker stdin is closed'))
      return
    }
    try {
      child.stdin.write(`${JSON.stringify(value)}\n`, error => {
        if (error !== null && error !== undefined) fail(error)
      })
    } catch (error: unknown) {
      fail(error)
    }
  }

  #handleLine(line: string): void {
    let value: unknown
    try {
      value = JSON.parse(line)
    } catch {
      this.#failAll(new Error(`Frida Python worker emitted invalid JSON: ${line.slice(0, 200)}`))
      return
    }
    const record = objectValue(value)
    if (typeof record.event === 'string') {
      this.#handleEvent(record as unknown as WorkerEvent)
      return
    }
    if (typeof record.id !== 'number') return
    if (record.error !== undefined) {
      const workerError = objectValue(record.error) as unknown as WorkerError
      this.#settle(record.id, undefined, new Error(`${workerError.type}: ${workerError.message}`))
    } else {
      this.#settle(record.id, decodeWorkerValue(record.result), undefined)
    }
  }

  #handleEvent(event: WorkerEvent): void {
    if (event.event === 'script-message') {
      const data = typeof event.data === 'string' ? Buffer.from(event.data, 'base64') : null
      for (const listener of this.#scriptListeners.get(event.handle) ?? []) {
        listener({ message: decodeWorkerValue(event.message), data })
      }
    } else {
      for (const listener of this.#detachedListeners.get(event.handle) ?? []) {
        listener(event.reason ?? 'unknown')
      }
    }
  }

  #settle(id: number, value: unknown, error?: Error): void {
    const pending = this.#pending.get(id)
    if (pending === undefined) return
    this.#pending.delete(id)
    if (pending.signal !== undefined && pending.onAbort !== undefined) {
      pending.signal.removeEventListener('abort', pending.onAbort)
    }
    if (pending.aborted) pending.reject(new Error('Frida Python operation aborted'))
    else if (error !== undefined) pending.reject(error)
    else pending.resolve(value)
  }

  #failAll(error: Error): void {
    for (const id of [...this.#pending.keys()]) this.#settle(id, undefined, error)
  }
}

class PythonScript implements FridaBackendScript {
  constructor(private readonly bridge: PythonBridge, private readonly handle: string) {}

  onMessage(listener: (event: BackendScriptMessage) => void): () => void {
    return this.bridge.onScriptMessage(this.handle, listener)
  }

  async load(signal?: AbortSignal): Promise<void> {
    await this.bridge.request('load_script', { script: this.handle }, signal)
  }

  async unload(signal?: AbortSignal): Promise<void> {
    await this.bridge.request('unload_script', { script: this.handle }, signal)
  }

  async call(exportName: string, args: JsonValue[], signal?: AbortSignal): Promise<unknown> {
    return await this.bridge.request('call_rpc', { script: this.handle, exportName, args }, signal)
  }
}

class PythonSession implements FridaBackendSession {
  constructor(private readonly bridge: PythonBridge, private readonly handle: string) {}

  onDetached(listener: (reason: string) => void): () => void {
    return this.bridge.onSessionDetached(this.handle, listener)
  }

  async createScript(source: string, request: ScriptCreateRequest, signal?: AbortSignal): Promise<FridaBackendScript> {
    const result = objectValue(await this.bridge.request('create_script', {
      session: this.handle,
      source,
      name: request.name,
      runtime: request.runtime,
    }, signal)) as unknown as WorkerScriptInfo
    return new PythonScript(this.bridge, result.handle)
  }

  async detach(signal?: AbortSignal): Promise<void> {
    await this.bridge.request('detach_session', { session: this.handle }, signal)
  }
}

class PythonDevice implements FridaBackendDevice {
  readonly id: string
  readonly name: string
  readonly type: string

  constructor(
    private readonly bridge: PythonBridge,
    private readonly handle: string,
    info: WorkerDeviceInfo,
  ) {
    this.id = info.id
    this.name = info.name
    this.type = info.type
  }

  async enumerateProcesses(scope: 'minimal' | 'full', signal?: AbortSignal): Promise<ProcessDescriptor[]> {
    return await this.bridge.request('enumerate_processes', { device: this.handle, scope }, signal) as ProcessDescriptor[]
  }

  async enumerateApplications(scope: 'minimal' | 'full', signal?: AbortSignal): Promise<ApplicationDescriptor[]> {
    return await this.bridge.request('enumerate_applications', { device: this.handle, scope }, signal) as ApplicationDescriptor[]
  }

  async attach(target: number | string, signal?: AbortSignal): Promise<FridaBackendSession> {
    const result = objectValue(await this.bridge.request('attach', { device: this.handle, target }, signal)) as unknown as WorkerSessionInfo
    return new PythonSession(this.bridge, result.handle)
  }

  async spawn(program: string, request: SpawnRequest, signal?: AbortSignal): Promise<number> {
    return await this.bridge.request('spawn', { device: this.handle, program, request }, signal) as number
  }

  async resume(pid: number, signal?: AbortSignal): Promise<void> {
    await this.bridge.request('resume', { device: this.handle, pid }, signal)
  }

  async kill(pid: number, signal?: AbortSignal): Promise<void> {
    await this.bridge.request('kill', { device: this.handle, pid }, signal)
  }
}

/** Persistent JSON-lines bridge to an explicitly configured Frida Python environment. */
export class FridaPythonBackend implements FridaBackend {
  readonly #bridge: PythonBridge
  readonly #devices = new Map<string, Promise<FridaBackendDevice>>()

  constructor(pythonExecutable: string) {
    this.#bridge = new PythonBridge(pythonExecutable)
  }

  resolveDevice(config: DeviceConfig, signal?: AbortSignal): Promise<FridaBackendDevice> {
    const cached = this.#devices.get(config.alias)
    if (cached !== undefined) return cached
    const pending = this.#resolveDevice(config, signal).catch((error: unknown) => {
      this.#devices.delete(config.alias)
      throw error
    })
    this.#devices.set(config.alias, pending)
    return pending
  }

  async #resolveDevice(config: DeviceConfig, signal?: AbortSignal): Promise<FridaBackendDevice> {
    const result = objectValue(await this.#bridge.request('resolve_device', { config }, signal)) as unknown as WorkerDeviceInfo
    return new PythonDevice(this.#bridge, result.handle, result)
  }

  async dispose(): Promise<void> {
    this.#devices.clear()
    await this.#bridge.dispose()
  }
}
