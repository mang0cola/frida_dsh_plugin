import frida from 'frida'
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

interface CancellationBridge {
  cancellable: frida.Cancellable | null
  dispose: () => void
}

function cancellationBridge(signal?: AbortSignal): CancellationBridge {
  if (signal === undefined) return { cancellable: null, dispose: () => {} }
  const cancellable = new frida.Cancellable()
  const cancel = () => cancellable.cancel()
  if (signal.aborted) cancel()
  else signal.addEventListener('abort', cancel, { once: true })
  return {
    cancellable,
    dispose: () => signal.removeEventListener('abort', cancel),
  }
}

async function cancellableCall<T>(signal: AbortSignal | undefined, operation: (cancellable: frida.Cancellable | null) => Promise<T>): Promise<T> {
  const bridge = cancellationBridge(signal)
  try {
    return await operation(bridge.cancellable)
  } finally {
    bridge.dispose()
  }
}

function scopeValue(scope: 'minimal' | 'full'): frida.Scope {
  return scope === 'full' ? frida.Scope.Full : frida.Scope.Minimal
}

class NodeScript implements FridaBackendScript {
  constructor(private readonly script: frida.Script) {}

  onMessage(listener: (event: BackendScriptMessage) => void): () => void {
    const onMessage = (message: frida.Message, data: Buffer | null) => listener({ message, data })
    const previousLogHandler = this.script.logHandler
    const onLog = (level: frida.LogLevel, text: string) => {
      listener({ message: { type: 'log', level: String(level), payload: text }, data: null })
    }
    this.script.message.connect(onMessage)
    this.script.logHandler = onLog
    return () => {
      this.script.message.disconnect(onMessage)
      this.script.logHandler = previousLogHandler
    }
  }

  load(signal?: AbortSignal): Promise<void> {
    return cancellableCall(signal, cancellable => this.script.load(cancellable))
  }

  unload(signal?: AbortSignal): Promise<void> {
    return cancellableCall(signal, cancellable => this.script.unload(cancellable))
  }

  call(exportName: string, args: JsonValue[], signal?: AbortSignal): Promise<unknown> {
    return cancellableCall(signal, async (cancellable) => {
      const method = this.script.exports[exportName]
      if (typeof method !== 'function') throw new Error(`script RPC export ${JSON.stringify(exportName)} is not callable`)
      return await method(...args, ...(cancellable === null ? [] : [cancellable]))
    })
  }
}

class NodeSession implements FridaBackendSession {
  constructor(private readonly session: frida.Session) {}

  onDetached(listener: (reason: string) => void): () => void {
    const onDetached = (reason: frida.SessionDetachReason) => listener(String(reason))
    this.session.detached.connect(onDetached)
    return () => this.session.detached.disconnect(onDetached)
  }

  createScript(source: string, request: ScriptCreateRequest, signal?: AbortSignal): Promise<FridaBackendScript> {
    return cancellableCall(signal, async (cancellable) => {
      const runtime = request.runtime === undefined || request.runtime === 'default'
        ? frida.ScriptRuntime.Default
        : request.runtime === 'qjs' ? frida.ScriptRuntime.QJS : frida.ScriptRuntime.V8
      const script = await this.session.createScript(source, {
        runtime,
        ...(request.name === undefined ? {} : { name: request.name }),
      }, cancellable)
      return new NodeScript(script)
    })
  }

  detach(signal?: AbortSignal): Promise<void> {
    return cancellableCall(signal, cancellable => this.session.detach(cancellable))
  }
}

class NodeDevice implements FridaBackendDevice {
  readonly id: string
  readonly name: string
  readonly type: string

  constructor(private readonly device: frida.Device) {
    this.id = device.id
    this.name = device.name
    this.type = String(device.type)
  }

  enumerateProcesses(scope: 'minimal' | 'full', signal?: AbortSignal): Promise<ProcessDescriptor[]> {
    return cancellableCall(signal, async (cancellable) => {
      const processes = await this.device.enumerateProcesses({ scope: scopeValue(scope) }, cancellable)
      return processes.map(process => ({ pid: Number(process.pid), name: process.name }))
    })
  }

  enumerateApplications(scope: 'minimal' | 'full', signal?: AbortSignal): Promise<ApplicationDescriptor[]> {
    return cancellableCall(signal, async (cancellable) => {
      const applications = await this.device.enumerateApplications({ scope: scopeValue(scope) }, cancellable)
      return applications.map(application => ({
        identifier: application.identifier,
        name: application.name,
        pid: Number(application.pid),
      }))
    })
  }

  attach(target: number | string, signal?: AbortSignal): Promise<FridaBackendSession> {
    return cancellableCall(signal, async (cancellable) => new NodeSession(await this.device.attach(target, {}, cancellable)))
  }

  spawn(program: string, request: SpawnRequest, signal?: AbortSignal): Promise<number> {
    return cancellableCall(signal, async (cancellable) => {
      const pid = await this.device.spawn(program, {
        ...(request.argv === undefined ? {} : { argv: [program, ...request.argv] }),
        ...(request.env === undefined ? {} : { env: request.env }),
        ...(request.cwd === undefined ? {} : { cwd: request.cwd }),
      }, cancellable)
      return Number(pid)
    })
  }

  resume(pid: number, signal?: AbortSignal): Promise<void> {
    return cancellableCall(signal, cancellable => this.device.resume(pid, cancellable))
  }

  kill(pid: number, signal?: AbortSignal): Promise<void> {
    return cancellableCall(signal, cancellable => this.device.kill(pid, cancellable))
  }
}

/** Official frida-node provider behind the replaceable runtime seam. */
export class FridaNodeBackend implements FridaBackend {
  readonly #devices = new Map<string, Promise<FridaBackendDevice>>()
  readonly #remoteAddresses = new Set<string>()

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
    const device = await cancellableCall(signal, async (cancellable) => {
      const timeout = config.timeoutMs ?? 0
      switch (config.kind) {
        case 'local': return await frida.getLocalDevice(cancellable)
        case 'usb':
          return config.id === undefined
            ? await frida.getUsbDevice({ timeout }, cancellable)
            : await frida.getDevice(config.id, { timeout }, cancellable)
        case 'id': return await frida.getDevice(config.id as string, { timeout }, cancellable)
        case 'remote': {
          const token = config.tokenEnv === undefined ? undefined : process.env[config.tokenEnv]
          if (config.tokenEnv !== undefined && token === undefined) {
            throw new Error(`environment variable ${JSON.stringify(config.tokenEnv)} is not set`)
          }
          const address = config.address as string
          const remote = await frida.getDeviceManager().addRemoteDevice(address, {
            ...(token === undefined ? {} : { token }),
            ...(config.certificate === undefined ? {} : { certificate: config.certificate }),
            ...(config.origin === undefined ? {} : { origin: config.origin }),
            ...(config.keepaliveInterval === undefined ? {} : { keepaliveInterval: config.keepaliveInterval }),
          }, cancellable)
          this.#remoteAddresses.add(address)
          return remote
        }
      }
    })
    return new NodeDevice(device)
  }

  async dispose(): Promise<void> {
    const manager = frida.getDeviceManager()
    const failures: unknown[] = []
    for (const address of [...this.#remoteAddresses]) {
      try {
        await manager.removeRemoteDevice(address)
      } catch (error: unknown) {
        failures.push(error)
      }
    }
    this.#remoteAddresses.clear()
    this.#devices.clear()
    if (failures.length > 0) throw new AggregateError(failures, 'failed to remove one or more Frida remote devices')
  }
}
