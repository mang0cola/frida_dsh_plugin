import { resolveConfig } from '../lib/config.js'
import { FridaPythonBackend } from '../lib/provider-frida-python.js'
import { FridaRuntime } from '../lib/runtime.js'

const pythonExecutable = process.env.FRIDA_PYTHON ?? 'python3'
const target = process.env.FRIDA_TARGET
if (target === undefined || target.trim().length === 0) {
  throw new Error('FRIDA_TARGET must name an already-running process, for example com.example.app')
}

const config = resolveConfig({
  backend: 'python',
  pythonExecutable,
  capabilityProfile: 'full',
  approvalMode: 'allow',
  devices: [{ alias: 'usb-smoke', kind: 'usb', timeoutMs: 30_000 }],
  defaultDevice: 'usb-smoke',
  targetAllowlist: [target],
  allowKill: false,
  operationTimeoutMs: 30_000,
  maxSessions: 1,
  maxScriptsPerSession: 1,
  eventBufferSize: 100,
  maxEventDataBytes: 65_536,
})
const runtime = new FridaRuntime(new FridaPythonBackend(pythonExecutable), config)
const owner = {}
let sessionId

try {
  const devices = await runtime.listDevices()
  const device = devices.find(item => item.alias === config.defaultDevice)
  if (device?.status !== 'available') throw new Error(`device unavailable: ${device?.error ?? 'not returned'}`)

  const [applications, processes] = await Promise.all([
    runtime.enumerateApplications(undefined, 'minimal'),
    runtime.enumerateProcesses(undefined, 'minimal'),
  ])
  const application = applications.find(item => item.identifier === target)
  const process = processes.find(item => item.name === target)
  if (process === undefined) throw new Error(`target process is not running: ${target}`)

  const attached = await runtime.attach(owner, undefined, { name: target })
  sessionId = attached.sessionId
  const loaded = await runtime.loadScript(owner, {
    sessionId,
    name: 'frida-dsh-device-smoke',
    source: `send({ event: 'agent-loaded', pid: Process.id });
rpc.exports = {
  ping(value) {
    send({ event: 'ping', value, pid: Process.id });
    return { value, pid: Process.id, arch: Process.arch, platform: Process.platform };
  }
};`,
  })
  const rpc = await runtime.callRpc(owner, loaded.scriptId, 'ping', ['frida-dsh-smoke'])
  const events = await runtime.readEvents(owner, loaded.scriptId, loaded.nextCursor, 10, 2_000)
  const receivedPing = events.events.some(event => {
    const payload = event.payload
    return typeof payload === 'object'
      && payload !== null
      && !Array.isArray(payload)
      && typeof payload.payload === 'object'
      && payload.payload !== null
      && !Array.isArray(payload.payload)
      && payload.payload.event === 'ping'
  })
  if (!receivedPing) throw new Error('RPC succeeded but the expected ping event was not received')
  await runtime.close(owner, 'script', loaded.scriptId)

  const moduleScript = await runtime.loadScript(owner, {
    sessionId,
    name: 'frida-dsh-module-pagination-smoke',
    template: 'enumerate-modules',
  })
  const modulePage = await runtime.callRpc(owner, moduleScript.scriptId, 'run', [0, 3])
  if (typeof modulePage !== 'object'
    || modulePage === null
    || Array.isArray(modulePage)
    || !Array.isArray(modulePage.items)
    || modulePage.items.length !== 3
    || typeof modulePage.total !== 'number') {
    throw new Error('enumerate-modules did not return the expected paginated result')
  }

  console.log(JSON.stringify({
    ok: true,
    device,
    application: application ?? null,
    process,
    attached,
    loaded,
    rpc,
    eventTypes: events.events.map(event => event.type),
    nextCursor: events.nextCursor,
    droppedCount: events.droppedCount,
    modulePage,
  }, null, 2))
} finally {
  if (sessionId !== undefined) {
    try { await runtime.close(owner, 'session', sessionId) } catch { /* best-effort smoke cleanup */ }
  }
  await runtime.dispose()
}
