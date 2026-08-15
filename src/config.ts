import z from '@deepseek-ai/schemastery'
import type { DeviceConfig, FridaConfig, ResolvedFridaConfig } from './types.js'

export const DEFAULT_DEVICES: DeviceConfig[] = [
  { alias: 'local', kind: 'local' },
  { alias: 'usb', kind: 'usb', timeoutMs: 5_000 },
]

const DeviceSchema: z<DeviceConfig> = z.object({
  alias: z.string().min(1),
  kind: z.union(['local', 'usb', 'remote', 'id'] as const),
  id: z.string().min(1),
  address: z.string().min(1),
  tokenEnv: z.string().min(1),
  certificate: z.string().min(1),
  origin: z.string().min(1),
  keepaliveInterval: z.number(),
  timeoutMs: z.number(),
})

/** Cordis/Schemastery configuration exported by the service plugin. */
export const Config: z<FridaConfig> = z.object({
  backend: z.union(['node', 'python'] as const).default('node'),
  pythonExecutable: z.string().min(1).default('python3'),
  capabilityProfile: z.union(['discovery', 'templates', 'full'] as const).default('discovery'),
  approvalMode: z.union(['ask', 'allow', 'deny'] as const).default('ask'),
  devices: z.array(DeviceSchema).default(DEFAULT_DEVICES),
  defaultDevice: z.string().min(1).default('usb'),
  targetAllowlist: z.array(z.string().min(1)).default([]),
  allowKill: z.boolean().default(false),
  operationTimeoutMs: z.number().default(30_000),
  maxSessions: z.number().default(8),
  maxScriptsPerSession: z.number().default(8),
  maxScriptBytes: z.number().default(262_144),
  eventBufferSize: z.number().default(1_000),
  maxEventDataBytes: z.number().default(65_536),
})

function positiveInteger(name: string, value: number): void {
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new Error(`frida config: ${name} must be a positive integer`)
  }
}

function integerAtLeast(name: string, value: number, minimum: number): void {
  positiveInteger(name, value)
  if (value < minimum) throw new Error(`frida config: ${name} must be at least ${minimum}`)
}

/** Fill defaults and enforce cross-field constraints that schemas cannot express. */
export function resolveConfig(input: FridaConfig = {}): ResolvedFridaConfig {
  const devices = (input.devices ?? DEFAULT_DEVICES).map(device => ({ ...device }))
  if (devices.length === 0) throw new Error('frida config: devices must not be empty')

  const aliases = new Set<string>()
  for (const device of devices) {
    if (aliases.has(device.alias)) throw new Error(`frida config: duplicate device alias ${JSON.stringify(device.alias)}`)
    aliases.add(device.alias)
    if (device.kind === 'remote' && device.address === undefined) {
      throw new Error(`frida config: remote device ${JSON.stringify(device.alias)} requires address`)
    }
    if (device.kind === 'id' && device.id === undefined) {
      throw new Error(`frida config: id device ${JSON.stringify(device.alias)} requires id`)
    }
    if (device.timeoutMs !== undefined) positiveInteger(`${device.alias}.timeoutMs`, device.timeoutMs)
    if (device.keepaliveInterval !== undefined) positiveInteger(`${device.alias}.keepaliveInterval`, device.keepaliveInterval)
  }

  const defaultDevice = input.defaultDevice ?? 'usb'
  if (!aliases.has(defaultDevice)) {
    throw new Error(`frida config: defaultDevice ${JSON.stringify(defaultDevice)} is not a configured alias`)
  }

  const resolved: ResolvedFridaConfig = {
    backend: input.backend ?? 'node',
    pythonExecutable: input.pythonExecutable ?? 'python3',
    capabilityProfile: input.capabilityProfile ?? 'discovery',
    approvalMode: input.approvalMode ?? 'ask',
    devices,
    defaultDevice,
    targetAllowlist: [...(input.targetAllowlist ?? [])],
    allowKill: input.allowKill ?? false,
    operationTimeoutMs: input.operationTimeoutMs ?? 30_000,
    maxSessions: input.maxSessions ?? 8,
    maxScriptsPerSession: input.maxScriptsPerSession ?? 8,
    maxScriptBytes: input.maxScriptBytes ?? 262_144,
    eventBufferSize: input.eventBufferSize ?? 1_000,
    maxEventDataBytes: input.maxEventDataBytes ?? 65_536,
  }

  positiveInteger('operationTimeoutMs', resolved.operationTimeoutMs)
  positiveInteger('maxSessions', resolved.maxSessions)
  positiveInteger('maxScriptsPerSession', resolved.maxScriptsPerSession)
  positiveInteger('maxScriptBytes', resolved.maxScriptBytes)
  positiveInteger('eventBufferSize', resolved.eventBufferSize)
  integerAtLeast('maxEventDataBytes', resolved.maxEventDataBytes, 1_024)
  return resolved
}
