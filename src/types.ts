/** Lossless JSON values accepted by DeepSeek Harness tool results. */
export type JsonPrimitive = string | number | boolean | null
export type JsonValue = JsonPrimitive | JsonValue[] | { [key: string]: JsonValue }

export type CapabilityProfile = 'discovery' | 'templates' | 'full'
export type ApprovalMode = 'ask' | 'allow' | 'deny'
export type DeviceKind = 'local' | 'usb' | 'remote' | 'id'
export type BackendKind = 'node' | 'python'

/** One deployment-controlled device. Models refer to aliases, never addresses. */
export interface DeviceConfig {
  alias: string
  kind: DeviceKind
  id?: string
  address?: string
  tokenEnv?: string
  certificate?: string
  origin?: string
  keepaliveInterval?: number
  timeoutMs?: number
}

/** Configuration shared by the runtime and its policy plugin. */
export interface FridaConfig {
  backend?: BackendKind
  pythonExecutable?: string
  capabilityProfile?: CapabilityProfile
  approvalMode?: ApprovalMode
  devices?: DeviceConfig[]
  defaultDevice?: string
  targetAllowlist?: string[]
  allowKill?: boolean
  operationTimeoutMs?: number
  maxSessions?: number
  maxScriptsPerSession?: number
  maxScriptBytes?: number
  eventBufferSize?: number
  maxEventDataBytes?: number
}

export interface ResolvedFridaConfig {
  backend: BackendKind
  pythonExecutable: string
  capabilityProfile: CapabilityProfile
  approvalMode: ApprovalMode
  devices: DeviceConfig[]
  defaultDevice: string
  targetAllowlist: string[]
  allowKill: boolean
  operationTimeoutMs: number
  maxSessions: number
  maxScriptsPerSession: number
  maxScriptBytes: number
  eventBufferSize: number
  maxEventDataBytes: number
}

export interface DeviceDescriptor {
  alias: string
  id?: string
  name?: string
  type?: string
  status: 'available' | 'unavailable'
  error?: string
}

export interface ProcessDescriptor {
  pid: number
  name: string
}

export interface ApplicationDescriptor {
  identifier: string
  name: string
  pid: number
}

export interface BinaryValue {
  kind: 'bytes'
  size: number
  base64: string
  truncated: boolean
}

export interface ScriptEvent {
  seq: number
  timestamp: number
  type: 'send' | 'error' | 'log' | 'detached' | 'lifecycle'
  payload?: JsonValue
  data?: BinaryValue
}

export interface EventReadResult {
  scriptId: string
  events: ScriptEvent[]
  nextCursor: number
  droppedCount: number
}

export interface AttachResult {
  sessionId: string
  device: string
  pid: number
  processName: string
  state: 'attached'
  spawned: boolean
  suspended: boolean
}

export interface LoadScriptResult {
  scriptId: string
  sessionId: string
  name: string
  state: 'loaded'
  nextCursor: number
}

export interface CloseResult {
  resourceType: 'script' | 'session'
  resourceId: string
  closed: boolean
}

export interface ProcessControlResult {
  sessionId: string
  pid: number
  action: 'resume' | 'kill'
  state: 'running' | 'killed'
}

/** Provider-neutral device surface used by the stateful runtime and its tests. */
export interface FridaBackendDevice {
  readonly id: string
  readonly name: string
  readonly type: string
  enumerateProcesses(scope: 'minimal' | 'full', signal?: AbortSignal): Promise<ProcessDescriptor[]>
  enumerateApplications(scope: 'minimal' | 'full', signal?: AbortSignal): Promise<ApplicationDescriptor[]>
  attach(target: number | string, signal?: AbortSignal): Promise<FridaBackendSession>
  spawn(program: string, options: SpawnRequest, signal?: AbortSignal): Promise<number>
  resume(pid: number, signal?: AbortSignal): Promise<void>
  kill(pid: number, signal?: AbortSignal): Promise<void>
}

export interface SpawnRequest {
  argv?: string[]
  env?: Record<string, string>
  cwd?: string
}

export interface ScriptCreateRequest {
  name?: string
  runtime?: 'default' | 'qjs' | 'v8'
}

export interface BackendScriptMessage {
  message: unknown
  data: Buffer | null
}

export interface FridaBackendScript {
  onMessage(listener: (event: BackendScriptMessage) => void): () => void
  load(signal?: AbortSignal): Promise<void>
  unload(signal?: AbortSignal): Promise<void>
  call(exportName: string, args: JsonValue[], signal?: AbortSignal): Promise<unknown>
}

export interface FridaBackendSession {
  onDetached(listener: (reason: string) => void): () => void
  createScript(source: string, request: ScriptCreateRequest, signal?: AbortSignal): Promise<FridaBackendScript>
  detach(signal?: AbortSignal): Promise<void>
}

export interface FridaBackend {
  resolveDevice(config: DeviceConfig, signal?: AbortSignal): Promise<FridaBackendDevice>
  dispose(): Promise<void>
}
