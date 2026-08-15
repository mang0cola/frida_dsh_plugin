import type { Context } from '@deepseek-ai/cordis'
import { defineTool } from '@deepseek-ai/dsh-tools'
import type {} from '@deepseek-ai/dsh-agent'
import type {} from './service.js'
import { TEMPLATE_IDS } from './templates.js'
import type { JsonValue, SpawnRequest } from './types.js'

export const name = 'tool-frida'
export const inject = ['tools', 'frida']

function ownerOf(exec: { agent?: object }): object {
  if (exec.agent === undefined) throw new Error('Frida tools require an agent-owned execution context')
  return exec.agent
}

function renderJson(value: unknown) {
  return [{ type: 'text' as const, text: JSON.stringify(value, null, 2) }]
}

function nonNegativeInteger(name: string, value: number): void {
  if (!Number.isSafeInteger(value) || value < 0) throw new Error(`${name} must be a non-negative integer`)
}

function positiveInteger(name: string, value: number): void {
  if (!Number.isSafeInteger(value) || value <= 0) throw new Error(`${name} must be a positive integer`)
}

function spawnRequest(argv: string[] | undefined, env: JsonValue | undefined, cwd: string | undefined): SpawnRequest {
  let parsedEnv: Record<string, string> | undefined
  if (env !== undefined) {
    if (typeof env !== 'object' || env === null || Array.isArray(env)) throw new Error('env must be an object of string values')
    parsedEnv = {}
    for (const [key, value] of Object.entries(env)) {
      if (typeof value !== 'string') throw new Error(`env.${key} must be a string`)
      parsedEnv[key] = value
    }
  }
  return {
    ...(argv === undefined ? {} : { argv }),
    ...(parsedEnv === undefined ? {} : { env: parsedEnv }),
    ...(cwd === undefined ? {} : { cwd }),
  }
}

const DEVICE_PROPERTIES = {
  alias: { type: 'string', required: true },
  id: { type: 'string' },
  name: { type: 'string' },
  type: { type: 'string' },
  status: { type: 'string', enum: ['available', 'unavailable'], required: true },
  error: { type: 'string' },
} as const

const ATTACH_OUTPUT = {
  type: 'object',
  additionalProperties: false,
  properties: {
    sessionId: { type: 'string', required: true },
    device: { type: 'string', required: true },
    pid: { type: 'integer', required: true },
    processName: { type: 'string', required: true },
    state: { type: 'string', const: 'attached', required: true },
    spawned: { type: 'boolean', required: true },
    suspended: { type: 'boolean', required: true },
  },
} as const

/** Register the complete model-facing tool family over ctx.frida. */
export function apply(ctx: Context): void {
  const timeoutMs = ctx.frida.config.operationTimeoutMs

  ctx.tools.register(defineTool({
    name: 'frida_list_devices',
    description: 'List the deployment-approved Frida device aliases and their availability. Use an alias returned here in later Frida calls; remote addresses are never accepted from the model.',
    parameters: {},
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          defaultDevice: { type: 'string', required: true },
          capabilityProfile: { type: 'string', enum: ['discovery', 'templates', 'full'], required: true },
          devices: {
            type: 'array',
            required: true,
            items: { type: 'object', additionalProperties: false, properties: DEVICE_PROPERTIES },
          },
        },
      },
      render: (_args, value) => renderJson(value),
    },
    timeoutMs,
    isConcurrencySafe: () => true,
    async execute(_args, exec) {
      return {
        defaultDevice: ctx.frida.config.defaultDevice,
        capabilityProfile: ctx.frida.config.capabilityProfile,
        devices: await ctx.frida.runtime.listDevices(exec.signal),
      }
    },
  }))

  ctx.tools.register(defineTool({
    name: 'frida_enumerate',
    description: 'Enumerate running processes or installed/running applications on an approved Frida device. Results are filtered and paginated before entering model context.',
    parameters: {
      kind: { type: 'string', enum: ['processes', 'applications'], required: true, description: 'Resource type to enumerate.' },
      device: { type: 'string', description: 'Configured device alias. Defaults to the plugin defaultDevice.' },
      scope: { type: 'string', enum: ['minimal', 'full'], description: 'Frida enumeration scope; defaults to minimal.' },
      query: { type: 'string', description: 'Case-insensitive substring filter over names and application identifiers.' },
      offset: { type: 'integer', description: 'Zero-based result offset; defaults to 0.' },
      limit: { type: 'integer', description: 'Maximum returned items, from 1 to 500; defaults to 100.' },
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          kind: { type: 'string', enum: ['processes', 'applications'], required: true },
          device: { type: 'string', required: true },
          items: { type: 'array', items: { type: 'json' }, required: true },
          total: { type: 'integer', required: true },
          offset: { type: 'integer', required: true },
          limit: { type: 'integer', required: true },
          truncated: { type: 'boolean', required: true },
        },
      },
      render: (_args, value) => renderJson(value),
    },
    timeoutMs,
    isConcurrencySafe: () => true,
    async execute(args, exec) {
      const offset = args.offset ?? 0
      const limit = args.limit ?? 100
      nonNegativeInteger('offset', offset)
      positiveInteger('limit', limit)
      if (limit > 500) throw new Error('limit must not exceed 500')
      const scope = args.scope ?? 'minimal'
      const all = args.kind === 'processes'
        ? await ctx.frida.runtime.enumerateProcesses(args.device, scope, exec.signal)
        : await ctx.frida.runtime.enumerateApplications(args.device, scope, exec.signal)
      const needle = args.query?.trim().toLocaleLowerCase()
      const filtered = needle === undefined || needle.length === 0
        ? all
        : all.filter(item => Object.values(item).some(value => String(value).toLocaleLowerCase().includes(needle)))
      const items = filtered.slice(offset, offset + limit).map(item => ({ ...item }))
      return {
        kind: args.kind,
        device: args.device ?? ctx.frida.config.defaultDevice,
        items,
        total: filtered.length,
        offset,
        limit,
        truncated: offset + items.length < filtered.length,
      }
    },
  }))

  ctx.tools.register(defineTool({
    name: 'frida_attach',
    description: 'Attach to one running process on an approved device and return an agent-owned session handle. Provide exactly one of pid or exact process name.',
    parameters: {
      device: { type: 'string', description: 'Configured device alias; defaults to defaultDevice.' },
      pid: { type: 'integer', description: 'Positive process id.' },
      name: { type: 'string', description: 'Exact running process name; ambiguous names are rejected.' },
    },
    output: { schema: ATTACH_OUTPUT, render: (_args, value) => renderJson(value) },
    timeoutMs,
    async execute(args, exec) {
      return await ctx.frida.runtime.attach(ownerOf(exec), args.device, {
        ...(args.pid === undefined ? {} : { pid: args.pid }),
        ...(args.name === undefined ? {} : { name: args.name }),
      }, exec.signal)
    },
  }))

  ctx.tools.register(defineTool({
    name: 'frida_spawn',
    description: 'Spawn a target in suspended state, attach immediately, and return a session handle. Load instrumentation before calling frida_process_control with action resume.',
    parameters: {
      device: { type: 'string', description: 'Configured device alias; defaults to defaultDevice.' },
      program: { type: 'string', required: true, description: 'Executable path or mobile application identifier allowed by deployment policy.' },
      argv: { type: 'array', items: { type: 'string' }, description: 'Arguments after argv[0].' },
      env: { type: 'json', description: 'Optional object containing string environment overrides.' },
      cwd: { type: 'string', description: 'Optional working directory supported by the target platform.' },
    },
    output: { schema: ATTACH_OUTPUT, render: (_args, value) => renderJson(value) },
    timeoutMs,
    async execute(args, exec) {
      return await ctx.frida.runtime.spawn(
        ownerOf(exec),
        args.device,
        args.program,
        spawnRequest(args.argv, args.env, args.cwd),
        exec.signal,
      )
    },
  }))

  ctx.tools.register(defineTool({
    name: 'frida_load_script',
    description: 'Create and load one Frida agent in an attached session. Provide exactly one audited template or raw JavaScript source. Raw source requires capabilityProfile full.',
    parameters: {
      sessionId: { type: 'string', required: true, description: 'Agent-owned session handle from frida_attach or frida_spawn.' },
      name: { type: 'string', description: 'Human-readable script name.' },
      template: { type: 'string', enum: [...TEMPLATE_IDS], description: 'Audited built-in script template.' },
      templateArgs: { type: 'json', description: 'Template-specific argument object.' },
      source: { type: 'string', description: 'Raw Frida JavaScript. Do not embed credentials; tool arguments are durable session data.' },
      runtime: { type: 'string', enum: ['default', 'qjs', 'v8'], description: 'Frida JavaScript runtime; defaults to default.' },
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          scriptId: { type: 'string', required: true },
          sessionId: { type: 'string', required: true },
          name: { type: 'string', required: true },
          state: { type: 'string', const: 'loaded', required: true },
          nextCursor: { type: 'integer', required: true },
        },
      },
      render: (_args, value) => renderJson(value),
    },
    timeoutMs,
    async execute(args, exec) {
      return await ctx.frida.runtime.loadScript(ownerOf(exec), {
        sessionId: args.sessionId,
        ...(args.name === undefined ? {} : { name: args.name }),
        ...(args.template === undefined ? {} : { template: args.template }),
        ...(args.templateArgs === undefined ? {} : { templateArgs: args.templateArgs }),
        ...(args.source === undefined ? {} : { source: args.source }),
        ...(args.runtime === undefined ? {} : { runtime: args.runtime }),
      }, exec.signal)
    },
  }))

  ctx.tools.register(defineTool({
    name: 'frida_call_rpc',
    description: 'Call one rpc.exports function on a loaded Frida script and return its canonical JSON or bounded binary result.',
    parameters: {
      scriptId: { type: 'string', required: true, description: 'Agent-owned script handle.' },
      exportName: { type: 'string', required: true, description: 'RPC export name, such as run.' },
      args: { type: 'array', items: { type: 'json' }, description: 'Positional JSON arguments; defaults to an empty array.' },
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          scriptId: { type: 'string', required: true },
          exportName: { type: 'string', required: true },
          result: { type: 'json', required: true },
        },
      },
      render: (_args, value) => renderJson(value),
    },
    timeoutMs,
    async execute(args, exec) {
      return {
        scriptId: args.scriptId,
        exportName: args.exportName,
        result: await ctx.frida.runtime.callRpc(ownerOf(exec), args.scriptId, args.exportName, args.args ?? [], exec.signal),
      }
    },
  }))

  ctx.tools.register(defineTool({
    name: 'frida_read_events',
    description: 'Read bounded Frida script messages after a cursor. Use nextCursor on subsequent calls; droppedCount reports events lost to the ring-buffer limit.',
    parameters: {
      scriptId: { type: 'string', required: true, description: 'Agent-owned script handle.' },
      cursor: { type: 'integer', description: 'Last consumed sequence number; defaults to 0.' },
      limit: { type: 'integer', description: 'Maximum events, from 1 to eventBufferSize; defaults to 100.' },
      waitMs: { type: 'integer', description: 'Long-poll duration from 0 to 30000 milliseconds; defaults to 0.' },
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          scriptId: { type: 'string', required: true },
          events: { type: 'array', items: { type: 'json' }, required: true },
          nextCursor: { type: 'integer', required: true },
          droppedCount: { type: 'integer', required: true },
        },
      },
      render: (_args, value) => renderJson(value),
    },
    timeoutMs: Math.max(timeoutMs, 31_000),
    isConcurrencySafe: () => true,
    async execute(args, exec) {
      const result = await ctx.frida.runtime.readEvents(
        ownerOf(exec),
        args.scriptId,
        args.cursor ?? 0,
        args.limit ?? Math.min(100, ctx.frida.config.eventBufferSize),
        args.waitMs ?? 0,
        exec.signal,
      )
      return { ...result, events: result.events.map(event => ({ ...event }) as unknown as JsonValue) }
    },
  }))

  ctx.tools.register(defineTool({
    name: 'frida_process_control',
    description: 'Resume a process spawned in suspended state, or kill a session process when kill is explicitly enabled. This tool only accepts agent-owned session handles.',
    parameters: {
      sessionId: { type: 'string', required: true, description: 'Agent-owned session handle.' },
      action: { type: 'string', enum: ['resume', 'kill'], required: true },
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          sessionId: { type: 'string', required: true },
          pid: { type: 'integer', required: true },
          action: { type: 'string', enum: ['resume', 'kill'], required: true },
          state: { type: 'string', enum: ['running', 'killed'], required: true },
        },
      },
      render: (_args, value) => renderJson(value),
    },
    timeoutMs,
    async execute(args, exec) {
      return await ctx.frida.runtime.processControl(ownerOf(exec), args.sessionId, args.action, exec.signal)
    },
  }))

  ctx.tools.register(defineTool({
    name: 'frida_close',
    description: 'Unload one Frida script or close one session. Closing a session unloads all child scripts before detaching.',
    parameters: {
      resourceType: { type: 'string', enum: ['script', 'session'], required: true },
      resourceId: { type: 'string', required: true },
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          resourceType: { type: 'string', enum: ['script', 'session'], required: true },
          resourceId: { type: 'string', required: true },
          closed: { type: 'boolean', required: true },
        },
      },
      render: (_args, value) => renderJson(value),
    },
    timeoutMs,
    async execute(args, exec) {
      return await ctx.frida.runtime.close(ownerOf(exec), args.resourceType, args.resourceId)
    },
  }))
}
