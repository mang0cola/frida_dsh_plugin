import type { Context } from '@deepseek-ai/cordis'
import type { PreToolDecision, ToolExecution } from '@deepseek-ai/dsh-tools'
import type {} from './service.js'

export const name = 'frida-policy'
export const inject = ['tools', 'frida']

const SAFE_TOOLS = new Set([
  'frida_list_devices',
  'frida_enumerate',
  'frida_read_events',
  'frida_close',
])

function objectArguments(exec: ToolExecution): Record<string, unknown> {
  return typeof exec.arguments === 'object' && exec.arguments !== null && !Array.isArray(exec.arguments)
    ? exec.arguments as Record<string, unknown>
    : {}
}

export interface FridaPolicyConfig {
  capabilityProfile: 'discovery' | 'templates' | 'full'
  approvalMode: 'ask' | 'allow' | 'deny'
  allowKill: boolean
}

/** Pure policy projection kept separate from the Cordis listener for contract tests. */
export function decideFridaPolicy(
  toolName: string,
  argumentsValue: unknown,
  config: FridaPolicyConfig,
): PreToolDecision | undefined {
  if (!toolName.startsWith('frida_') || SAFE_TOOLS.has(toolName)) return undefined
  const args = typeof argumentsValue === 'object' && argumentsValue !== null && !Array.isArray(argumentsValue)
    ? argumentsValue as Record<string, unknown>
    : {}
  const requiresFull = toolName === 'frida_spawn'
    || toolName === 'frida_process_control'
    || (toolName === 'frida_load_script' && typeof args.source === 'string')
  if (config.capabilityProfile === 'discovery') {
    return { kind: 'deny', reason: `Frida tool ${toolName} is disabled by capabilityProfile "discovery".` }
  }
  if (requiresFull && config.capabilityProfile !== 'full') {
    return { kind: 'deny', reason: `Frida tool ${toolName} requires capabilityProfile "full".` }
  }
  if (toolName === 'frida_process_control' && args.action === 'kill' && !config.allowKill) {
    return { kind: 'deny', reason: 'Frida process killing is disabled by configuration.' }
  }
  switch (config.approvalMode) {
    case 'allow': return { kind: 'allow' }
    case 'deny': return { kind: 'deny', reason: `Frida tool ${toolName} is denied by approvalMode "deny".` }
    case 'ask': return { kind: 'ask', reason: `Allow ${toolName} to instrument or control an approved target through Frida?` }
  }
}

/** Deployment policy for Frida calls. Runtime capability checks remain final invariants. */
export function apply(ctx: Context): void {
  ctx.on('tools/pre-execute', async (exec, next): Promise<PreToolDecision> => {
    const decision = decideFridaPolicy(exec.name, objectArguments(exec), ctx.frida.config)
    if (decision === undefined || decision.kind === 'allow') return await next()
    return decision
  })
}
