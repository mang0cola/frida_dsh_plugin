import { Service, type Context } from '@deepseek-ai/cordis'
import type {} from '@deepseek-ai/dsh-agent'
import { Config, resolveConfig } from './config.js'
import { FridaNodeBackend } from './provider-frida-node.js'
import { FridaPythonBackend } from './provider-frida-python.js'
import { FridaRuntime } from './runtime.js'
import type { FridaConfig } from './types.js'

declare module '@deepseek-ai/cordis' {
  interface Context {
    frida: FridaService
  }
}

/** Cordis Service Provider exposing the stateful Frida runtime as ctx.frida. */
export default class FridaService extends Service {
  static Config = Config

  readonly runtime: FridaRuntime
  readonly config

  constructor(ctx: Context, config: FridaConfig = {}) {
    super(ctx, 'frida')
    this.config = resolveConfig(config)
    const backend = this.config.backend === 'python'
      ? new FridaPythonBackend(this.config.pythonExecutable)
      : new FridaNodeBackend()
    this.runtime = new FridaRuntime(backend, this.config)

    ctx.on('agent/disposed', ({ agent }) => this.runtime.cleanupOwner(agent))
    ctx.effect(() => async () => {
      await this.runtime.dispose()
    })
  }
}
