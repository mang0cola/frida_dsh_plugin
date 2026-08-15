import { describe, expect, it } from 'vitest'
import { apply } from '../src/tools.js'

describe('Frida tool bundle', () => {
  it('registers the complete schema-validated tool family', () => {
    const registered: Array<{ name: string }> = []
    const ctx = {
      frida: {
        config: {
          operationTimeoutMs: 30_000,
          eventBufferSize: 1_000,
        },
        runtime: {},
      },
      tools: {
        register(definition: { name: string }) {
          registered.push(definition)
        },
      },
    }

    apply(ctx as never)

    expect(registered.map(tool => tool.name)).toEqual([
      'frida_list_devices',
      'frida_enumerate',
      'frida_attach',
      'frida_spawn',
      'frida_load_script',
      'frida_call_rpc',
      'frida_read_events',
      'frida_process_control',
      'frida_close',
    ])
  })
})
