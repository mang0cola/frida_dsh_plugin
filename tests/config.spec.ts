import { describe, expect, it } from 'vitest'
import { resolveConfig } from '../src/config.js'

describe('resolveConfig', () => {
  it('fills conservative defaults', () => {
    expect(resolveConfig()).toMatchObject({
      backend: 'node',
      pythonExecutable: 'python3',
      capabilityProfile: 'discovery',
      approvalMode: 'ask',
      defaultDevice: 'usb',
      allowKill: false,
    })
  })

  it('accepts an explicit Python Frida backend', () => {
    expect(resolveConfig({
      backend: 'python',
      pythonExecutable: '/opt/frida16/bin/python',
    })).toMatchObject({
      backend: 'python',
      pythonExecutable: '/opt/frida16/bin/python',
    })
  })

  it('rejects duplicate aliases and invalid remote definitions', () => {
    expect(() => resolveConfig({
      devices: [{ alias: 'same', kind: 'local' }, { alias: 'same', kind: 'usb' }],
      defaultDevice: 'same',
    })).toThrow('duplicate device alias')
    expect(() => resolveConfig({
      devices: [{ alias: 'remote', kind: 'remote' }],
      defaultDevice: 'remote',
    })).toThrow('requires address')
    expect(() => resolveConfig({ maxEventDataBytes: 100 })).toThrow('must be at least 1024')
  })
})
