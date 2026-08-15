import { describe, expect, it } from 'vitest'
import { decideFridaPolicy } from '../src/policy.js'

describe('decideFridaPolicy', () => {
  it('leaves discovery and cleanup calls to the remaining policy chain', () => {
    expect(decideFridaPolicy('frida_enumerate', {}, {
      capabilityProfile: 'discovery', approvalMode: 'deny', allowKill: false,
    })).toBeUndefined()
    expect(decideFridaPolicy('frida_close', {}, {
      capabilityProfile: 'discovery', approvalMode: 'deny', allowKill: false,
    })).toBeUndefined()
  })

  it('requires full mode for raw scripts and process control', () => {
    expect(decideFridaPolicy('frida_load_script', { source: 'send(1)' }, {
      capabilityProfile: 'templates', approvalMode: 'allow', allowKill: false,
    })).toMatchObject({ kind: 'deny' })
    expect(decideFridaPolicy('frida_process_control', { action: 'resume' }, {
      capabilityProfile: 'templates', approvalMode: 'allow', allowKill: false,
    })).toMatchObject({ kind: 'deny' })
  })

  it('asks for enabled instrumentation and denies disabled killing', () => {
    expect(decideFridaPolicy('frida_attach', { pid: 7 }, {
      capabilityProfile: 'templates', approvalMode: 'ask', allowKill: false,
    })).toMatchObject({ kind: 'ask' })
    expect(decideFridaPolicy('frida_process_control', { action: 'kill' }, {
      capabilityProfile: 'full', approvalMode: 'allow', allowKill: false,
    })).toMatchObject({ kind: 'deny' })
  })
})
