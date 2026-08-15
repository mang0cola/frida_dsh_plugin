import { describe, expect, it } from 'vitest'
import { renderTemplate } from '../src/templates.js'

describe('Frida script templates', () => {
  it.each([
    'enumerate-modules',
    'java-classes',
    'objc-classes',
  ] as const)('paginates %s output before returning it', (template) => {
    const source = renderTemplate(template)
    expect(source).toContain('total: items.length')
    expect(source).toContain('limit > 500')
  })

  it('paginates module exports and embeds arguments as JSON literals', () => {
    const source = renderTemplate('enumerate-exports', { moduleName: 'lib"quoted.so' })
    expect(source).toContain('total: items.length')
    expect(source).toContain('lib\\"quoted.so')
  })
})
