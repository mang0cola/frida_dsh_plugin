import type { JsonValue } from './types.js'

export const TEMPLATE_IDS = [
  'enumerate-modules',
  'enumerate-exports',
  'java-classes',
  'objc-classes',
  'hook-native-export',
] as const

export type TemplateId = typeof TEMPLATE_IDS[number]

const PAGINATION = `function page(items, offset = 0, limit = 100) {
  if (!Number.isSafeInteger(offset) || offset < 0) throw new Error('offset must be a non-negative integer');
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 500) throw new Error('limit must be an integer between 1 and 500');
  const pageItems = items.slice(offset, offset + limit);
  return { items: pageItems, total: items.length, offset, limit, truncated: offset + pageItems.length < items.length };
}`

function objectArgs(value: JsonValue | undefined): Record<string, JsonValue> {
  if (value === undefined) return {}
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new Error('templateArgs must be an object')
  }
  return value
}

function stringArg(args: Record<string, JsonValue>, name: string): string {
  const value = args[name]
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new Error(`template argument ${JSON.stringify(name)} must be a non-empty string`)
  }
  return value
}

/** Render one audited built-in Frida agent. Values are embedded through JSON literals only. */
export function renderTemplate(id: TemplateId, rawArgs?: JsonValue): string {
  const args = objectArgs(rawArgs)
  switch (id) {
    case 'enumerate-modules':
      return `${PAGINATION}\nrpc.exports = { run(offset = 0, limit = 100) { const items = Process.enumerateModules().map(({ name, base, size, path }) => ({ name, base: base.toString(), size, path })); return page(items, offset, limit); } };`
    case 'enumerate-exports': {
      const moduleName = stringArg(args, 'moduleName')
      return `const target = Process.getModuleByName(${JSON.stringify(moduleName)});\n${PAGINATION}\nrpc.exports = { run(offset = 0, limit = 100) { const items = target.enumerateExports().map(({ type, name, address }) => ({ type, name, address: address.toString() })); return page(items, offset, limit); } };`
    }
    case 'java-classes':
      return `${PAGINATION}\nrpc.exports = { run(offset = 0, limit = 100) { if (!Java.available) throw new Error('Java runtime is not available'); let items = []; Java.perform(() => { items = Java.enumerateLoadedClassesSync(); }); return page(items, offset, limit); } };`
    case 'objc-classes':
      return `${PAGINATION}\nrpc.exports = { run(offset = 0, limit = 100) { if (!ObjC.available) throw new Error('Objective-C runtime is not available'); return page(Object.keys(ObjC.classes), offset, limit); } };`
    case 'hook-native-export': {
      const moduleName = stringArg(args, 'moduleName')
      const exportName = stringArg(args, 'exportName')
      return `const target = Process.getModuleByName(${JSON.stringify(moduleName)}).getExportByName(${JSON.stringify(exportName)});\nInterceptor.attach(target, {\n  onEnter(args) { send({ event: 'enter', module: ${JSON.stringify(moduleName)}, export: ${JSON.stringify(exportName)}, threadId: this.threadId, arg0: args[0].toString(), arg1: args[1].toString(), arg2: args[2].toString(), arg3: args[3].toString() }); },\n  onLeave(retval) { send({ event: 'leave', module: ${JSON.stringify(moduleName)}, export: ${JSON.stringify(exportName)}, threadId: this.threadId, retval: retval.toString() }); }\n});`
    }
  }
}
