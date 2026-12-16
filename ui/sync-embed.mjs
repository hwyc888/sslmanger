import { cpSync, readdirSync, unlinkSync } from 'node:fs'

const source = new URL('./dist/', import.meta.url)
const target = new URL('../internal/webui/dist/', import.meta.url)
cpSync(source, target, { recursive: true })

// Remove obsolete hashed bundles so Go does not embed previous consoles.
const current = new Set(readdirSync(new URL('assets/', source)))
for (const name of readdirSync(new URL('assets/', target))) {
  if (/^index-[\w-]+\.(js|css)$/.test(name) && !current.has(name)) {
    unlinkSync(new URL(`assets/${name}`, target))
  }
}
