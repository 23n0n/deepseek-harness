import { randomUUID } from 'node:crypto'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { Context } from '@deepseek-ai/cordis'
import KeychainCredentialProvider from '../src/index.ts'
import { credentialKey, credentialRef } from '@deepseek-ai/dsh-credentials'

const darwin = process.platform === 'darwin'

/** A context backed by a throwaway Keychain service (never the real one). */
async function stored(): Promise<Context> {
  const ctx = new Context()
  await ctx.plugin(KeychainCredentialProvider, { service: `dsh-kc-test-${randomUUID()}` })
  return ctx
}

describe('macOS Keychain credentials provider', () => {
  describe.skipIf(!darwin)('on macOS', () => {
    let ctx: Context

    beforeEach(async () => { ctx = await stored() })
    afterEach(() => { vi.unstubAllEnvs() })

    it('round-trips a reference through set/resolve', async () => {
      const ref = credentialRef('TEST_KEYCHAIN_KEY')
      await ctx.credentials.set(ref, 'sekret')
      await expect(ctx.credentials.resolve(ref)).resolves.toEqual({ value: 'sekret', source: 'keychain' })
    })

    it('unset removes a reference', async () => {
      const ref = credentialRef('TEST_KEYCHAIN_KEY')
      await ctx.credentials.set(ref, 'sekret')
      await ctx.credentials.unset(ref)
      await expect(ctx.credentials.resolve(ref)).resolves.toBeUndefined()
    })

    it('environment wins over the Keychain for a reference', async () => {
      const ref = credentialRef('TEST_KEYCHAIN_KEY')
      await ctx.credentials.set(ref, 'keychain-value')
      vi.stubEnv(ref, 'env-value')
      await expect(ctx.credentials.resolve(ref)).resolves.toEqual({ value: 'env-value', source: 'env' })
    })

    it('round-trips a record through modifyRecord/readRecord/listRecords/deleteRecord', async () => {
      const key = credentialKey('test-scope', 'openai')
      await ctx.credentials.modifyRecord(key, () => Promise.resolve({ kind: 'api-key', key: 'sk-live', env: { ACCOUNT_ID: 'a' } }))
      await expect(ctx.credentials.readRecord(key)).resolves.toEqual({ kind: 'api-key', key: 'sk-live', env: { ACCOUNT_ID: 'a' } })
      await expect(ctx.credentials.listRecords()).resolves.toContainEqual({ key, kind: 'api-key' })
      await ctx.credentials.deleteRecord(key)
      await expect(ctx.credentials.readRecord(key)).resolves.toBeUndefined()
    })
  })
})
