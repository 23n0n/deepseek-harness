/**
 * macOS Keychain-backed credentials provider for the DeepSeek Harness.
 *
 * The provider-managed writable source is the login Keychain rather than a
 * plaintext document: a reference's value is a generic-password item on the
 * configured Keychain service, keyed by the reference name; a stored record is
 * a JSON payload on a `record:<scope>/<id>` account of the same service.
 *
 * Resolution layers the inherited process environment over the Keychain, so
 * `DEEPSEEK_API_KEY=… dsh` or a CI secret still wins for a single run while
 * everything the Models page stores goes to the Keychain — the value is never
 * written to disk in plaintext, and an OS-user boundary (the Keychain ACL)
 * replaces the `0600`-file boundary of `credentials-local`.
 *
 * Keychain access is macOS-only; the provider fails loud at construction on
 * any other platform. The `/usr/bin/security` CLI is used because it is
 * present on every macOS and keeps the secret out of the process argument
 * list (writes feed the value through stdin).
 * @module @deepseek-ai/dsh-credentials-keychain
 */

import { Context } from '@deepseek-ai/cordis'
import { spawn } from 'node:child_process'
import {
  CredentialProvider,
  parseCredentialKey,
} from '@deepseek-ai/dsh-credentials'
import type {
  CredentialInfo,
  CredentialKey,
  CredentialRecord,
  CredentialRecordEntry,
  CredentialRecordInfo,
  CredentialRef,
  ResolvedCredential,
} from '@deepseek-ai/dsh-credentials'

/** Keychain executable; present on every macOS. */
const SECURITY = '/usr/bin/security'
/** Default Keychain service name holding every DSH credential item. */
export const DEFAULT_SERVICE = 'dsh-credentials'
/** Account prefix separating the record namespace from plain references. */
export const RECORD_ACCOUNT_PREFIX = 'record:'
/** `security` exit status meaning "the requested item does not exist". */
export const EXIT_ITEM_NOT_FOUND = 44

/** Plugin config: which Keychain service (and optionally which database). */
export interface Config {
  /** Keychain service name holding DSH credential items; defaults to {@link DEFAULT_SERVICE}. */
  service?: string
  /** Keychain database path; omit to use the default login keychain. */
  keychain?: string
}

/** Fully resolved provider parameters; defaulting happens here, never inline. */
interface ResolvedSpec {
  service: string
  keychain?: string
}

/** Resolve the runtime spec from plugin config. */
export function resolveSpec(config: Config): ResolvedSpec {
  return {
    service: config.service ?? DEFAULT_SERVICE,
    ...(config.keychain === undefined ? {} : { keychain: config.keychain }),
  }
}

/** The Keychain generic-password account a reference or record maps to. */
function accountOf(ref: string): string {
  return ref.startsWith(RECORD_ACCOUNT_PREFIX) ? ref : RECORD_ACCOUNT_PREFIX + ref
}

/**
 * Run `security` with an optional stdin payload. Rejects on a non-zero exit
 * status with the CLI's exit code attached, so callers can special-case
 * {@link EXIT_ITEM_NOT_FOUND}.
 * @param args - `security` arguments (never the secret itself).
 * @param input - optional stdin payload (used for secret writes).
 * @returns stdout on success.
 */
function security(args: string[], input?: string): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    const child = spawn(SECURITY, args)
    let stdout = ''
    let stderr = ''
    child.stdout.setEncoding('utf8')
    child.stdout.on('data', (chunk: string) => { stdout += chunk })
    child.stderr.setEncoding('utf8')
    child.stderr.on('data', (chunk: string) => { stderr += chunk })
    child.on('error', (error) => {
      reject(new Error(`security ${args.join(' ')} failed: ${error.message}`))
    })
    child.on('close', (code, signal) => {
      if (code === 0) {
        resolve(stdout)
        return
      }
      const detail = stderr.trim() ? `: ${stderr.trim()}` : ''
      const err = new Error(`security ${args.join(' ')} failed (exit ${code ?? signal})${detail}`) as Error & { exitCode?: number }
      if (code !== null) err.exitCode = code
      reject(err)
    })
    if (input !== undefined) child.stdin.write(input)
    child.stdin.end()
  })
}

/** Whether a `security` failure was "item not found" (exit 44). */
function isNotFound(error: unknown): boolean {
  return (error as { exitCode?: number }).exitCode === EXIT_ITEM_NOT_FOUND
}

/**
 * macOS Keychain-backed credentials provider (`dsh-credentials` service).
 */
export class KeychainCredentialProvider extends CredentialProvider {
  private readonly spec: ResolvedSpec

  constructor(ctx: Context, config: Config = {}) {
    super(ctx)
    this.spec = resolveSpec(config)
    if (process.platform !== 'darwin') {
      throw new Error('dsh-credentials-keychain: macOS only')
    }
  }

  private base(): string[] {
    return this.spec.keychain === undefined ? [] : ['-k', this.spec.keychain]
  }

  /** Resolve one reference: environment wins, then the Keychain. */
  async resolve(ref: CredentialRef): Promise<ResolvedCredential | undefined> {
    const env = process.env[ref]
    if (env !== undefined && env !== '') return { value: env, source: 'env' }
    const value = await this.find(accountOf(ref))
    return value === undefined ? undefined : { value, source: 'keychain' }
  }

  async describe(ref: CredentialRef): Promise<CredentialInfo> {
    const env = process.env[ref]
    if (env !== undefined && env !== '') return { configured: true, source: 'env', writable: false }
    const present = await this.has(accountOf(ref))
    return {
      configured: present,
      writable: true,
      ...(present ? { source: 'keychain' as string } : {}),
    }
  }

  async set(ref: CredentialRef, value: string): Promise<void> {
    if (value == null || value === '') throw new Error('dsh-credentials-keychain: refusing to store an empty secret')
    // `security add-generic-password -w` with no argument reads the value from
    // stdin and, for a new item, re-prompts for confirmation — feeding the
    // value twice satisfies that without ever placing it on argv. An `-U`
    // update consumes only the first line; the extra line is harmless.
    await security([...this.base(), 'add-generic-password', '-U', '-s', this.spec.service, '-a', accountOf(ref), '-w'], `${value}\n${value}\n`)
    this.notifyUpdated(ref)
  }

  async unset(ref: CredentialRef): Promise<void> {
    try {
      await security([...this.base(), 'delete-generic-password', '-s', this.spec.service, '-a', accountOf(ref)])
      this.notifyUpdated(ref)
    } catch (error) {
      if (isNotFound(error)) return
      throw error
    }
  }

  async readRecord(key: CredentialKey): Promise<CredentialRecord | undefined> {
    const raw = await this.find(accountOf(key))
    if (raw === undefined) return undefined
    try {
      return JSON.parse(raw) as CredentialRecord
    } catch {
      return undefined
    }
  }

  async describeRecord(key: CredentialKey): Promise<CredentialRecordInfo> {
    const record = await this.readRecord(key)
    return {
      configured: record !== undefined,
      writable: true,
      ...(record === undefined ? {} : { kind: record.kind }),
    }
  }

  async listRecords(): Promise<readonly CredentialRecordEntry[]> {
    const entries: CredentialRecordEntry[] = []
    for (const account of await this.accounts()) {
      if (!account.startsWith(RECORD_ACCOUNT_PREFIX)) continue
      const raw = await this.find(account)
      if (raw === undefined) continue
      let record: CredentialRecord
      try {
        record = JSON.parse(raw) as CredentialRecord
      } catch {
        continue
      }
      entries.push({ key: parseCredentialKey(account.slice(RECORD_ACCOUNT_PREFIX.length)), kind: record.kind })
    }
    return entries
  }

  async modifyRecord(
    key: CredentialKey,
    mutate: (current: CredentialRecord | undefined) => Promise<CredentialRecord | undefined>,
  ): Promise<CredentialRecord | undefined> {
    const account = accountOf(key)
    const current = await this.readRecord(key)
    const next = await mutate(current)
    if (next === undefined) return current
    await this.writeRecord(account, next)
    this.notifyRecordUpdated(key)
    return next
  }

  async deleteRecord(key: CredentialKey): Promise<void> {
    try {
      await security([...this.base(), 'delete-generic-password', '-s', this.spec.service, '-a', accountOf(key)])
      this.notifyRecordUpdated(key)
    } catch (error) {
      if (isNotFound(error)) return
      throw error
    }
  }

  private async writeRecord(account: string, record: CredentialRecord): Promise<void> {
    const payload = JSON.stringify(record)
    await security([...this.base(), 'add-generic-password', '-U', '-s', this.spec.service, '-a', account, '-w'], `${payload}\n${payload}\n`)
  }

  /** Find a generic-password item's secret; `undefined` while absent. */
  private async find(account: string): Promise<string | undefined> {
    try {
      const out = await security([...this.base(), 'find-generic-password', '-s', this.spec.service, '-a', account, '-w'])
      return out.replace(/[\r\n]+$/, '')
    } catch (error) {
      if (isNotFound(error)) return undefined
      throw error
    }
  }

  /** Whether a generic-password item exists for an account. */
  private async has(account: string): Promise<boolean> {
    try {
      await security([...this.base(), 'find-generic-password', '-s', this.spec.service, '-a', account])
      return true
    } catch (error) {
      if (isNotFound(error)) return false
      throw error
    }
  }

  /** Every generic-password account on the configured service. */
  private async accounts(): Promise<string[]> {
    const out = await security([...this.base(), 'dump-keychain'])
    const accounts: string[] = []
    let svce: string | undefined
    let acct: string | undefined
    const flush = (): void => {
      if (svce === this.spec.service && acct !== undefined) accounts.push(acct)
      svce = undefined
      acct = undefined
    }
    for (const line of out.split('\n')) {
      // Each Keychain item is its own block, headed by `keychain: "<path>"`;
      // attribute order within a block is not stable (acct precedes svce).
      if (line.startsWith('keychain:')) {
        flush()
        continue
      }
      const svceMatch = /"svce"<blob>="(.*)"/.exec(line)
      if (svceMatch !== null) {
        svce = svceMatch[1]
        continue
      }
      const acctMatch = /"acct"<blob>="(.*)"/.exec(line)
      if (acctMatch !== null) {
        acct = acctMatch[1]
      }
    }
    flush()
    return accounts
  }
}

export default KeychainCredentialProvider
