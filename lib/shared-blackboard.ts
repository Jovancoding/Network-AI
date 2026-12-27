/**
 * Namespace-scoped, identity-verified shared state for multi-agent coordination.
 *
 * Every write is identity-verified (agent token), namespace-checked,
 * size-validated, cleaned of unsafe keys, and atomically persisted through
 * the pluggable {@link BlackboardBackend}.
 *
 * @module SharedBlackboard
 */

import { FileBackend } from './blackboard-backend';
import type { BlackboardBackend } from './blackboard-backend';
import { InputSanitizer, PIIRedactor } from '../security';
import {
  IdentityVerificationError,
  NamespaceViolationError,
  ValidationError,
} from './errors';
import { noticedEntry } from './caution';
import { CONFIG } from './orchestrator-types';
import { matchesSecret, secretDigest } from './server-guards';
import { membersMerge, packValue, unpackValue, type PackedValue } from './plain-data';
import type { BlackboardEntry } from './orchestrator-types';

/** Deepest nesting of a value. */
const MAX_NESTING = 500;

/** The name under which `SharedBlackboard` stores `key`. */
export function storedBlackboardKey(key: string): string {
  // Keys must be safe for markdown headings -- no #, newlines, or markdown syntax
  return key.replace(/[#\n\r\u2028\u2029|`]/g, '_').slice(0, 256);
}

/**
 * Namespace-scoped, identity-verified shared state for multi-agent coordination.
 *
 * Every write is identity-verified (agent token), namespace-checked,
 * size-validated, cleaned of unsafe keys, and atomically persisted through
 * {@link LockedBlackboard}.
 *
 * @example
 * ```typescript
 * const bb = new SharedBlackboard('./workspace');
 * bb.registerAgent('analyst', 'secret-token', ['task:', 'analytics:']);
 * bb.write('task:revenue', { q4: 42_000 }, 'analyst', 3600, 'secret-token');
 * const entry = bb.read('task:revenue');
 * ```
 */
export class SharedBlackboard {
  private backend: BlackboardBackend;
  private agentTokens: Map<string, Buffer> = new Map(); // agentId -> SHA-256 of the verified token
  private agentNamespaces: Map<string, string[]> = new Map(); // agentId -> allowed prefixes
  private piiRedactor: PIIRedactor | null = null;

  constructor(backendOrPath: string | BlackboardBackend, options?: { enablePIIRedaction?: boolean }) {
    if (typeof backendOrPath === 'string') {
      if (!backendOrPath || backendOrPath.trim() === '') {
        throw new ValidationError('basePath must be a non-empty string');
      }
      this.backend = new FileBackend(backendOrPath);
    } else {
      if (!backendOrPath || typeof backendOrPath !== 'object') {
        throw new ValidationError('backend must be a BlackboardBackend instance');
      }
      this.backend = backendOrPath;
    }
    if (options?.enablePIIRedaction) {
      this.piiRedactor = new PIIRedactor();
    }
  }

  /**
   * Enable or disable PII redaction on writes.
   */
  setPIIRedaction(enabled: boolean): void {
    this.piiRedactor = enabled ? new PIIRedactor() : null;
  }

  /**
   * Register a verified agent identity. Only agents with registered tokens
   * can write to the blackboard. The orchestrator registers agents after
   * verifying their identity through the AuthGuardian.
   */
  registerAgent(agentId: string, verificationToken: string, allowedNamespaces: string[] = ['*']): void {
    if (!agentId || typeof agentId !== 'string' || agentId.trim() === '') {
      throw new ValidationError('agentId must be a non-empty string');
    }
    if (!verificationToken || typeof verificationToken !== 'string') {
      throw new ValidationError('verificationToken must be a non-empty string');
    }
    if (!Array.isArray(allowedNamespaces)) {
      throw new ValidationError('allowedNamespaces must be an array of strings');
    }
    this.agentTokens.set(agentId, secretDigest(verificationToken));
    this.agentNamespaces.set(agentId, allowedNamespaces);
  }

  /**
   * Check if an agent is allowed to access a key based on namespace rules.
   */
  private canAccessKey(agentId: string, key: string): boolean {
    const namespaces = this.agentNamespaces.get(agentId);
    if (!namespaces) return false;
    if (namespaces.includes('*')) return true;
    return namespaces.some(ns => key.startsWith(ns));
  }

  /**
   * Verify that the calling agent is who they claim to be.
   */
  private verifyAgent(agentId: string, token?: string): boolean {
    const registered = this.agentTokens.get(agentId);
    // If no token system is configured for this agent, allow (backward compat)
    if (!registered) return true;
    return matchesSecret(token, registered);
  }

  /**
   * Validate value size and structure before writing.
   * Prevents DoS via oversized writes and circular data.
   */
  private validateValue(value: unknown): { valid: boolean; reason?: string } {
    try {
      const serialized = JSON.stringify(value);
      if (serialized.length > CONFIG.maxBlackboardValueSize) {
        return { valid: false, reason: `Value exceeds max size (${serialized.length} > ${CONFIG.maxBlackboardValueSize} bytes)` };
      }
      return { valid: true };
    } catch {
      return { valid: false, reason: 'Value cannot be serialized (circular reference or invalid structure)' };
    }
  }

  /**
   * Refuse a value that is too large to be written, before anything reads all of it.
   * @throws {@link ValidationError} when it is
   */
  assertFits(value: unknown): void {
    let packed: PackedValue;
    try {
      packed = packValue(value);
    } catch {
      throw new ValidationError('Value cannot be serialized (circular reference or invalid structure)');
    }
    const { valid, reason } = this.validateValue(packed.types ? [packed.value, packed.types] : packed.value);
    if (!valid) throw new ValidationError(reason!);
  }

  /**
   * Sanitize a key to prevent markdown injection.
   */
  private sanitizeKey(key: string): string {
    return storedBlackboardKey(key);
  }

  /**
   * Read an entry from the blackboard by key.
   *
   * @param key - The entry key to look up
   * @returns The entry, or `null` if not found or expired
   * @throws {@link ValidationError} if `key` is not a non-empty string
   */
  read(key: string): BlackboardEntry | null {
    const entry = this.entry(key);
    noticedEntry(entry);
    return entry;
  }

  private entry(key: string): BlackboardEntry | null {
    if (!key || typeof key !== 'string') {
      throw new ValidationError('key must be a non-empty string');
    }
    const entry = this.backend.read(key);
    if (!entry) return null;
    // Normalize field name for backward compatibility
    return {
      key: entry.key,
      value: entry.value,
      sourceAgent: (entry as any).source_agent ?? (entry as any).sourceAgent ?? 'unknown',
      timestamp: entry.timestamp,
      ttl: entry.ttl,
    };
  }

  /**
   * Write to the blackboard with identity verification, namespace checks,
   * value validation, and removal of unsafe keys. Text is stored unchanged:
   * escape it where it is shown. Uses LockedBlackboard for
   * atomic file-system writes.
   *
   * @param key - The key to write
   * @param value - The value (size-checked; the keys `__proto__`, `constructor`, and `prototype` are dropped)
   * @param sourceAgent - Agent claiming to write (verified against registered token)
   * @param ttl - Optional TTL in seconds
   * @param agentToken - Optional verification token for identity check
   */
  write(key: string, value: unknown, sourceAgent: string, ttl?: number, agentToken?: string): BlackboardEntry {
    // 1. Verify agent identity
    if (!this.verifyAgent(sourceAgent, agentToken)) {
      throw new IdentityVerificationError(sourceAgent);
    }

    // 2. Namespace check
    if (!this.canAccessKey(sourceAgent, key)) {
      throw new NamespaceViolationError(sourceAgent, key);
    }

    // 3. Sanitize key
    const safeKey = this.sanitizeKey(key);
    if (safeKey === '__proto__' || safeKey === 'constructor' || safeKey === 'prototype') throw new ValidationError(`'${safeKey}' cannot be a key`);

    // 4. Validate value size/structure
    // On the plain form, so that the content of a Map or Set is checked and cleaned like everything else.
    let packed: PackedValue;
    try {
      packed = packValue(value);
    } catch {
      throw new ValidationError('Value cannot be serialized (circular reference or invalid structure)');
    }
    const validation = this.validateValue(packed.types ? [packed.value, packed.types] : packed.value);
    if (!validation.valid) {
      throw new ValidationError(validation.reason!);
    }

    // 5. Drop unsafe keys -- the text stays exactly as the agent wrote it
    let sanitizedValue: unknown;
    try {
      sanitizedValue = InputSanitizer.dropUnsafeKeys(packed.value);
    } catch {
      // A Map counts as two levels. Its content must not get past the cleaning.
      if (packed.types) throw new ValidationError('A value with a Map, Set, or Date is nested too deeply');
      // Deeply nested JSON: the unsafe keys go all the same
      try {
        sanitizedValue = InputSanitizer.dropUnsafeKeys(packed.value, MAX_NESTING);
      } catch {
        throw new ValidationError(`The value is nested deeper than ${MAX_NESTING} levels`);
      }
    }

    // 5b. PII redaction -- strip emails, SSNs, credit cards, phones, IPs
    if (this.piiRedactor) {
      const { redacted } = this.piiRedactor.redactObject(sanitizedValue);
      sanitizedValue = redacted;
    }

    if (packed.types) {
      if (membersMerge(sanitizedValue, packed.types, false)) throw new ValidationError('Two keys of a Map are the same after cleaning');
      sanitizedValue = unpackValue(sanitizedValue, packed.types);
    }

    // 6. Write through backend (atomic when using FileBackend; in-memory for MemoryBackend)
    const entry = this.backend.write(safeKey, sanitizedValue, sourceAgent, ttl);

    // Normalize for backward compat
    return {
      key: entry.key,
      value: entry.value,
      sourceAgent: (entry as any).source_agent ?? sourceAgent,
      timestamp: entry.timestamp,
      ttl: entry.ttl,
    };
  }

  /**
   * Keep a finished result for reuse. One that is too large to store is not
   * kept, so its task runs again; the result itself is not lost.
   */
  cacheResult(key: string, value: unknown, sourceAgent: string, ttl: number, agentToken?: string): void {
    try {
      this.write(key, value, sourceAgent, ttl, agentToken);
    } catch (err) {
      if (!(err instanceof ValidationError)) throw err;
    }
  }

  /**
   * Check whether a key exists on the blackboard (not expired).
   * @param key - The entry key to check
   */
  exists(key: string): boolean {
    return this.entry(key) !== null;
  }

  /**
   * Get a full snapshot of all blackboard entries.
   */
  getSnapshot(): Record<string, BlackboardEntry> {
    const snapshot = this.allEntries();
    for (const entry of Object.values(snapshot)) noticedEntry(entry);
    return snapshot;
  }

  private allEntries(): Record<string, BlackboardEntry> {
    const raw = this.backend.getSnapshot();
    const normalized: Record<string, BlackboardEntry> = {};
    for (const [key, entry] of Object.entries(raw)) {
      normalized[key] = {
        key: entry.key,
        value: entry.value,
        sourceAgent: (entry as any).source_agent ?? (entry as any).sourceAgent ?? 'unknown',
        timestamp: entry.timestamp,
        ttl: entry.ttl,
      };
    }
    return normalized;
  }

  /**
   * Get a namespace-scoped snapshot -- only returns keys an agent is allowed to see.
   * Prevents data leakage between agents.
   */
  getScopedSnapshot(agentId: string): Record<string, BlackboardEntry> {
    if (!agentId || typeof agentId !== 'string') {
      throw new ValidationError('agentId must be a non-empty string');
    }
    const full = this.allEntries();
    const scoped: Record<string, BlackboardEntry> = {};
    for (const [key, entry] of Object.entries(full)) {
      if (this.canAccessKey(agentId, key)) {
        scoped[key] = entry;
        noticedEntry(entry);
      }
    }
    return scoped;
  }

  /**
   * Clear all entries (for testing).
   */
  clear(): void {
    // Write an empty state through locked backend
    const keys = this.backend.listKeys();
    for (const key of keys) {
      this.backend.delete(key);
    }
  }
}
