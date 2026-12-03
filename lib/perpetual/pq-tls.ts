/**
 * Perpetual Runtime — post-quantum TLS key-exchange check (Phase 6.10).
 *
 * Network-AI terminates no TLS itself; the authority, egress proxy, and
 * upstreams sit behind the operator's TLS terminators. Traffic recorded today
 * can be decrypted later by a quantum attacker ("harvest now, decrypt later")
 * unless the key exchange is post-quantum. This check connects offering
 * **only** the hybrid group `X25519MLKEM768` (ML-KEM-768, FIPS 203): if the
 * handshake succeeds, the endpoint negotiates post-quantum key exchange.
 *
 * Needs a Node.js build with OpenSSL ≥ 3.5 (Node 22.20+ / 24); older builds
 * report `clientSupportsPq: false` instead of guessing.
 *
 * @module PerpetualPqTls
 */

import * as tls from 'tls';
import { isIP } from 'net';

/** The hybrid TLS group probed for. */
export const PQ_TLS_GROUP = 'X25519MLKEM768';

/** Result of {@link checkPostQuantumTls}. */
export interface PqTlsResult {
  target: string;
  host: string;
  port: number;
  /** Whether this Node.js build can offer ML-KEM at all */
  clientSupportsPq: boolean;
  /** Endpoint negotiated X25519MLKEM768 (null when not determinable) */
  pqHybrid: boolean | null;
  /** Endpoint also completes a classical-only (X25519) handshake */
  classicalAccepted: boolean | null;
  protocol?: string;
  error?: string;
  /** `pqHybrid === true` and no error */
  ok: boolean;
}

/** Options for {@link checkPostQuantumTls}. */
export interface PqTlsOptions {
  /** Extra trusted CA certificates (PEM) for private authorities */
  ca?: string | Buffer;
  /** Default true; set false only to probe key exchange on an untrusted test endpoint */
  rejectUnauthorized?: boolean;
  /** Per-handshake timeout (default 10 s) */
  timeoutMs?: number;
}

/** Whether this Node.js build can offer the hybrid ML-KEM TLS group. */
export function postQuantumTlsSupported(): boolean {
  try {
    tls.createSecureContext({ ecdhCurve: PQ_TLS_GROUP });
    return true;
  } catch {
    return false;
  }
}

/** Parse `https://host[:port]`, `host:port`, `[v6]:port`, or `host` (port 443). */
export function parseTlsTarget(target: string): { host: string; port: number } {
  if (typeof target !== 'string' || target.length === 0 || target.length > 512) throw new TypeError('TLS target must be a host, host:port, or https:// URL');
  const url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(target) ? target : `https://${target}`);
  if (url.protocol !== 'https:' && url.protocol !== 'wss:') throw new TypeError(`${target}: only https:// (or wss://) targets use TLS`);
  const host = url.hostname.replace(/^\[|\]$/g, '');
  const port = url.port ? Number(url.port) : 443;
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) throw new TypeError(`${target}: invalid host or port`);
  return { host, port };
}

const CERT_ERRORS = /CERT|SELF_SIGNED|UNABLE_TO_VERIFY|UNABLE_TO_GET_ISSUER|HOSTNAME|ALTNAME/;

function handshake(host: string, port: number, group: string, opts: PqTlsOptions): Promise<{ ok: boolean; protocol?: string; code?: string; message?: string }> {
  return new Promise((resolve) => {
    let done = false;
    const finish = (r: { ok: boolean; protocol?: string; code?: string; message?: string }) => {
      if (done) return;
      done = true;
      socket.destroy();
      resolve(r);
    };
    const socket = tls.connect({
      host,
      port,
      servername: isIP(host) ? undefined : host,
      ecdhCurve: group,
      minVersion: 'TLSv1.3',
      ca: opts.ca,
      rejectUnauthorized: opts.rejectUnauthorized ?? true,
    }, () => finish({ ok: true, protocol: socket.getProtocol() ?? undefined }));
    socket.setTimeout(opts.timeoutMs ?? 10_000, () => finish({ ok: false, code: 'ETIMEDOUT', message: 'handshake timed out' }));
    socket.on('error', (err: NodeJS.ErrnoException) => finish({ ok: false, code: err.code, message: err.message }));
  });
}

/**
 * Check whether `target` negotiates hybrid post-quantum TLS key exchange
 * (X25519MLKEM768). Never throws for network errors; reports them.
 */
export async function checkPostQuantumTls(target: string, opts: PqTlsOptions = {}): Promise<PqTlsResult> {
  const { host, port } = parseTlsTarget(target);
  const base = { target, host, port };
  if (!postQuantumTlsSupported()) {
    return { ...base, clientSupportsPq: false, pqHybrid: null, classicalAccepted: null, ok: false, error: `this Node.js build (OpenSSL ${process.versions.openssl}) cannot offer ${PQ_TLS_GROUP}; use Node.js 22.20+ or 24 (OpenSSL 3.5+)` };
  }
  const pq = await handshake(host, port, PQ_TLS_GROUP, opts);
  if (!pq.ok && pq.code && CERT_ERRORS.test(pq.code)) {
    return { ...base, clientSupportsPq: true, pqHybrid: null, classicalAccepted: null, ok: false, error: `certificate not trusted (${pq.code}); pass the authority CA` };
  }
  if (!pq.ok && !(pq.code ?? '').startsWith('ERR_SSL_')) {
    return { ...base, clientSupportsPq: true, pqHybrid: null, classicalAccepted: null, ok: false, error: `${pq.code ?? 'error'}: ${pq.message || 'connection failed'}` };
  }
  const classical = await handshake(host, port, 'X25519', opts);
  return {
    ...base,
    clientSupportsPq: true,
    pqHybrid: pq.ok,
    classicalAccepted: classical.ok,
    protocol: pq.protocol ?? classical.protocol,
    ok: pq.ok,
    ...(pq.ok ? {} : { error: `${PQ_TLS_GROUP} refused — key exchange is classical only (harvest-now-decrypt-later exposure)` }),
  };
}

/** One-line summary of a result. */
export function formatPqTls(r: PqTlsResult): string {
  const where = `${r.host}:${r.port}`;
  if (r.ok) return `PQ     ${where}  ${PQ_TLS_GROUP} negotiated (${r.protocol ?? 'TLS'})${r.classicalAccepted ? '; classical X25519 also accepted' : ''}`;
  return `NO-PQ  ${where}  ${r.error ?? 'not post-quantum'}`;
}
