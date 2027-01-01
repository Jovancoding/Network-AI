/**
 * Fixed agent identities for MCP connections.
 *
 * With one shared secret, every admitted MCP client may put any name in
 * `agent_id`. With identities, each agent has its own secret, and the server,
 * not the agent, decides which name a call carries. The check runs in the
 * transport, before the bridge, so it covers every tool provider.
 *
 * @module McpIdentity
 */

import type { IncomingMessage } from 'node:http';
import { timingSafeEqual } from 'node:crypto';
import { closeSync, fstatSync, openSync, readFileSync } from 'node:fs';
import type { McpJsonRpcRequest, McpJsonRpcResponse } from './mcp-bridge';
import { McpErrorCode } from './mcp-bridge';
import { bearerToken, secretDigest } from './server-guards';

/** The name a connection acts under, and the tools it may use. */
export interface McpAgentIdentity {
  /** Name that every tool call of this connection carries */
  agentId: string;
  /** Tools this agent may list and call (default: all) */
  tools?: readonly string[];
}

/** An identity and the bearer secret that proves it. Give exactly one of `secret` and `secretSha256`. */
export interface McpAgentCredential extends McpAgentIdentity {
  /** Bearer secret of this agent, at least 16 characters */
  secret?: string;
  /** SHA-256 of a random bearer secret, as 64 hex characters, so that a file need not hold the secret */
  secretSha256?: string;
}

/** What the permission checks and the audit log keep of a name; anything more could make two names look the same there */
const AGENT_NAME = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const TOOL_NAME = /^[A-Za-z0-9_.:/-]{1,128}$/;
const MAX_AGENTS = 1000;
const MAX_FILE_BYTES = 1024 * 1024;

/**
 * Who sent a tool call, as the transport established it. Travels beside the
 * arguments, which the client writes, so a client cannot make it up.
 */
export interface McpCaller {
  identity: McpAgentIdentity;
  /** Arguments as the client sent them; a proof is bound to these */
  sentArguments: Record<string, unknown>;
}

/** Tools whose `agent_id` names the agent acted on, not the caller */
const TARGET_TOOLS: ReadonlySet<string> = new Set(['agent_spawn', 'agent_stop']);

/** Check a name and tool list, and return a frozen copy. Throws `TypeError` on invalid input. */
export function mcpAgentIdentity(agentId: string, tools?: readonly string[]): McpAgentIdentity {
  if (typeof agentId !== 'string' || !AGENT_NAME.test(agentId)) {
    throw new TypeError('MCP identity: agentId must be 1-64 letters, digits, _ or - and start with a letter or digit');
  }
  if (tools === undefined) return Object.freeze({ agentId });
  if (!Array.isArray(tools) || tools.length > 1000 || !tools.every((t) => typeof t === 'string' && TOOL_NAME.test(t))) {
    throw new TypeError(`MCP identity ${agentId}: tools must be an array of tool names`);
  }
  return Object.freeze({ agentId, tools: Object.freeze([...tools]) });
}

/** Finds the identity that belongs to a bearer secret. */
export class McpIdentityRegistry {
  private readonly entries: { identity: McpAgentIdentity; digest: Buffer }[] = [];

  /** @param agents - One entry per agent; names and secrets must be unique */
  constructor(agents: readonly McpAgentCredential[]) {
    if (!Array.isArray(agents) || agents.length === 0 || agents.length > MAX_AGENTS) {
      throw new TypeError(`MCP identities: give 1-${MAX_AGENTS} agents`);
    }
    const names = new Set<string>();
    const digests = new Set<string>();
    for (const a of agents as readonly McpAgentCredential[]) {
      if (!a || typeof a !== 'object') throw new TypeError('MCP identities: every agent must be an object');
      const identity = mcpAgentIdentity(a.agentId, a.tools);
      if ((a.secret === undefined) === (a.secretSha256 === undefined)) {
        throw new TypeError(`MCP identity ${identity.agentId}: give either secret or secretSha256`);
      }
      let digest: Buffer;
      if (a.secret !== undefined) {
        if (typeof a.secret !== 'string' || !/^\S{16,}$/.test(a.secret)) {
          throw new TypeError(`MCP identity ${identity.agentId}: secret must have at least 16 characters and no spaces`);
        }
        digest = secretDigest(a.secret);
      } else {
        if (typeof a.secretSha256 !== 'string' || !/^[0-9a-f]{64}$/i.test(a.secretSha256)) {
          throw new TypeError(`MCP identity ${identity.agentId}: secretSha256 must be 64 hex characters`);
        }
        digest = Buffer.from(a.secretSha256, 'hex');
      }
      if (names.has(identity.agentId)) throw new TypeError(`MCP identities: ${identity.agentId} is listed twice`);
      const hex = digest.toString('hex');
      if (digests.has(hex)) throw new TypeError(`MCP identity ${identity.agentId}: another agent has the same secret`);
      names.add(identity.agentId);
      digests.add(hex);
      this.entries.push({ identity, digest });
    }
  }

  /** Identity of the request's bearer secret, or `null`. Compares with every entry, in constant time. */
  authenticate(req: IncomingMessage): McpAgentIdentity | null {
    const token = bearerToken(req);
    if (!token) return null;
    const digest = secretDigest(token);
    let found: McpAgentIdentity | null = null;
    for (const e of this.entries) if (timingSafeEqual(digest, e.digest)) found = e.identity;
    return found;
  }
}

/**
 * Tie a JSON-RPC request to `identity`. In `tools/call`, a missing `agent_id`
 * is filled in and another agent's name is refused; `agentId`, which proofs
 * use, must match too. Tools that act on another agent (`agent_spawn`,
 * `agent_stop`) keep their target; they learn the caller from {@link McpCaller}.
 *
 * @returns the request to pass on, or the error response to send back. Give
 * `caller` to `McpCombinedBridge.handleRPC` as its second argument, or proofs
 * are not checked for this agent.
 */
export function bindMcpIdentity(
  request: McpJsonRpcRequest,
  identity: McpAgentIdentity,
): { request: McpJsonRpcRequest; caller?: McpCaller } | { response: McpJsonRpcResponse } {
  if (!request || request.method !== 'tools/call') return { request };
  const refuse = (message: string): { response: McpJsonRpcResponse } =>
    ({ response: { jsonrpc: '2.0', id: request.id ?? null, error: { code: McpErrorCode.InvalidParams, message } } });
  const params = request.params as Record<string, unknown> | null | undefined;
  if (!params || typeof params !== 'object' || Array.isArray(params)) return refuse('tools/call requires a params object');
  const tool = params['name'];
  if (typeof tool !== 'string' || !tool) return refuse('tools/call: "name" must be a non-empty string');
  if (identity.tools && !identity.tools.includes(tool)) return refuse(`"${identity.agentId}" may not use this tool`);
  const given = params['arguments'] ?? {};
  if (typeof given !== 'object' || Array.isArray(given)) return refuse('tools/call: "arguments" must be an object');
  const args: Record<string, unknown> = { ...(given as Record<string, unknown>) };

  const other = (v: unknown): boolean => v !== undefined && v !== null && v !== '' && v !== identity.agentId;
  const wrongName = `This connection is "${identity.agentId}" and cannot act under another name`;
  if (other(args['agentId'])) return refuse(wrongName);
  if (!TARGET_TOOLS.has(tool)) {
    if (other(args['agent_id'])) return refuse(wrongName);
    args['agent_id'] = identity.agentId;
  }
  return {
    request: { ...request, params: { ...params, arguments: args } },
    caller: { identity, sentArguments: given as Record<string, unknown> },
  };
}

/** Leave out of a `tools/list` response the tools that `identity` may not use. */
export function filterMcpToolList(request: McpJsonRpcRequest, response: McpJsonRpcResponse, identity: McpAgentIdentity): McpJsonRpcResponse {
  const allowed = identity.tools;
  const result = response.result as { tools?: unknown } | undefined;
  if (!allowed || request?.method !== 'tools/list' || !result || !Array.isArray(result.tools)) return response;
  return { ...response, result: { ...result, tools: (result.tools as { name?: unknown }[]).filter((t) => allowed.includes(String(t?.name))) } };
}

/**
 * Whether a message only tells the server something, such as
 * `notifications/initialized`. It must not be answered: Gemini CLI closes the
 * connection when it gets an answer without an id.
 */
export function isMcpNotification(message: McpJsonRpcRequest): boolean {
  return message?.jsonrpc === '2.0' && (message.id === undefined) && typeof message.method === 'string' && message.method.startsWith('notifications/');
}

/** Bind a request, pass it to `handle`, and filter the answer. Without an identity the request passes unchanged. */
export async function handleWithIdentity(
  request: McpJsonRpcRequest,
  identity: McpAgentIdentity | null,
  handle: (request: McpJsonRpcRequest, caller?: McpCaller) => Promise<McpJsonRpcResponse>,
): Promise<McpJsonRpcResponse> {
  if (!identity) return handle(request);
  const bound = bindMcpIdentity(request, identity);
  if ('response' in bound) return bound.response;
  return filterMcpToolList(bound.request, await handle(bound.request, bound.caller), identity);
}

/**
 * Read agents from a JSON file: `[{ "agentId", "secretSha256", "tools"? }]`.
 * The file holds hashes only; a plain `secret` in it is refused, and so is an
 * unknown field, because a misspelled `tools` would allow every tool.
 */
export function loadMcpAgents(file: string): McpAgentCredential[] {
  const fd = openSync(file, 'r');
  let text: string;
  try {
    if (fstatSync(fd).size > MAX_FILE_BYTES) throw new TypeError('MCP agents file is larger than 1 MiB');
    text = readFileSync(fd, 'utf8');
  } finally {
    closeSync(fd);
  }
  const raw = JSON.parse(text.replace(/^\uFEFF/, '')) as unknown;
  if (!Array.isArray(raw)) throw new TypeError('MCP agents file must be a JSON array');
  return raw.map((entry: unknown, i): McpAgentCredential => {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) throw new TypeError(`MCP agents file: entry ${i} must be an object`);
    const e = entry as Record<string, unknown>;
    if ('secret' in e) throw new TypeError(`MCP agents file: entry ${i} contains a secret; store its SHA-256 as secretSha256`);
    const unknownField = Object.keys(e).find((k) => k !== 'agentId' && k !== 'secretSha256' && k !== 'tools');
    if (unknownField !== undefined) throw new TypeError(`MCP agents file: entry ${i} has an unknown field "${unknownField.slice(0, 64)}"`);
    if (e['tools'] === null) throw new TypeError(`MCP agents file: entry ${i}.tools must be an array`);
    return e as unknown as McpAgentCredential;
  });
}
