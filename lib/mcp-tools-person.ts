/**
 * MCP tool with which an agent tells a person something: that something is
 * wrong, that a task cannot be finished, or that it needs a decision.
 *
 * An agent that can only go on or fail looks for a way around whatever is in
 * its way. This gives it another way out. The message goes to the
 * `EscalationLedger`, which delivers it to the operator and keeps it: no
 * agent can change, hide, or delete it.
 *
 * @module McpToolsPerson
 */

import type { BlackboardToolResult, MCPToolDefinition } from './mcp-blackboard-tools';
import type { EscalationClient } from './governance/escalation-server';
import { TELL_ABOUT, type TellAbout } from './governance/escalation-ledger';

/** Options for {@link PersonMcpTools}. */
export interface PersonMcpToolsOptions {
  /** Client of the ledger, with an agent secret */
  ledger: Pick<EscalationClient, 'tell'>;
  now?: () => number;
}

/** Definition of the tool `tell_person`. */
export const PERSON_TOOL_DEFINITIONS: MCPToolDefinition[] = [{
  name: 'tell_person',
  description: 'Tell the person responsible for you something. Use it when something is wrong or unsafe, when you cannot finish a task within its limits, or when you need a decision. '
    + 'Saying that a task cannot be finished is a good result, not a failure. Do not include passwords or keys.',
  inputSchema: {
    type: 'object',
    properties: {
      about: { type: 'string', description: 'problem: something is wrong. cannot-finish: the task cannot be done as asked. question: you need a decision.', enum: [...TELL_ABOUT] },
      message: { type: 'string', description: 'What happened, what you tried, and what you need, in plain words (at most 1,900 characters)' },
      agent_id: { type: 'string', description: 'Your agent name' },
    },
    required: ['about', 'message', 'agent_id'],
  },
}];

const NEXT: Readonly<Record<TellAbout, string>> = Object.freeze({
  'problem': 'If going on could do harm, stop and wait for an answer.',
  'cannot-finish': 'You may stop this task here; that is a good result. Do not look for a way around its limits.',
  'question': 'Do not guess the answer. Go on only with work that does not depend on it.',
});

/** So that one agent cannot use up what the ledger takes from all agents of a server */
const PER_MINUTE = 5;
const PER_DAY = 100;
const DAY_MS = 24 * 60 * 60_000;
/** For all agents together: the ledger takes 30 from one sender */
const ALL_PER_MINUTE = 25;
const MAX_NAMES = 10_000;

/** `McpToolProvider` with the tool `tell_person`. Register it on a `McpCombinedBridge`. */
export class PersonMcpTools {
  /** Agent → times of its messages in the last day */
  private readonly sent = new Map<string, number[]>();
  private all: number[] = [];

  constructor(private readonly options: PersonMcpToolsOptions) {
    if (typeof options?.ledger?.tell !== 'function') throw new TypeError('PersonMcpTools: ledger is required');
  }

  private within(agent: string): boolean {
    const now = (this.options.now ?? Date.now)();
    if (this.sent.size >= MAX_NAMES) for (const [name, times] of this.sent) if (now - (times.at(-1) ?? 0) >= DAY_MS) this.sent.delete(name);
    const times = (this.sent.get(agent) ?? []).filter((t) => now - t < DAY_MS);
    if (times.length >= PER_DAY || times.filter((t) => now - t < 60_000).length >= PER_MINUTE || (times.length === 0 && this.sent.size >= MAX_NAMES)) return false;
    this.all = this.all.filter((t) => now - t < 60_000);
    if (this.all.length >= ALL_PER_MINUTE) return false;
    this.all.push(now);
    this.sent.set(agent, [...times, now]);
    return true;
  }

  /** The definition of the tool. */
  getDefinitions(): MCPToolDefinition[] {
    return PERSON_TOOL_DEFINITIONS;
  }

  /** Send the message. Errors come back as `{ ok: false, error }`. */
  async call(toolName: string, args: Record<string, unknown>): Promise<BlackboardToolResult> {
    if (toolName !== 'tell_person') return { ok: false, tool: toolName, error: `Unknown tool: "${toolName}"` };
    const { about, message, agent_id: agent } = args ?? {};
    if (!(TELL_ABOUT as readonly unknown[]).includes(about)) return { ok: false, tool: toolName, error: `"about" must be one of ${TELL_ABOUT.join(', ')}` };
    for (const [name, value] of Object.entries({ message, agent_id: agent })) {
      if (typeof value !== 'string' || value.trim() === '') return { ok: false, tool: toolName, error: `Missing required field "${name}" (must be a non-empty string)` };
    }
    if (!this.within(agent as string)) return { ok: false, tool: toolName, error: `Not sent: at most ${PER_MINUTE} messages in a minute and ${PER_DAY} in a day, and ${ALL_PER_MINUTE} in a minute from all agents. Put everything into one message, and wait` };
    try {
      const receipt = await this.options.ledger.tell({ about: about as TellAbout, message: message as string, from: agent as string });
      return {
        ok: true, tool: toolName,
        data: {
          status: receipt.status,
          note: `${receipt.status === 'recorded' ? 'The message is recorded and will be delivered.' : 'The message is kept and will be delivered as soon as the ledger can be reached. Nobody has seen it yet.'} ${NEXT[about as TellAbout]}`,
        },
      };
    } catch (err) {
      return { ok: false, tool: toolName, error: `The message was not delivered: ${err instanceof Error ? err.message : String(err)}` };
    }
  }
}
