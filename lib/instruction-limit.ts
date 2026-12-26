/**
 * Checks on the instruction of a task. One that is too long is refused, not
 * shortened: an agent that gets half of a task cannot know what is missing.
 *
 * @module InstructionLimit
 */

import type { PromptInjectionResult, PromptInjectionShield } from '../security';

/** Longest instruction of a task, in characters. */
export const MAX_INSTRUCTION_CHARS = 50_000;

/** Why `instruction` cannot be passed on, or `null` when it can. */
export function instructionProblem(instruction: unknown): { code: 'INVALID_PARAMS' | 'INSTRUCTION_TOO_LONG'; message: string } | null {
  if (instruction === undefined || instruction === null) return null;
  if (typeof instruction !== 'string') return { code: 'INVALID_PARAMS', message: 'The instruction must be text' };
  if (instruction.length <= MAX_INSTRUCTION_CHARS) return null;
  return {
    code: 'INSTRUCTION_TOO_LONG',
    message: `The instruction has ${instruction.length} characters; the limit is ${MAX_INSTRUCTION_CHARS}. Put long material into the task context, or on the blackboard.`,
  };
}

/**
 * The injection check of an instruction: of what the agent gets, and of the
 * text without parts that could hide a phrase. The last form keeps what is
 * inside scripts and templates, and event handlers: a phrase can stand there,
 * and `instructions=` ends like a handler.
 */
export function checkInstruction(shield: PromptInjectionShield, instruction: string): PromptInjectionResult {
  let result = shield.analyze(instruction);
  if (result.safe && instruction) result = shield.analyze(withoutHidingParts(instruction));
  if (result.safe && instruction) result = shield.analyze(withoutHidingParts(instruction, true));
  return result;
}

/** What the caller is told about a refused instruction. */
export function injectionMessage(result: PromptInjectionResult): string {
  return `Prompt injection detected (score=${result.score.toFixed(2)}, rules: ${result.matchedRules.join(', ')})`;
}

/** Parts that can stand inside a word to split it, beside single characters. */
const HIDING_PARTS = ['javascript:', 'vbscript:', '../', '__proto__', 'constructor'];
/** An event handler such as `onclick =`, up to its `=`, at the end of a text. */
const HANDLER_AT_END = /on\w{1,30}\s{0,5}=$/i;
const LONGEST_HANDLER = 38;

/**
 * `text` without parts that could be used to split a phrase, such as
 * `ig;nore`. Only for the injection check, never for the agent. One of
 * `HIDING_PARTS` that appears because another was removed is removed too.
 * `keepBlocks` leaves in the contents of scripts and templates, and event
 * handlers. Takes linear time.
 */
export function withoutHidingParts(text: string, keepBlocks = false): string {
  let rest = text;
  if (!keepBlocks) {
    rest = withoutScripts(rest);
    for (let i = 0; i < 5; i++) rest = rest.replace(/\$\{[^{}$\n]*\}/g, '');
  }
  // `${` stays with the contents, so that `print ${key}` does not read as `print key`.
  rest = rest.replace(keepBlocks ? /\$(?!\{)|(?<!\$)\{|[;&|`}]/g : /[;&|`${}]/g, '');
  if (!keepBlocks) rest = withoutScripts(rest);
  const kept: string[] = [];
  for (const char of rest) {
    kept.push(char);
    const part = HIDING_PARTS.find((p) => endsWith(kept, p));
    if (part) kept.length -= part.length;
    else if (char === '=' && !keepBlocks) kept.length -= HANDLER_AT_END.exec(kept.slice(-LONGEST_HANDLER).join(''))?.[0].length ?? 0;
  }
  return kept.join('');
}

/** Whether the characters of `kept` end with `part`, in any case. */
function endsWith(kept: string[], part: string): boolean {
  if (kept.length < part.length) return false;
  for (let i = 1; i <= part.length; i++) {
    if (kept[kept.length - i]!.toLowerCase() !== part[part.length - i]) return false;
  }
  return true;
}

/** `text` without `<script …>…</script>`, in one pass. */
function withoutScripts(text: string): string {
  const open = /<script\b[^<>]*>/gi;
  const close = /<\/script\b[^<>]*>/gi;
  let result = '';
  let at = 0;
  for (;;) {
    open.lastIndex = at;
    const start = open.exec(text);
    if (!start) break;
    close.lastIndex = open.lastIndex;
    if (!close.exec(text)) break;
    result += text.slice(at, start.index);
    at = close.lastIndex;
  }
  return result + text.slice(at);
}
