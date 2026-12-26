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

/** The injection check of an instruction: of what the agent gets, and of the text without parts that could hide a phrase. */
export function checkInstruction(shield: PromptInjectionShield, instruction: string): PromptInjectionResult {
  const result = shield.analyze(instruction);
  return result.safe && instruction ? shield.analyze(withoutHidingParts(instruction)) : result;
}

/** What the caller is told about a refused instruction. */
export function injectionMessage(result: PromptInjectionResult): string {
  return `Prompt injection detected (score=${result.score.toFixed(2)}, rules: ${result.matchedRules.join(', ')})`;
}

/**
 * `text` without parts that could be used to split a phrase, such as
 * `ig;nore`. Only for the injection check, never for the agent. Every pattern
 * takes linear time.
 */
export function withoutHidingParts(text: string): string {
  let rest = withoutScripts(text);
  for (let i = 0; i < 5; i++) rest = rest.replace(/\$\{[^{}$\n]*\}/g, '');
  return rest
    .replace(/javascript:|\.\.\/|__proto__|constructor|on\w{1,30}\s{0,5}=/gi, '')
    .replace(/[;&|`${}]/g, '');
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
