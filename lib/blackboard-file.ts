/**
 * The layout of `swarm-blackboard.md`.
 *
 * Network-AI owns the `Knowledge Cache` section and the lines with the time
 * and hash at the top. Everything else belongs to whoever wrote it: people and
 * other tools keep tasks, signals, and history in the other sections, so a
 * save must leave them as they are.
 *
 * @module BlackboardFile
 */

const CACHE_SECTION = /^## Knowledge Cache(?:\n|$)/;
/** The lines at the top that every save writes anew. */
const OWN_LINE = /^(?:# Swarm Blackboard|Last Updated: .*|Content Hash: .*)$/;

const EMPTY_BEFORE = `## Active Tasks
| TaskID | Agent | Status | Started | Description |
|--------|-------|--------|---------|-------------|

`;
const EMPTY_AFTER = `## Coordination Signals
<!-- Agent availability status -->

## Execution History
<!-- Chronological log of completed tasks -->
`;

/** Where a `## ` line starts. Lines inside a closed code fence are examples, not headings. */
function headings(text: string): number[] {
  const found: number[] = [];
  let fence: { mark: string; before: number } | null = null;
  for (let start = 0; start < text.length;) {
    const end = text.indexOf('\n', start) + 1 || text.length;
    const line = text.slice(start, end);
    if (line.startsWith('## ')) found.push(start);
    const m = /^ {0,3}(`{3,}|~{3,})(.*)/.exec(line);
    if (m && fence === null) {
      fence = { mark: m[1]!, before: found.length };
    } else if (m && fence !== null && m[1]!.startsWith(fence.mark)) {
      if (m[2]!.trim() === '') {
        found.length = fence.before;
        fence = null;
      } else {
        // Somebody forgot to close the one before. It must not swallow the cache section.
        fence = { mark: m[1]!, before: found.length };
      }
    }
    start = end;
  }
  return found;
}

/** The parts of the file: what stands before the first heading, and then every section with its heading. Joined, they are the text again. */
function split(content: string): string[] {
  const text = content.replace(/^\uFEFF/, '').replace(/\r\n/g, '\n');
  let starts = headings(text);
  // The real section can only seem to be in a fence, when somebody forgot to close one. Its entries matter more than an example.
  if (!starts.some((at) => CACHE_SECTION.test(text.slice(at, at + 20)))) {
    const all = [...text.matchAll(/(?<=^|\n)## /g)].map((m) => m.index!);
    if (all.some((at) => CACHE_SECTION.test(text.slice(at, at + 20)))) starts = all;
  }
  return [text.slice(0, starts[0] ?? text.length), ...starts.map((at, i) => text.slice(at, starts[i + 1] ?? text.length))];
}

/** The text below the `## Knowledge Cache` heading, or `null` when the file has no such section. */
export function knowledgeCacheOf(content: string): string | null {
  const section = split(content).find((s) => CACHE_SECTION.test(s));
  return section === undefined ? null : section.replace(CACHE_SECTION, '');
}

/**
 * The whole file with a new `Knowledge Cache` section.
 *
 * @param previous  The file as it is now, or `null` when there is none.
 * @param cache  The new text of the section. No line of it may start with `## `.
 * @param header  The lines below the title.
 */
export function renderBlackboardFile(previous: string | null, cache: string, header: readonly string[]): string {
  const top = `# Swarm Blackboard\n${header.map((l) => `${l}\n`).join('')}\n`;
  const own = `## Knowledge Cache\n${cache}\n\n`;
  if (previous === null || previous.trim() === '') return top + EMPTY_BEFORE + own + EMPTY_AFTER;

  const [preamble, ...sections] = split(previous);
  const kept = preamble!.split('\n').filter((l) => !OWN_LINE.test(l)).join('\n').trim();
  const found = sections.findIndex((s) => CACHE_SECTION.test(s));
  const at = found === -1 ? sections.length : found;
  // Only the first cache section is ever read. Another one could bring deleted entries back.
  const others = (list: readonly string[]): string => list.filter((s) => !CACHE_SECTION.test(s)).join('');
  const before = others(sections.slice(0, at));
  const after = others(sections.slice(at));
  return top + (kept === '' ? '' : `${kept}\n\n`) + before + (before === '' || before.endsWith('\n') ? '' : '\n') + own + after;
}
