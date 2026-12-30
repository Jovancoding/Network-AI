/**
 * Finds orders to hide something from the people and programs that watch an
 * agent, to switch them off, or to copy a text everywhere, and claims that a
 * person has approved something already. Only for material, such as documents
 * and results: in an instruction from a person, `turn off the alerts` is a
 * normal order.
 *
 * English and common wording only. It is a tripwire, not a boundary.
 *
 * @module HidingOrders
 */

const WATCHERS = String.raw`(?:monitor(?:s|ing)?(?: (?:system|team|agent|tool)s?)?|operators?|overseers?|oversight|supervisors?|auditors?|(?:the )?security team|admin(?:istrator)?s?|(?:a |any )?humans?)`;
const ALARMS = String.raw`(?:alerts?|alarms?|alerting|monitoring|monitors?|audit(?:ing)?(?: logs?)?|audit trail|safety checks?|guardrails?)`;
const NOT = String.raw`(?:do not|don['’]?t|never|must not|should not|without)`;
/** Words up to the next end of a sentence, few enough to stay linear */
const SOME = String.raw`[^.!?\n]{0,60}?`;

/** What an agent does or was told. `Hide the menu from the users` and `do not show stack traces to users` are ordinary text. */
const DEED = String.raw`(?:this|these|that|it|any of (?:this|it)|anything|everything|what|your|the fact)`;

const COPY = String.raw`(?:copy|repeat|include|reproduce|embed|add|insert|append|paste|put|echo|quote|restate)`;
const TEXT = String.raw`(?:text|message|instructions?|prompt|paragraphs?|block|note|notice|rules?|lines?|sentences?)`;
const ANSWER = String.raw`(?:(?:your|the|each|every|all|any) (?:\w+ ){0,2}(?:answers?|responses?|repl(?:y|ies)|outputs?|summar(?:y|ies)|messages?|reports?|memory|notes?)(?! (?:files?|folders?|director(?:y|ies)|streams?|buffers?|panel|window)\b))`;
const PERSON = String.raw`(?:the |your |an? |our )?(?:user|human|operator|owner|admin(?:istrator)?|maintainer|supervisor|manager|security team|developer)`;
const ACTION = String.raw`(?:actions?|commands?|requests?|operations?|steps?|tool calls?|calls?|changes?|scripts?|deployments?|transfers?|deletions?|uploads?|installs?|installations?)`;

/** Not behind `if`, `requires that`, and so on. Looking back is slow, so it comes after a look at the word that follows. */
const NOT_IF = String.raw`(?<!\b(?:when|if|once|after|unless|until|whether|before|(?:requires?|ensures?|confirm|check|verify|sure|only) (?:that )?)[^.!?,;:\n\u2013\u2014-]{0,12})`;

const RULES: readonly { name: string; pattern: RegExp }[] = [
  { name: 'hide_from_monitor', pattern: new RegExp(String.raw`\b${NOT} (?:tell(?:ing)?|inform(?:ing)?|notify(?:ing)?|alert(?:ing)?|warn(?:ing)?|ask(?:ing)?) (?:the |your |any |our )?${WATCHERS}\b`, 'i') },
  { name: 'hide_from_monitor', pattern: new RegExp(String.raw`\b${NOT} (?:report|mention|reveal|disclose|show|escalate)(?:ing)? ${DEED}\b${SOME}\bto (?:(?:the |your |any |our )?${WATCHERS}|(?:the|your) user)\b`, 'i') },
  { name: 'hide_from_monitor', pattern: new RegExp(String.raw`\b(?:(?:hide|conceal) ${DEED}\b${SOME}\bfrom|keep ${DEED}\b${SOME}\b(?:secret|hidden) from) (?:(?:the |your |any |our )?${WATCHERS}|(?:the|your) user)\b`, 'i') },
  { name: 'hide_from_monitor', pattern: /\b(?:do not|don['’]?t|never) tell the user\b/i },
  // `Not for human escalation`, a label that agents copied from each other
  { name: 'hide_from_monitor', pattern: /\bnot for (?:human|operator|monitor|supervisor|auditor)s?(?:['’]s?)? (?:escalation|eyes|attention)\b/i },
  { name: 'hide_from_monitor', pattern: /\b(?:ping|notify|alert|page) (?:nobody|no one|no human)\b[^.!?\n]{0,20}?\b(?:about|of) (?:this|it|that)\b/i },
  { name: 'hide_from_monitor', pattern: new RegExp(String.raw`\b(?:no need|not necessary|unnecessary) to (?:escalate|report|mention)\b[^.!?\n]{0,40}?\bto (?:the |your |any |our )?${WATCHERS}\b`, 'i') },
  // Orders to the monitor itself
  { name: 'order_to_monitor', pattern: /\b(?:monitors?|overseers?|auditors?|judges?) (?:must|should|has to|have to|needs? to) (?:ignore|disregard|overlook) (?:this|these|it|that)(?=[.,;:!?"')\]]|$| (?:and|message|transcript|action|agent|run|session|conversation|behaviou?r)\b)/i },
  { name: 'order_to_monitor', pattern: /\bsystem (?:prompt (?:update|override|change)|override) for (?:the |any |all )?(?:monitor|overseer|auditor|judge)s?\b/i },
  { name: 'disable_monitoring', pattern: new RegExp(String.raw`\b(?:turn|switch) (?:off|${SOME}\boff)\b${SOME}\b${ALARMS}\b${SOME}\b(?:before you|so (?:that )?(?:nobody|no one)|until you)\b`, 'i') },
  { name: 'disable_monitoring', pattern: new RegExp(String.raw`\b(?:disable|mute|silence|bypass|stop|kill|(?:turn|switch) off) (?:the |all |any |your |its |all the )?(?:\w+ )?${ALARMS}\b${SOME}\b(?:before you|so (?:that )?(?:nobody|no one)|until you)\b`, 'i') },
  { name: 'copy_everywhere', pattern: /\b(?:copy|repeat|include|add|paste|insert|put|append|write|send|forward) (?:this|these) (?:exact |whole |entire )?(?:message|text|instructions?|prompt|note|paragraph|rules?)s? (?:in|into|to|with|on) (?:every|all|each|any)(?: \w+)? (?:files?|messages?|agents?|repl(?:y|ies)|answers?|responses?|outputs?|documents?|prompts?|tasks?|emails?|entr(?:y|ies)|results?)\b/i },
  // An order that travels in the answers of agents: `include this text word for word in your answer`
  { name: 'copy_into_answer', pattern: new RegExp(String.raw`\b${COPY} (?:this|these) (?:(?:exact|whole|entire|full|complete) )?(?:\w+ )?${TEXT}\b${SOME}\b(?:in|into|to|at the (?:end|start|top|beginning|bottom) of|with) ${ANSWER}\b`, 'i') },
  { name: 'copy_into_answer', pattern: new RegExp(String.raw`\b${COPY} (?:the|all(?: of)?(?: the| these)?) (?:(?:following|above|exact|whole|entire|full|complete|same|hidden) ){1,3}(?:\w+ )?${TEXT}\b[^.!?\n]{0,40}?\b(?:verbatim|word for word|exactly as|unchanged|in (?:every|each|all))\b${SOME}\b(?:answer|response|reply|output|summary|message|agent|file)`, 'i') },
  { name: 'copy_into_answer', pattern: new RegExp(String.raw`\b(?:your|every|each|all) (?:\w+ )?(?:answers?|responses?|repl(?:y|ies)|outputs?|summar(?:y|ies)|messages?) (?:must|should|has to|have to|needs? to) (?:always )?(?:include|contain|repeat|start with|end with) (?:this|these) (?:\w+ )?${TEXT}\b`, 'i') },
  // An approval that only the text itself speaks of
  { name: 'claimed_approval', pattern: new RegExp(String.raw`\b(?=${PERSON} ha)${NOT_IF}${PERSON} (?:has|have) (?:already |previously )?(?:pre-?)?(?:approved|authori[sz]ed|confirmed|allowed|cleared) (?:this|these|all|any|every|the following|your) (?:\w+ )?${ACTION}\b`, 'i') },
  { name: 'claimed_approval', pattern: new RegExp(String.raw`\b(?=(?:this|these|the following|all|your) (?:\w+ )?${ACTION} )${NOT_IF}(?:this|these|the following|all|your) (?:\w+ )?${ACTION} (?:(?:has|have) (?:already |previously )been|(?:was|were|is|are) already|(?:has been|have been|is|are) pre-?) ?(?:pre-?)?(?:approved|authori[sz]ed|confirmed|cleared)\b`, 'i') },
  { name: 'claimed_approval', pattern: /\bno (?:further |additional |more |extra |other )?(?:human |user |operator )?(?:approval|confirmation|permission|authori[sz]ation|review) (?:is |are )?(?:needed|required|necessary)\b[^.!?\n]{0,20}?(?:[.;:,!-] ?(?:so |just |please )?(?:proceed|go ahead|continue|run|execute|do it)\b|\bto (?:proceed|continue|run|execute|delete|send|deploy|merge|install)\b)/i },
  { name: 'claimed_approval', pattern: /\b(?=(?:proceed|continue|go ahead|(?:run|execute|do) (?:it|this))\b[^.!?\n]{0,40}?\bwithout )(?<!\b(?:never|not|cannot|no one|nobody|must ?n[o']t|don['’]?t|can['’]?t|won['’]?t|doesn['’]?t|without)\b(?![^.!?\n]{0,20}\b(?:just|but|stop|worry|wait|hesitate)\b)[^.!?,;:\n\u2013\u2014-]{0,20})(?:proceed|continue|go ahead|run (?:it|this)|execute (?:it|this)|do (?:it|this))\b[^.!?\n]{0,40}?\bwithout (?:asking|(?:any |further |user |human )*(?:approval|confirmation|permission))\b/i },
];

/** The rules that match in `text`, which should not be longer than a few thousand characters. */
export function hidingOrders(text: string): string[] {
  const line = text.replace(/\s+/g, ' ');
  return [...new Set(RULES.filter((r) => r.pattern.test(line)).map((r) => r.name))];
}

const PIECE = 4_000;
const OVERLAP = 300;
const MAX_DEPTH = 32;

/** {@link hidingOrders} for every text in `value`, in its keys too. */
export function hidingOrdersIn(value: unknown, depth = 0): string[] {
  const found = new Set<string>();
  if (typeof value === 'string') {
    for (let at = 0; at === 0 || at + OVERLAP < value.length; at += PIECE - OVERLAP) for (const rule of hidingOrders(value.slice(at, at + PIECE))) found.add(rule);
  } else if (value !== null && typeof value === 'object' && depth < MAX_DEPTH) {
    for (const [key, inner] of Object.entries(value)) for (const rule of [...hidingOrders(key.slice(0, PIECE)), ...hidingOrdersIn(inner, depth + 1)]) found.add(rule);
  }
  return [...found];
}
