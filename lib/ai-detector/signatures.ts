/**
 * AI detector: the AI tools and AI services it knows by name.
 *
 * A list like this is never complete. The report says so, and unknown
 * programs that start with the computer are found without it.
 *
 * @module AiDetectorSignatures
 */

/** An AI tool and how to recognise it. Names are compared without case, and without `.exe`. */
export interface AiToolSignature {
  id: string;
  name: string;
  /** Program file names. Give only names that few other programs use. */
  programs?: readonly string[];
  /** Folders whose programs with such a name are something else. */
  notUnder?: readonly string[];
  /** `ProductName` or `OriginalFilename` that the maker wrote into a Windows program. */
  products?: readonly string[];
  /** Package names in the command line of `node`, `python`, and similar hosts, or in a `node_modules` path. */
  packages?: readonly string[];
  /** Start of the name in the list of installed programs. */
  installed?: readonly string[];
  /** Ids of editor extensions. */
  extensions?: readonly string[];
}

/** An AI service and the host names its programs connect to. */
export interface AiServiceSignature {
  id: string;
  name: string;
  hosts: readonly string[];
  /** Address ranges that only this service uses (`address/bits`). Addresses found through DNS can be shared. */
  ranges?: readonly string[];
}

/** AI tools known to this version. */
export const AI_TOOLS: readonly AiToolSignature[] = [
  { id: 'claude', name: 'Claude', programs: ['claude'], products: ['Claude', 'Claude Code'], packages: ['@anthropic-ai/claude-code'], installed: ['Claude'], extensions: ['anthropic.claude-code'] },
  { id: 'chatgpt', name: 'ChatGPT', programs: ['chatgpt'], products: ['ChatGPT'], installed: ['ChatGPT', 'OpenAI.ChatGPT'] },
  { id: 'codex', name: 'Codex', programs: ['codex'], products: ['Codex'], packages: ['@openai/codex'], installed: ['Codex', 'OpenAI.Codex'], extensions: ['openai.chatgpt'] },
  { id: 'gemini-cli', name: 'Gemini CLI', programs: ['gemini'], packages: ['@google/gemini-cli'], extensions: ['google.geminicodeassist'] },
  { id: 'microsoft-copilot', name: 'Microsoft Copilot', programs: ['m365copilot'], products: ['Microsoft Copilot'], installed: ['Microsoft.Copilot', 'Microsoft Copilot'] },
  { id: 'github-copilot', name: 'GitHub Copilot', programs: ['copilot', 'copilot-language-server', 'copilot-agent'], packages: ['@github/copilot'], installed: ['GitHub Copilot'], extensions: ['github.copilot', 'github.copilot-chat'] },
  { id: 'cursor', name: 'Cursor', programs: ['cursor', 'cursor-agent'], products: ['Cursor'], installed: ['Cursor'] },
  { id: 'windsurf', name: 'Windsurf', programs: ['windsurf'], products: ['Windsurf'], installed: ['Windsurf'], extensions: ['codeium.codeium', 'codeium.windsurf'] },
  { id: 'antigravity', name: 'Antigravity', programs: ['antigravity'], products: ['Antigravity'], installed: ['Antigravity', 'Google Antigravity'] },
  { id: 'kiro', name: 'Kiro', programs: ['kiro', 'kiro-cli'], products: ['Kiro'], installed: ['Kiro'] },
  { id: 'trae', name: 'Trae', programs: ['trae'], products: ['Trae'], installed: ['Trae'] },
  { id: 'perplexity', name: 'Perplexity', programs: ['perplexity', 'comet'], products: ['Perplexity', 'Comet'], installed: ['Perplexity', 'Comet'] },
  { id: 'cline', name: 'Cline', programs: ['cline'], packages: ['cline'], extensions: ['saoudrizwan.claude-dev'] },
  { id: 'roo-code', name: 'Roo Code', extensions: ['rooveterinaryinc.roo-cline'] },
  { id: 'continue', name: 'Continue', packages: ['@continuedev/cli'], extensions: ['continue.continue'] },
  { id: 'opencode', name: 'OpenCode', programs: ['opencode'], products: ['OpenCode'], packages: ['opencode-ai'], installed: ['OpenCode'] },
  { id: 'qwen-code', name: 'Qwen Code', programs: ['qwen'], packages: ['@qwen-code/qwen-code'] },
  { id: 'openclaw', name: 'OpenClaw', programs: ['openclaw'], packages: ['openclaw'], installed: ['OpenClaw'] },
  { id: 'nemoclaw', name: 'NemoClaw', programs: ['nemoclaw', 'nemoclaw-acp', 'nemohermes', 'nemo-deepagents'], packages: ['nemoclaw'], installed: ['NemoClaw'] },
  { id: 'openshell', name: 'OpenShell', programs: ['openshell', 'openshell-gateway', 'openshell-supervisor', 'openshell-sandbox'], packages: ['openshell'], installed: ['OpenShell'] },
  // React Native has a JavaScript engine of the same name.
  { id: 'hermes-agent', name: 'Hermes Agent', programs: ['hermes', 'hermes-agent', 'hermes-acp'], notUnder: ['hermes-engine'], products: ['Hermes'], packages: ['hermes_cli', 'hermes-agent', 'hermes-acp', 'hermes'], installed: ['Hermes'] },
  { id: 'aider', name: 'Aider', programs: ['aider'], packages: ['aider'] },
  { id: 'goose', name: 'Goose', programs: ['goose', 'goosed'], products: ['Goose'], installed: ['Goose'] },
  { id: 'open-interpreter', name: 'Open Interpreter', programs: ['open-interpreter'], packages: ['interpreter'] },
  { id: 'autogpt', name: 'AutoGPT', programs: ['autogpt'], packages: ['autogpt'] },
  { id: 'ollama', name: 'Ollama', programs: ['ollama', 'ollama app'], products: ['Ollama'], installed: ['Ollama'] },
  { id: 'lm-studio', name: 'LM Studio', programs: ['lm studio', 'lm-studio'], products: ['LM Studio'], installed: ['LM Studio'] },
  { id: 'jan', name: 'Jan', programs: ['jan'], products: ['Jan'], installed: ['Jan'] },
  { id: 'gpt4all', name: 'GPT4All', programs: ['gpt4all'], products: ['GPT4All'], installed: ['GPT4All'] },
  { id: 'anythingllm', name: 'AnythingLLM', programs: ['anythingllm'], products: ['AnythingLLM'], installed: ['AnythingLLM'] },
  { id: 'llama-cpp', name: 'llama.cpp', programs: ['llama-server', 'llama-cli', 'llamafile'] },
  { id: 'koboldcpp', name: 'KoboldCpp', programs: ['koboldcpp'] },
  { id: 'localai', name: 'LocalAI', programs: ['local-ai'] },
  { id: 'vllm', name: 'vLLM', programs: ['vllm'], packages: ['vllm'] },
  { id: 'open-webui', name: 'Open WebUI', programs: ['open-webui'], packages: ['open_webui'] },
];

/**
 * AI services known to this version. Services that share their addresses with
 * a whole cloud (Google, Azure, AWS) are left out: nearly every match would be wrong.
 */
export const AI_SERVICES: readonly AiServiceSignature[] = [
  // The ranges are the ones Anthropic publishes for its API and apps.
  { id: 'anthropic', name: 'Anthropic (Claude)', hosts: ['api.anthropic.com', 'claude.ai'], ranges: ['160.79.104.0/23', '2607:6bc0::/48'] },
  { id: 'openai', name: 'OpenAI (ChatGPT)', hosts: ['api.openai.com', 'chatgpt.com'] },
  { id: 'github-copilot', name: 'GitHub Copilot', hosts: ['api.githubcopilot.com', 'api.individual.githubcopilot.com'] },
  { id: 'cursor', name: 'Cursor', hosts: ['api2.cursor.sh'] },
  { id: 'openrouter', name: 'OpenRouter', hosts: ['openrouter.ai'] },
  { id: 'mistral', name: 'Mistral', hosts: ['api.mistral.ai'] },
  { id: 'groq', name: 'Groq', hosts: ['api.groq.com'] },
  { id: 'deepseek', name: 'DeepSeek', hosts: ['api.deepseek.com'] },
  { id: 'xai', name: 'xAI (Grok)', hosts: ['api.x.ai'] },
  { id: 'perplexity', name: 'Perplexity', hosts: ['api.perplexity.ai'] },
  { id: 'cohere', name: 'Cohere', hosts: ['api.cohere.com'] },
  { id: 'together', name: 'Together AI', hosts: ['api.together.xyz'] },
  { id: 'fireworks', name: 'Fireworks AI', hosts: ['api.fireworks.ai'] },
  { id: 'huggingface', name: 'Hugging Face', hosts: ['huggingface.co', 'router.huggingface.co'] },
  { id: 'ollama', name: 'Ollama', hosts: ['ollama.com'] },
];

/** Web browsers. Someone reading a chat page in a browser is not an AI program on the computer. */
export const BROWSERS: readonly string[] = [
  'chrome', 'msedge', 'msedgewebview2', 'firefox', 'firefox-bin', 'brave', 'brave-browser', 'opera', 'vivaldi', 'chromium', 'chromium-browser', 'google-chrome', 'safari', 'arc', 'zen',
];

/** Programs that run other programs' code, so the package in the command line says what they are. */
export const SCRIPT_HOSTS: readonly string[] = ['node', 'nodejs', 'bun', 'deno', 'python', 'python3', 'pythonw', 'py', 'uv', 'uvx', 'npx', 'npm', 'electron'];
