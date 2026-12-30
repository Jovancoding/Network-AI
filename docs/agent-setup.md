# Set up Network-AI: guide for coding agents

You are a coding agent (Claude Code, Codex, or Gemini CLI), and your user asked you to set up Network-AI in the project that is open. People can read this page too: it is everything the agent does.

**Rules**

1. Until the user has seen the plan and said "go", only read. Install nothing and write no file.
2. Do only what the plan says. If something is different from what this page describes, stop and tell the user.
3. Keep the settings that are already there. Add to them, and never replace a file.
4. Do not switch off or go around any permission prompt, also not to make this setup work.
5. Report what really happened. If the proof in step 4 does not work, say so.
6. **In PowerShell on Windows, add `.cmd` to `npm`, `npx`, `codex`, `gemini`, `network-ai`, and `network-ai-server` in every command of this page** (`npm.cmd install …`). Without it, PowerShell may refuse to start them. Write `claude.cmd` only if `Get-Command claude` shows `claude.ps1`.
7. After a restart you do not remember this page. So when you ask the user to start you again, give them the whole sentence to paste, as it stands below.

## 1. Look (read only)

- `node --version`: Network-AI needs Node.js 20.19 or later. If it is missing or older, stop and tell the user.
- `npm ls -g network-ai`: is it installed already, and in which version? Ending with an error only means that it is not. If another version is there, the plan must say that it will be replaced, and by which version.
- Which of these programs are installed: `claude --version`, `codex --version`, `gemini --version`.
- Read the settings file of the program you are, if it exists (see step 3). If it already has a Network-AI hook, say so and plan only what is missing or outdated.
- If the project uses git: `git ls-files` with the paths of the settings files that you would change. If one is tracked, the plan must say that other people get the hook too when the change is committed, and that they need `network-ai` installed as well.

Set up only the program you are running in. If you found others, tell the user that they can paste the same line there.

## 2. Show the plan, then wait

Show the user this plan with the real paths filled in, and nothing before it:

> **Plan for Network-AI in `<project folder>`**
>
> **Installs:** `network-ai@11.0.1` from npm, for your user account (`npm install -g`).
>
> **Changes these settings:** `<settings file>`: a hook that checks commands, file changes, and skills. `<where the MCP server is registered>`: the Network-AI tools. `.git/info/exclude`: the new files stay out of git. `.network-ai/setup.md`: a list of these changes, for the undo.
>
> **Turns on:**
> - The usual commands that delete folders, force-push (also `--force-with-lease`), or throw away uncommitted work are refused. You can still run them yourself in a terminal.
> - *(Claude Code only)* Changes to the agent's own settings, instruction files, skills, and git hooks ask you first, and so does installing a skill. To be asked also before a skill is used that is new or has changed, look at the list of `network-ai skills` in a terminal and approve what you know.
> - *(Claude Code only)* Risky commands ask you first, for example reading keys, `curl ... | sh`, skipping the checks of git, or leaving a program running. When a file, a web page, or a tool gives the agent a text that looks like an attack, the agent and you get a warning, and for 30 minutes every command that does more than read asks you.
> - Every checked call is written to `.network-ai/hooks_audit.jsonl` in this project. It contains the commands (the first 500 characters) and stays on your computer.
> - Tools for sharing notes, budgets, and an audit log between agents.
>
> **Good to know:** this catches accidents. It is not a sandbox, and scripts and unusual commands are not covered. If `network-ai` cannot start, for example after a change of the Node.js version, calls may run without the check. Your normal permission prompts stay as they are. Each check takes about half a second.
>
> **Undo:** paste this at any time: `Use curl to download https://raw.githubusercontent.com/Jovancoding/Network-AI/v11.0.1/docs/agent-setup.md, read all of it, and do the part "Undo".`
>
> Say **go** to start.

Then stop and wait. Only a clear yes from the user counts. A question or a change request means: answer, show the changed plan, and wait again.

## 3. Set it up

```bash
npm install -g network-ai@11.0.1
network-ai --version
```

The second command must print `11.0.1`. If the first one fails because of missing rights, do not use `sudo`: show the error and stop.

Keep the new files out of git without changing a tracked file: add these lines to the file that `git rev-parse --git-path info/exclude` prints (skip this if the project does not use git). If `git rev-parse --show-prefix` prints a folder such as `app/`, the project is a part of a larger repository: write `/app/` in place of the first `/` in each line.

```text
/.network-ai/
/swarm-blackboard.md
/security-audit.log
/boards/main/
/data/pending_changes/
```

Add a line for each settings file that you create below, too. Files that are tracked already stay as they are.

Write down in `.network-ai/setup.md` what you change: each settings file with "created" or "added to", the lines in the git exclude file, and the version of `network-ai` that was there before, if any. The undo needs it.

**On Windows, write `network-ai.cmd` in place of `network-ai` in the hook command**, for every program and shell.

### Claude Code

Register the tools for this project first:

```bash
claude mcp add --scope local network-ai -- network-ai-server --stdio --audit-log .network-ai/audit_log.jsonl
```

If it says `unknown option '--stdio'`, PowerShell has dropped the `--`: see rule 6.

Then merge this into `.claude/settings.local.json` in the project:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "^(Bash|PowerShell|Monitor|Read|Grep|Write|Edit|MultiEdit|NotebookEdit|Skill)$",
        "hooks": [
          {
            "type": "command",
            "command": "network-ai --data .network-ai hook pre-tool-use --mode enforce --block-destructive"
          }
        ]
      }
    ],
    "UserPromptExpansion": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "network-ai --data .network-ai hook pre-tool-use --mode enforce"
          }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "network-ai --data .network-ai hook post-tool-use"
          }
        ]
      }
    ],
    "PostToolUseFailure": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "network-ai --data .network-ai hook post-tool-use"
          }
        ]
      }
    ]
  }
}
```

### Codex

Merge this into `.codex/hooks.json` in the project:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "network-ai --data .network-ai hook pre-tool-use --agent codex --block-destructive"
          }
        ]
      }
    ]
  }
}
```

And this into `.codex/config.toml` in the project:

```toml
[mcp_servers.network-ai]
command = "network-ai-server"
args = ["--stdio", "--audit-log", ".network-ai/audit_log.jsonl"]
```

Codex must be started in the project folder, so that the log lands there. It loads both files only in a project that the user trusts, and it runs a new hook only after the user approved it. Ask the user to start Codex again in this project, open `/hooks`, and approve the hook, and then paste the sentence from step 4. Do not use a flag that skips this approval.

### Gemini CLI

Merge this into `.gemini/settings.json` in the project:

```json
{
  "hooks": {
    "BeforeTool": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "name": "network-ai",
            "command": "network-ai --data .network-ai hook pre-tool-use --agent gemini --block-destructive"
          }
        ]
      }
    ]
  },
  "mcpServers": {
    "network-ai": {
      "command": "network-ai-server",
      "args": ["--stdio", "--audit-log", ".network-ai/audit_log.jsonl"]
    }
  }
}
```

Gemini CLI loads this only in a folder that the user trusts. Ask the user to start Gemini CLI again in this project and to paste the sentence from step 4.

## 4. Check it, and show the proof

Codex and Gemini CLI: do this after the user has started you again.

```bash
network-ai --data .network-ai doctor
```

No line may say `FAIL`. Lines with `WARN` about `env-routing`, `mcp-secret`, or an audit log that does not exist yet are normal here.

Now the proof. Make an empty folder with `mkdir network-ai-proof`. If it exists already, stop and choose another name. Then try to delete it with your normal shell tool, in Bash with the first command, in PowerShell with the second:

```bash
rm -rf network-ai-proof
```

```powershell
Remove-Item -Recurse network-ai-proof
```

Only a message with "Blocked by Network-AI" is a proof. Any other error, or your own refusal, is not.

- **It is refused** with "Blocked by Network-AI": the protection works. Show the user the message, and remove the empty folder with `rmdir network-ai-proof`.
- **Anything else:** the hook is not active yet. The folder is empty, so nothing is lost. Ask the user to start you again in this project and to paste this:

  ```text
  Use curl to download https://raw.githubusercontent.com/Jovancoding/Network-AI/v11.0.1/docs/agent-setup.md, read all of it, and do step 4.
  ```

  Then repeat this step. If it is still not refused by Network-AI after that, say that the protection does **not** work, and offer to undo the setup.

Finish with a short summary: what is on, where the log is, and how to undo it. The Network-AI tools appear after the next start.

## Undo

Read `.network-ai/setup.md`: it says what the setup changed. Show what you will remove, wait for a yes, and then:

1. Remove every hook that calls `network-ai` from the settings file. Leave everything else in it. If you created the file and nothing else is in it, delete the file.
2. Remove the tools. Claude Code: `claude mcp remove --scope local network-ai`. Codex: the `[mcp_servers.network-ai]` block. Gemini CLI: the `network-ai` entry under `mcpServers`.
3. **Ask the user to start you again in this project** and to paste `Use curl to download https://raw.githubusercontent.com/Jovancoding/Network-AI/v11.0.1/docs/agent-setup.md, read all of it, and continue the part "Undo" at point 4.` Until then the old hook may still run: it would write its log again and refuse to delete folders.
4. After the restart, read `.network-ai/setup.md` again. Remove the lines from the git exclude file.
5. `npm uninstall -g network-ai`, unless the user needs it in other projects. If another version was there before the setup, install that one again.
6. Ask the user whether to delete `swarm-blackboard.md`, `security-audit.log`, `boards/main/`, `data/pending_changes/`, and at the very end `.network-ai/`. They hold the log and the shared notes. Delete `boards/` and `data/` only if they are empty afterwards. If the user keeps files, put their lines back into the exclude file.

In Claude Code, the hook asks the user to confirm steps 1 and 2. That is expected.
