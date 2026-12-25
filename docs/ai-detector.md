# AI detector

`network-ai detect` gives you a report of the AI programs on a computer. It works on Windows and Linux.

It only looks. It never stops, deletes, or changes a program or a setting, and it needs no administrator rights. It installs nothing and does not run in the background. On Windows it starts Windows PowerShell to read the lists, and PowerShell may refresh its own start-up cache in your profile, as it does whenever it runs.

```bash
network-ai detect                # report
network-ai --json detect         # the same as JSON
network-ai detect trust <id>     # this one is mine, stop warning me
network-ai detect untrust <id>   # take that back
```

| Option | Meaning |
| --- | --- |
| `--no-save` | Do not remember this check. The detector then writes nothing. |
| `--offline` | Do not ask DNS for the addresses of AI services. Most connections are then not recognised. |
| `--state <file>` | Where earlier checks are remembered. Default: `~/.network-ai/ai-detector.json`. |

## What it looks for

| | How | Weak point |
| --- | --- | --- |
| AI tools that run | File name, the maker's name inside Windows programs, and the package that Node.js or Python runs | A renamed or new tool is missed, unless its maker's name is still inside |
| AI tools that are installed | Program lists, commands, and editor extensions | Tools that were only unpacked into a folder are missed |
| Connections to AI services | The addresses that the services have now | Services can share addresses with other websites. The report then says "possibly". |
| Programs that start with the computer | Windows: registry, startup folders, scheduled tasks, services. Linux: autostart, systemd (`/etc`, `/usr/local/lib`, and your own units), cron, shell start files. | Normal software adds these too. The first check has nothing to compare with. |

## What the words mean

- **Known:** an earlier check saw it, or you marked it as yours.
- **New:** no earlier check saw it. A startup entry whose command changed is new again.
- **Suspicious:** something does not fit, and the report says what. For example, a tool was renamed, a program runs from a temporary folder, a startup command is encoded, or an unknown program is connected to an address that only an AI service uses. It can still be harmless.

A finding that you marked as yours stays in the report. It warns you again when there is a new reason for suspicion, or when its startup command changes. The mark belongs to the place of the program, so for a running program it does not notice when another file is put in that place.

## What it cannot do

- **An empty report is no proof.** It means only that nothing known was found.
- It sees one moment. What stopped before or starts later is missed.
- A program with your rights can hide from it, or change its memory of earlier checks.
- It does not recognise AI in Google, Azure, or AWS data centres, AI behind a proxy or VPN, or connections over UDP (HTTP/3).
- It does not read every place from which a program can start. On Windows it does not read WMI subscriptions, drivers, or services that start on demand; on Linux it does not read units that a package put in `/usr/lib/systemd` or that exist only until the next restart.
- Without administrator (root) rights it sees less of other users' programs and tasks. The report says when that is so.
- It does not look inside virtual machines, containers, WSL, or browser extensions.

Every report ends with this list, and with what could not be read this time.

## Privacy

The report stays on the computer. It holds names and places of programs and the names of AI services. Command lines are read to recognise tools, but they are never shown or saved, because they can hold passwords. The memory of earlier checks holds a hash of each startup command. Someone who can read that file could test guesses for a weak password in a command, so only your user can read it (on Linux; on Windows it is in your user folder).

The only network traffic is a DNS question for the host name of each AI service on the list. `--offline` turns it off.

Check only computers that you own or may check.

## From code

```typescript
import { detectAi, formatDetectorReport } from 'network-ai';

const report = await detectAi();
console.log(formatDetectorReport(report));
```
