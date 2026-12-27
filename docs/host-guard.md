# Alarm and emergency stop (Windows)

`network-ai alarm` tells you when a program touches a file that nobody should open, and when the instructions of your AI tools change. `network-ai emergency-stop` cuts the internet of the computer with one action.

Both are for programs that do **not** go through Network-AI. Nothing is active until you set it up, and one command takes all of it back.

```powershell
network-ai alarm on            # set up both (Windows asks for administrator rights)
network-ai alarm status        # does it work?
network-ai alarm list          # the trap files and any problems, in an administrator window
network-ai alarm off           # remove everything
network-ai emergency-stop      # the same as the desktop shortcut
network-ai emergency-stop undo
```

| Option of `alarm on` | Meaning |
| --- | --- |
| `--ignore <program>` | Full path of a program that may open the trap files, such as a backup program. Repeatable. |
| `--keep <program>` | A program that the emergency stop never closes: a full path, or a name such as `Tool.exe`. A full path is safer, because any program can take a name. Repeatable. |
| `--watch <file>` | Another instruction file to watch, such as the `CLAUDE.md` of a project. It must be on a drive of this computer. Repeatable. |

To change the options, run `alarm off` and then `alarm on` again.

## The alarm

Setup makes three files that look like passwords and keys. Their contents are random and open nothing. When a program reads, changes, or deletes one, Windows records it, and a window shows the program, its place, and what started it. The same happens when a program gives one a second name, but Windows does not say which program did that. Reading the file under that name shows the program again. The names are different on every computer, because this code is public.

**Do not open the trap files yourself,** and do not tell an AI tool their names. A program that searches your whole user folder also finds them. That is a real alarm, even when you asked for the search.

Microsoft Defender and Windows Search are ignored. If your backup program raises an alarm, set the alarm up again with `--ignore`.

## Changed instructions

Every five minutes, Windows compares the instruction and settings files of Claude Code, Codex, Gemini CLI, Cursor, Copilot, and Windsurf in your user folder with the last check. A window shows which file is new, changed, or deleted. It cannot show who did it. A file that the check cannot open three times in a row gives a message too. Tools also change their own settings, for example when you allow a command for good.

## The emergency stop

Press **Emergency stop** on the desktop or in the alarm window:

1. All network connections are switched off, also those that have no cable or network now. Windows does not ask for administrator rights, so this is quick.
2. A window shows programs that touched a trap file, what started them, and known AI tools. The program that touched a trap file is already chosen. You decide what is closed. Unsaved work in those programs is lost.

The internet stays off, also after a restart, until you press **Undo emergency stop** on the desktop and agree to the question of Windows. It asks for "Task Scheduler", because a prepared task does the undo. The undo switches on only what the stop switched off, and works without internet. By hand: Windows Settings, Network & internet, Advanced network settings, **Enable**.

The alarm never starts the stop by itself.

## What setup changes

| Change | Undone by `alarm off` |
| --- | --- |
| `C:\Program Files\Network-AI Guard` with one script and its data. Only administrators can change it. | Deleted |
| Three trap files in three new folders in your user folder | Deleted, unless somebody changed them |
| The Windows setting "Audit File System", success. Windows then records access to files that are marked for it. Only the trap files are marked by us. | Switched off again, if it was off before |
| Five scheduled tasks in `\Network-AI Guard` | Deleted |
| Two shortcuts on the desktop, for all users | Deleted |
| `%LOCALAPPDATA%\network-ai-guard-seen.txt`: which messages you closed | Stays; you can delete it |

## What it cannot do

- **A program with administrator rights can switch all of this off.**
- A program that never touches a trap file is not noticed.
- The emergency stop does not bring back data that was already sent, and it does not stop a program that needs no internet unless you close it.
- A program with your rights can close the alarm window, and can press the emergency stop. It cannot undo the stop.
- A network adapter that is plugged in after the stop, such as a phone with USB tethering, is not switched off. Press the stop again.
- The list of AI tools in the stop window is never complete. Trap files and the internet cut do not depend on it.
- Setup trusts the copy of Network-AI that you start, and Windows PowerShell with the settings of your user. Set the alarm up while you trust the computer. The same is true for `alarm off` and `alarm list`.
- After an alarm, use the two shortcuts on the desktop, not the commands. They do not use Node.js or your copy of the package.
- Windows only. It watches the user who set it up, not other users of the computer.
