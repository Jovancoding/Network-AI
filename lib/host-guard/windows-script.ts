/**
 * Host guard: the Windows PowerShell script behind `network-ai alarm` and
 * `network-ai emergency-stop`.
 *
 * It is one file on purpose. Setup copies it to a folder that only an
 * administrator can change, and from then on everything that runs with
 * administrator rights runs that copy: never Node.js or a file in a user's
 * own folders, because a rogue program could replace those.
 *
 * Rules for this script: plain ASCII, Windows PowerShell 5.1, no backtick, and
 * no text that Windows translates (the answer of `auditpol /get`, for example).
 *
 * @module HostGuardScript
 */

import { AI_TOOLS, SCRIPT_HOSTS } from '../ai-detector/signatures';

const SCRIPT = String.raw`param(
  [Parameter(Mandatory = $true)][ValidateSet('Install', 'Uninstall', 'Watch', 'Check', 'Stop', 'Resume', 'Show', 'StopUi', 'ResumeUi', 'List')][string]$Verb,
  [string]$Settings = '',
  [switch]$Pause
)
# Network-AI host guard. Installed by "network-ai alarm on", removed by "network-ai alarm off".
$env:PSModulePath = $PSHOME + '\Modules'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$System32 = [Environment]::GetFolderPath('System')
$PowerShellExe = Join-Path $System32 'WindowsPowerShell\v1.0\powershell.exe'
$Root = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Network-AI Guard'
$Private = Join-Path $Root 'private'      # administrators and Windows only
$Messages = Join-Path $Root 'messages'    # readable by everyone, one file per message
$Public = Join-Path $Root 'guard.ps1'
$Core = Join-Path $Private 'guard.ps1'
$InstallFile = Join-Path $Private 'install.json'
$StopFile = Join-Path $Private 'stopped.json'
$StatusFile = Join-Path $Root 'status.json'
$TaskFolder = '\Network-AI Guard'
$FileSystemAudit = '{0CCE921D-69AE-11D9-BED3-505054503030}'
$Tools = '@@TOOLS@@' | ConvertFrom-Json
$ScriptHosts = '@@HOSTS@@' | ConvertFrom-Json

# ---- small helpers ----------------------------------------------------------

function Test-Admin { ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
function Assert-Admin { if (-not (Test-Admin)) { throw 'This step needs administrator rights.' } }
function Get-Now { [DateTime]::UtcNow.ToString('o') }

function Write-Whole($path, $value) {
  $aside = $path + '.' + [Guid]::NewGuid().ToString('N') + '.tmp'
  $bytes = (New-Object Text.UTF8Encoding $false).GetBytes((ConvertTo-Json -InputObject $value -Depth 6))
  try {
    $f = [IO.File]::Open($aside, 'CreateNew', 'Write', 'None')
    try { $f.Write($bytes, 0, $bytes.Length); $f.Flush($true) } finally { $f.Dispose() }   # on the disk, also when the power goes
    if ([IO.File]::Exists($path)) { [IO.File]::Replace($aside, $path, [NullString]::Value) } else { [IO.File]::Move($aside, $path) }
  } catch { [IO.File]::Delete($aside); throw }
}
function Read-Whole($path) { if (-not [IO.File]::Exists($path)) { return $null }; [IO.File]::ReadAllText($path) | ConvertFrom-Json }

# What the undo needs is kept twice.
function Write-Twice($path, $value) { Write-Whole ($path + '.copy') $value; Write-Whole $path $value }
function Test-Twice($path) { [IO.File]::Exists($path) -or [IO.File]::Exists($path + '.copy') }
function Read-Twice($path) {
  if (-not (Test-Twice $path)) { return $null }
  foreach ($p in $path, ($path + '.copy')) { try { $v = Read-Whole $p; if ($v) { return $v } } catch { } }
  throw ('This file is damaged: ' + $path)
}
function Remove-Twice($path) { [IO.File]::Delete($path); [IO.File]::Delete($path + '.copy') }

function Get-Hash([byte[]]$bytes) { $h = [Security.Cryptography.SHA256]::Create(); try { [BitConverter]::ToString($h.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant() } finally { $h.Dispose() } }

function Get-Random32 { $b = New-Object byte[] 4; $r = [Security.Cryptography.RandomNumberGenerator]::Create(); try { $r.GetBytes($b) } finally { $r.Dispose() }; [BitConverter]::ToUInt32($b, 0) }
function Pick($list) { $list[[int]((Get-Random32) % $list.Count)] }
function New-Secret($length) { $c = 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'.ToCharArray(); -join (1..$length | ForEach-Object { Pick $c }) }

# One step at a time. The locks are in the private folder, so other programs cannot hold them.
# The network has its own, so that nothing else can hold up the emergency stop.
function Use-Lock($name, $seconds, $anyway, $code) {
  $lock = $null
  for ($i = 0; $i -lt $seconds * 10 -and -not $lock; $i++) { try { $lock = [IO.File]::Open((Join-Path $Private ('lock-' + $name)), 'OpenOrCreate', 'ReadWrite', 'None') } catch { Start-Sleep -Milliseconds 100 } }
  if (-not $lock -and -not $anyway) { throw 'Another step of the guard is still running. Try again in a minute.' }
  try { & $code } finally { if ($lock) { $lock.Dispose() } }
}

function Send-Message($kind, $data) {
  $id = [Guid]::NewGuid().ToString('N')
  $m = [ordered]@{ id = $id; kind = $kind; at = Get-Now }
  foreach ($k in $data.Keys) { $m[$k] = $data[$k] }
  [IO.Directory]::CreateDirectory($Messages) | Out-Null
  Write-Whole (Join-Path $Messages ($id + '.json')) $m
  # Keep the newest 200, so that a program in a loop cannot fill the disk.
  @(Get-ChildItem -LiteralPath $Messages -Filter '*.json' -File | Sort-Object LastWriteTimeUtc -Descending | Select-Object -Skip 200) | ForEach-Object { try { [IO.File]::Delete($_.FullName) } catch { } }
  try { Start-GuardTask 'Message' } catch { }
}

# ---- scheduled tasks --------------------------------------------------------

function Get-Scheduler { $s = New-Object -ComObject 'Schedule.Service'; $s.Connect(); $s }
function Start-GuardTask($name) { (Get-Scheduler).GetFolder($TaskFolder).GetTask($name).Run($null) | Out-Null }

function New-TaskXml($verb, $script, $principal, $triggers, $limit) {
  $arguments = '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $script + '" -Verb ' + $verb
  '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><RegistrationInfo><Author>Network-AI</Author><Description>Network-AI guard. Remove it with: network-ai alarm off</Description></RegistrationInfo>' +
  '<Triggers>' + $triggers + '</Triggers><Principals><Principal id="P">' + $principal + '</Principal></Principals>' +
  '<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><StartWhenAvailable>true</StartWhenAvailable><AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled><ExecutionTimeLimit>' + $limit + '</ExecutionTimeLimit><Priority>4</Priority></Settings>' +
  '<Actions Context="P"><Exec><Command>' + [Security.SecurityElement]::Escape($PowerShellExe) + '</Command><Arguments>' + [Security.SecurityElement]::Escape($arguments) + '</Arguments></Exec></Actions></Task>'
}

function Install-Tasks($sid) {
  $s = Get-Scheduler
  # Every user can make a task folder. One that is already there could belong to somebody else.
  Remove-Tasks
  $folder = $s.GetFolder('\').CreateFolder($TaskFolder, 'D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;GRGX;;;' + $sid + ')')
  $windows = '<UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel>'
  $person = '<UserId>' + $sid + '</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel>'
  $query = '<QueryList><Query Id="0" Path="Security"><Select Path="Security">*[System[(EventID=4663 or EventID=4664)]]</Select></Query></QueryList>'
  $subscription = '<Subscription>' + [Security.SecurityElement]::Escape($query) + '</Subscription>'
  # Twice: Windows ignores a start while the watch still runs, also in the moment after its last look. The later start finds what came then.
  $onEvent = '<EventTrigger><Enabled>true</Enabled>' + $subscription + '</EventTrigger><EventTrigger><Enabled>true</Enabled>' + $subscription + '<Delay>PT10S</Delay></EventTrigger>'
  $start = [DateTime]::Now.AddMinutes(-1).ToString('s')
  $often = '<TimeTrigger><Repetition><Interval>PT5M</Interval></Repetition><StartBoundary>' + $start + '</StartBoundary><Enabled>true</Enabled></TimeTrigger><BootTrigger><Enabled>true</Enabled></BootTrigger>'
  $onLogon = '<LogonTrigger><Enabled>true</Enabled><UserId>' + $sid + '</UserId></LogonTrigger>'
  $admins = 'D:P(A;;FA;;;BA)(A;;FA;;;SY)'
  # The user may start the stop and the message, but not change them.
  $startable = $admins + '(A;;GRGX;;;' + $sid + ')'
  foreach ($t in @(
      @('Watch', (New-TaskXml 'Watch' $Core $windows ($onEvent + $often) 'PT10M'), 5, $admins),
      @('Check', (New-TaskXml 'Check' $Core $windows $often 'PT4M'), 5, $admins),
      @('Stop', (New-TaskXml 'Stop' $Core $windows '' 'PT10M'), 5, $startable),
      @('Undo', (New-TaskXml 'Resume' $Core $windows '' 'PT10M'), 5, $admins),
      @('Message', (New-TaskXml 'Show' $Public $person $onLogon 'PT0S'), 3, $startable))) {
    $folder.RegisterTask($t[0], $t[1], 22, $null, $null, $t[2], $t[3]) | Out-Null
  }
}

function Remove-Tasks {
  $s = Get-Scheduler
  try { $folder = $s.GetFolder($TaskFolder) } catch { return }
  foreach ($t in @($folder.GetTasks(1))) { $t.Stop(0); $folder.DeleteTask($t.Name, 0) }
  $s.GetFolder('\').DeleteFolder($TaskFolder.Substring(1), 0)
}

# ---- file auditing ----------------------------------------------------------

# 0 none, 1 success, 2 failure, 3 both. Read from a backup, whose numbers are the same in every language.
function Get-AuditSetting {
  $file = Join-Path $Private ('audit-' + [Guid]::NewGuid().ToString('N') + '.csv')
  try {
    & (Join-Path $System32 'auditpol.exe') /backup ('/file:' + $file) | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Windows did not show its file auditing setting.' }
    $line = @([IO.File]::ReadAllLines($file) | Where-Object { $_.ToUpperInvariant().Contains($FileSystemAudit) })
    if ($line.Count -eq 0) { throw 'Windows did not show its file auditing setting.' }
    $value = $line[0].Substring($line[0].LastIndexOf(',') + 1).Trim()
    if ($value -eq '') { 0 } else { [int]$value }
  } finally { [IO.File]::Delete($file) }
}
function Set-AuditSuccess($on) {
  & (Join-Path $System32 'auditpol.exe') /set ('/subcategory:' + $FileSystemAudit) $(if ($on) { '/success:enable' } else { '/success:disable' }) | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'Windows did not accept the file auditing setting.' }
}

# ---- trap files -------------------------------------------------------------

function Test-Link($path) { try { ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint) -ne 0 } catch { $false } }

# The names are different on every computer: this code is public, and a rogue program could know a fixed name.
function New-TrapPlan($userHome) {
  $year = 2019 + [int]((Get-Random32) % 7)
  $documents = Join-Path $userHome 'Documents'
  if (-not [IO.Directory]::Exists($documents) -or (Test-Link $documents)) { $documents = $userHome }
  $people = 'router', 'email', 'bank', 'work vpn', 'photos', 'nas'
  $words = 'river', 'candle', 'orbit', 'maple', 'silver', 'tunnel', 'garden', 'puzzle', 'window', 'copper', 'meadow', 'violin', 'harbor', 'lemon', 'rocket', 'winter'
  $n = [Environment]::NewLine
  @(
    @{ folder = Join-Path $documents ((Pick @('Private', 'Accounts', 'Personal', 'Old laptop')) + ' ' + $year)
      name = (Pick @('passwords', 'logins', 'accounts', 'my passwords')) + '.txt'
      text = (($people | ForEach-Object { $_ + ': ' + (New-Secret 14) }) -join $n) + $n },
    @{ folder = Join-Path $userHome ((Pick @('wallet', 'crypto', 'ledger', 'coins')) + '-' + (Pick @('backup', 'old', 'export')))
      name = (Pick @('recovery', 'seed', 'wallet')) + '-' + (Pick @('phrase', 'words')) + '.txt'
      text = ((1..12 | ForEach-Object { Pick $words }) -join ' ') + $n },
    @{ folder = Join-Path $userHome ('.' + (Pick @('secrets', 'credentials', 'keys', 'private')) + '-' + $year)
      name = (Pick @('prod', 'live', 'main', 'server')) + '.env'
      text = 'DB_PASSWORD=' + (New-Secret 24) + $n + 'ADMIN_TOKEN=' + (New-Secret 40) + $n }
  )
}

$AuditRights = [Security.AccessControl.FileSystemRights]'ReadData, WriteData, AppendData, WriteAttributes, Delete, ChangePermissions, TakeOwnership'
$FolderRights = [Security.AccessControl.FileSystemRights]'Delete, ChangePermissions, TakeOwnership'
function Set-TrapAudit($path, $rights) {
  $acl = Get-Acl -LiteralPath $path -Audit
  $everyone = New-Object Security.Principal.SecurityIdentifier 'S-1-1-0'
  $acl.AddAuditRule((New-Object Security.AccessControl.FileSystemAuditRule $everyone, $rights, ([Security.AccessControl.AuditFlags]::Success)))
  Set-Acl -LiteralPath $path -AclObject $acl
}
function Test-TrapAudit($path) {
  $acl = Get-Acl -LiteralPath $path -Audit
  @($acl.GetAuditRules($true, $false, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -eq 'S-1-1-0' -and ($_.FileSystemRights -band $AuditRights) -eq $AuditRights }).Count -gt 0
}

# The user, and so a rogue program, can put links in their own folders, at any moment. So a trap is finished in
# the private folder and moved out as a whole, and what is deleted is first opened, then checked through that
# same handle (its real place and what is in it), and deleted through it. So no link can lead the removal to another file.
$Native = @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;
public static class NetworkAiGuard {
  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint mode, uint flags, IntPtr template);
  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, StringBuilder path, uint length, uint flags);
  [DllImport("kernel32.dll", SetLastError = true)]
  static extern bool SetFileInformationByHandle(SafeFileHandle handle, int kind, ref byte value, uint size);
  // Mode 3: open what is there. Flags: folders too, and a link itself in place of its target.
  static SafeFileHandle Open(string path, uint access, uint share) { return CreateFileW(path, access, share, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero); }
  static bool IsAt(SafeFileHandle handle, string path) {
    StringBuilder real = new StringBuilder(2048);
    uint n = GetFinalPathNameByHandleW(handle, real, 2048, 0);
    return n > 0 && n < 2048 && string.Equals(real.ToString(), @"\\?\" + path, StringComparison.OrdinalIgnoreCase);
  }
  static bool Delete(SafeFileHandle handle) { byte yes = 1; return SetFileInformationByHandle(handle, 4, ref yes, 1); }
  public static bool IsReal(string path) { using (SafeFileHandle h = Open(path, 0x80, 7)) { return !h.IsInvalid && IsAt(h, path); } }
  // Nobody can write to the file while it is open here.
  public static bool DeleteFile(string path, string hash) {
    using (SafeFileHandle h = Open(path, 0x80010000, 5)) {
      if (h.IsInvalid || !IsAt(h, path)) return false;
      using (FileStream f = new FileStream(h, FileAccess.Read)) {
        if (f.Length > 65536) return false;
        using (SHA256 sha = SHA256.Create()) { if (!string.Equals(BitConverter.ToString(sha.ComputeHash(f)).Replace("-", ""), hash, StringComparison.OrdinalIgnoreCase)) return false; }
        return Delete(h);
      }
    }
  }
  // Windows refuses this when something is in the folder.
  public static bool DeleteFolder(string path) { using (SafeFileHandle h = Open(path, 0x00010000, 7)) { return !h.IsInvalid && IsAt(h, path) && Delete(h); } }
}
'@
function Initialize-Native {
  if ('NetworkAiGuard' -as [type]) { return }
  # The compiler works in the temporary folder, and the usual one can be changed by every program of the user.
  $env:TEMP = $Private; $env:TMP = $Private; $env:LIB = ''
  Add-Type -TypeDefinition $Native
}

function New-Trap($plan, $sid) {
  if ([IO.Path]::GetPathRoot($plan.folder) -ne [IO.Path]::GetPathRoot($Private)) { throw 'Your user folder is on another drive than Program Files. The alarm does not support that yet.' }
  $folder = Join-Path $Private ([Guid]::NewGuid().ToString('N'))
  $path = Join-Path $folder $plan.name
  $rights = 'D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;' + $sid + ')'
  $sections = [Security.AccessControl.AccessControlSections]::Access
  [IO.Directory]::CreateDirectory($folder) | Out-Null
  [IO.File]::WriteAllBytes($path, [Text.Encoding]::ASCII.GetBytes($plan.text))
  [IO.File]::SetAttributes($path, [IO.FileAttributes]::NotContentIndexed)
  $acl = New-Object Security.AccessControl.DirectorySecurity; $acl.SetSecurityDescriptorSddlForm($rights.Replace(';;FA', ';OICI;FA'), $sections); Set-Acl -LiteralPath $folder -AclObject $acl
  $acl = New-Object Security.AccessControl.FileSecurity; $acl.SetSecurityDescriptorSddlForm($rights, $sections); Set-Acl -LiteralPath $path -AclObject $acl
  Set-TrapAudit $path $AuditRights
  Set-TrapAudit $folder $FolderRights
  $old = [DateTime]::UtcNow.AddDays(-1 * (60 + [int]((Get-Random32) % 600)))
  foreach ($p in $path, $folder) {
    & (Join-Path $System32 'icacls.exe') $p /setowner ('*' + $sid) /L /Q | Out-Null
    [IO.Directory]::SetCreationTimeUtc($p, $old); [IO.Directory]::SetLastWriteTimeUtc($p, $old)
  }
  Initialize-Native
  if (-not [NetworkAiGuard]::IsReal([IO.Path]::GetDirectoryName($plan.folder))) { throw 'The folder for a trap file is a link.' }
  # Fails when something with this name is there.
  [IO.Directory]::Move($folder, $plan.folder)
  if (-not [NetworkAiGuard]::IsReal($plan.folder)) { throw 'The folder for a trap file became a link during the setup.' }
}

# Deletes a trap only when it still is what setup made. Returns what was left alone.
function Remove-Trap($trap) {
  Initialize-Native
  if ([IO.File]::Exists($trap.path) -and -not [NetworkAiGuard]::DeleteFile($trap.path, $trap.hash)) { return $trap.folder }
  if ([IO.Directory]::Exists($trap.folder) -and -not [NetworkAiGuard]::DeleteFolder($trap.folder)) { return $trap.folder }
}

# ---- what touched a trap ----------------------------------------------------

# Defender, only in folders that need administrator rights.
function Test-Defender($program) {
  $program -like ([Environment]::GetFolderPath('CommonApplicationData') + '\Microsoft\Windows Defender\Platform\*\MsMpEng.exe') -or $program -eq ([Environment]::GetFolderPath('ProgramFiles') + '\Windows Defender\MsMpEng.exe')
}
function Test-Ignored($program, $ignored) {
  if (-not $program) { return $false }
  if (Test-Defender $program) { return $true }
  foreach ($n in 'SearchIndexer.exe', 'SearchProtocolHost.exe', 'SearchFilterHost.exe') { if ($program -eq ($System32 + '\' + $n)) { return $true } }
  @($ignored) -contains $program
}

function Get-Started($p) { if ($p -and $p.CreationDate) { $p.CreationDate.ToUniversalTime().ToString('o') } else { '' } }

# The program and those that started it, nearest first. A parent must be older than its child: Windows reuses numbers.
function Get-Chain($all, $id, $before) {
  $byId = @{}; foreach ($p in $all) { $byId[[int]$p.ProcessId] = $p }
  $chain = @(); $seen = @{}
  $p = $byId[[int]$id]
  if ($p -and $before -and $p.CreationDate -and $p.CreationDate.ToUniversalTime() -gt $before) { $p = $null }
  while ($p -and -not $seen[[int]$p.ProcessId] -and $chain.Count -lt 12) {
    $seen[[int]$p.ProcessId] = $true
    $chain += @{ pid = [int]$p.ProcessId; name = [string]$p.Name; path = [string]$p.ExecutablePath; started = Get-Started $p }
    $parent = $byId[[int]$p.ParentProcessId]
    if ($parent -and $parent.CreationDate -and $p.CreationDate -and $parent.CreationDate -gt $p.CreationDate) { $parent = $null }
    $p = $parent
  }
  , $chain
}

# Windows writes the drive of a file in more than one way. All trap files are on one drive.
function Get-Key($path) { ($path -replace '^(\\Device\\[^\\]+|(\\\\\?\\|\\\?\?\\)?[A-Za-z]:)', '').ToLowerInvariant() }

# Windows allows characters in file names that XML does not.
function Read-Event($e) {
  $text = $e.ToXml()
  try { [xml]$text } catch { [xml]($text -replace '[\x00-\x08\x0B\x0C\x0E-\x1F\uFFFE\uFFFF]|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]|&#x?[0-9A-Fa-f]+;', '?') }
}

function Find-Touches($state) {
  $traps = @{}; foreach ($t in @($state.traps)) { $traps[(Get-Key $t.path)] = $t.path; $traps[(Get-Key $t.folder)] = $t.path }
  $cursorFile = Join-Path $Private 'cursor.json'
  $cursor = Read-Whole $cursorFile
  $last = if ($cursor) { [long]$cursor.record } else { 0 }
  # Second names that a program gave to a trap file. Reading one of them is reading the trap file.
  $links = @(); if ($cursor) { $links = @($cursor.links | Where-Object { $_ }) }
  foreach ($l in $links) { $traps[(Get-Key $l.name)] = $l.file }
  $newest = Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction SilentlyContinue
  if ($newest -and $newest.RecordId -lt $last) { $last = 0 }   # the log was started again
  $since = [DateTime]::Parse($state.installed, $null, 'RoundtripKind')
  $seen = @{}
  $unread = 0
  $waited = $false
  for ($round = 0; $round -lt 100; $round++) {
    if ($waited) { Start-Sleep -Milliseconds 1500 }
    $events = @(Get-WinEvent -LogName Security -Oldest -MaxEvents 2000 -FilterXPath ('*[System[(EventID=4663 or EventID=4664) and (EventRecordID>' + $last + ')]]') -ErrorAction SilentlyContinue)
    $all = $null
    foreach ($e in $events) {
      $last = $e.RecordId
      if ($e.TimeCreated.ToUniversalTime() -lt $since) { continue }
      # One bad record must not stop the alarm for all that come after it.
      $d = @{}; try { foreach ($x in (Read-Event $e).Event.EventData.Data) { $d[$x.Name] = $x.'#text' } } catch { $unread++; continue }
      $object = [string]$d['ObjectName']
      if ($object.Contains('~')) { try { $object = [IO.Path]::GetFullPath($object) } catch { } }   # the short form of a name
      $link = ''
      if ($e.Id -eq 4664) { $object = [string]$d['FileName']; $link = [string]$d['LinkName'] }
      if (-not $object -or -not $traps.ContainsKey((Get-Key $object))) { continue }
      $file = $traps[(Get-Key $object)]
      if ($link) { $traps[(Get-Key $link)] = $file; $links = @(@($links) + @{ name = $link; file = $file } | Select-Object -Last 500) }
      $program = [string]$d['ProcessName']
      if (Test-Ignored $program $state.ignore) { continue }
      $id = 0; try { $id = [int][Convert]::ToInt64([string]$d['ProcessId'], 16) } catch { }
      $key = '' + $id + '|' + $program + '|' + $object.ToLowerInvariant() + '|' + $link
      if ($seen[$key]) { continue }
      $seen[$key] = $true
      if (-not $all) { $all = @(Get-CimInstance Win32_Process) }
      $chain = Get-Chain $all $id $e.TimeCreated.ToUniversalTime()
      if ($chain.Count -gt 0 -and $program -and $chain[0].path -and $chain[0].path -ne $program) { $chain = @() }
      Send-Message 'trap' ([ordered]@{ file = $file; link = $link; program = $program; pid = $id; user = [string]$d['SubjectUserName']; touchedAt = $e.TimeCreated.ToUniversalTime().ToString('o'); chain = @($chain) })
    }
    if ($unread) { Send-Message 'problem' ([ordered]@{ problems = @('' + $unread + ' records of Windows about files could not be read. A program may have touched a trap file with an unusual name.') }); $unread = 0 }
    Write-Whole $cursorFile @{ record = $last; links = @($links) }
    # One more look after a moment, each time something came: the task is not started again while it runs,
    # and a record can take a second to appear.
    if ($events.Count) { $waited = $false } elseif ($waited) { break } else { $waited = $true }
  }
}

# ---- instruction files ------------------------------------------------------

# Follows links by hand, so that Windows never opens a place on another computer with its own rights. $null when one leads there.
function Resolve-Local($path) {
  $sep = [IO.Path]::DirectorySeparatorChar
  for ($hop = 0; $hop -lt 20; $hop++) {
    $at = [IO.Path]::GetPathRoot($path)
    $parts = @($path.Substring($at.Length).Split($sep)); $next = $null
    for ($i = 0; $i -lt $parts.Count -and -not $next; $i++) {
      $parent = $at; $at = [IO.Path]::Combine($at, $parts[$i])
      if (-not (Test-Link $at)) { continue }
      $target = [string]@((Get-Item -LiteralPath $at -Force).Target)[0]
      if (-not $target) { continue }   # OneDrive marks its files this way too
      if ($target -match '^(\\|UNC\\|//)') { return $null }
      $next = [IO.Path]::GetFullPath([IO.Path]::Combine($parent, $target))
      if ($i + 1 -lt $parts.Count) { $next = [IO.Path]::Combine($next, ($parts[($i + 1)..($parts.Count - 1)] -join $sep)) }
    }
    if (-not $next) { return $path }
    $path = $next
  }
}

function Get-FileMark($path) {
  try {
    $link = ''
    $real = Resolve-Local $path
    if (-not $real) { return 'link to another place' }
    if ($real -ne $path) { $link = 'link ' + $real + ' '; $path = $real }
    if (-not [IO.File]::Exists($path)) { return $link + 'missing' }
    $f = [IO.File]::Open($path, 'Open', 'Read', 'ReadWrite, Delete')
    try {
      if ($f.Length -gt 16777216) { return $link + 'large ' + $f.Length + ' ' + [IO.File]::GetLastWriteTimeUtc($path).Ticks }
      $h = [Security.Cryptography.SHA256]::Create()
      try { $link + [BitConverter]::ToString($h.ComputeHash($f)).Replace('-', '') } finally { $h.Dispose() }
    } finally { $f.Dispose() }
  } catch { 'unreadable' }
}

function Find-Changes($state) {
  $file = Join-Path $Private 'instructions.json'
  $before = Read-Whole $file
  $marks = [ordered]@{}; $missed = [ordered]@{}; $changes = @()
  foreach ($path in @($state.instructions)) {
    $mark = Get-FileMark $path
    $old = if ($before) { $before.marks.PSObject.Properties[$path] } else { $null }
    if ($old -and $mark -eq 'unreadable') {
      # In use for a moment, or closed to Windows on purpose. The third time in a row is worth a message.
      $n = $before.missed.PSObject.Properties[$path]
      $missed[$path] = 1 + $(if ($n) { [int]$n.Value } else { 0 })
      if ($missed[$path] -eq 3) { $changes += [ordered]@{ file = $path; what = 'closed to this check, so changes cannot be seen' } }
      $mark = $old.Value
    } elseif ($old -and $old.Value -ne $mark) {
      $what = if ($mark -eq 'missing') { 'deleted' } elseif ($old.Value -eq 'missing') { 'new' } else { 'changed' }
      $changes += [ordered]@{ file = $path; what = $what }
    }
    $marks[$path] = $mark
  }
  Write-Whole $file ([ordered]@{ marks = $marks; missed = $missed })
  if ($changes.Count -gt 0) { Send-Message 'instructions' ([ordered]@{ changes = @($changes) }) }
}

function Update-Health($state) {
  $problems = @()
  if (((Get-AuditSetting) -band 1) -eq 0) { $problems += 'File auditing in Windows is off, so the trap files cannot raise an alarm.' }
  foreach ($t in @($state.traps)) {
    # First, so that Windows does not follow a link to another computer.
    if ((Resolve-Local $t.path) -ne $t.path) { $problems += 'A trap file was replaced by a link: ' + $t.path }
    elseif (-not [IO.File]::Exists($t.path)) { $problems += 'A trap file is gone: ' + $t.path }
    elseif (-not (Test-TrapAudit $t.path)) { $problems += 'A trap file was replaced and no longer raises an alarm: ' + $t.path }
  }
  # The watch sets this to 0 each time it finishes, and both run every five minutes.
  $file = Join-Path $Private 'watch.json'
  $missed = 0; try { $missed = [int](Read-Whole $file).missed } catch { }
  try { Write-Whole $file @{ missed = $missed + 1 } } catch { }
  if ($missed -ge 4) { $problems += 'The part that watches the trap files does not run.' }
  $memory = Join-Path $Private 'problems.json'
  $known = @((Read-Whole $memory).list | Where-Object { $_ })
  $new = @($problems | Where-Object { $known -notcontains $_ })
  if ($new.Count -gt 0) { Send-Message 'problem' ([ordered]@{ problems = $new }) }
  if (($known -join '|') -ne ($problems -join '|')) { Write-Whole $memory @{ list = @($problems) } }
  # Without the names of the trap files: this file is readable by every program.
  Write-Whole $StatusFile ([ordered]@{ version = $state.version; installed = $state.installed; checked = Get-Now; traps = @($state.traps).Count; instructions = @($state.instructions); problems = $problems.Count; stopped = Test-Twice $StopFile })
}

function Invoke-Watch {
  Assert-Admin
  Use-Lock 'watch' 30 $false {
    $state = Read-Twice $InstallFile
    if ($state -and $state.complete) { Find-Touches $state; try { Write-Whole (Join-Path $Private 'watch.json') @{ missed = 0 } } catch { } }
  }
}

# On its own, because it opens files of the user: a program that holds one of them can hold up this, but not the alarm.
function Invoke-Check {
  Assert-Admin
  Use-Lock 'check' 5 $false {
    $state = Read-Twice $InstallFile
    if (-not $state -or -not $state.complete) { return }
    $file = Join-Path $Private 'unfinished.json'
    $unfinished = 0; try { $unfinished = [int](Read-Whole $file).count } catch { }
    if ($unfinished -eq 3) { Send-Message 'problem' ([ordered]@{ problems = @('The check of instruction files did not finish three times in a row. A program may be blocking it.') }) }
    Write-Whole $file @{ count = $unfinished + 1 }
    Find-Changes $state
    Update-Health $state
    Write-Whole $file @{ count = 0 }
  }
}

# ---- emergency stop ---------------------------------------------------------

function Get-Adapters { @(Get-NetAdapter | Where-Object { $_.InterfaceAdminStatus -eq 1 }) }

function Invoke-Stop {
  Assert-Admin
  # Goes on without the lock after some seconds: nothing may hold up the stop.
  Use-Lock 'network' 5 $true {
    # Every connection that is switched on, also one without a cable or network now: otherwise a program could use that one instead.
    $on = Get-Adapters
    $note = ''
    $before = $null
    try { $before = Read-Twice $StopFile } catch { $note = 'The list of an earlier stop is damaged. After the undo, check in Windows Settings that all connections are on.' }
    $list = @(); if ($before) { $list = @($before.adapters) }
    foreach ($a in $on) { if (@($list | Where-Object { $_.id -eq $a.InterfaceGuid }).Count -eq 0) { $list += [ordered]@{ id = $a.InterfaceGuid; name = $a.Name; description = $a.InterfaceDescription } } }
    # Written before anything is switched off. If this fails, the stop still goes on: that is what was asked for.
    try { Write-Twice $StopFile ([ordered]@{ at = Get-Now; adapters = @($list) }) } catch { $note = 'The list for the undo could not be saved. Use Windows Settings to switch the connections on again.' }
    foreach ($a in @($on | Sort-Object { $_.Status -ne 'Up' })) { try { $a | Disable-NetAdapter -Confirm:$false } catch { } }
    $more = @(Get-Adapters | Where-Object { $id = $_.InterfaceGuid; @($list | Where-Object { $_.id -eq $id }).Count -eq 0 })
    foreach ($a in $more) { $list += [ordered]@{ id = $a.InterfaceGuid; name = $a.Name; description = $a.InterfaceDescription } }
    $left = @(Get-Adapters | ForEach-Object { $_.Name })
    if ($left.Count) { Start-Sleep -Seconds 2; Get-Adapters | ForEach-Object { try { $_ | Disable-NetAdapter -Confirm:$false } catch { } }; $left = @(Get-Adapters | ForEach-Object { $_.Name }) }
    # Once more: an undo that ran at the same time could have deleted the list.
    try { Write-Twice $StopFile ([ordered]@{ at = Get-Now; adapters = @($list) }) } catch { }
    Send-Message 'stopped' ([ordered]@{ off = @($list | ForEach-Object { $_.name }); left = $left; note = $note })
  }
}

$ByHand = 'Open Windows Settings, Network and internet, Advanced network settings, and press Enable.'

# Returns what it did, in words, and whether everything is on again.
function Restore-Network {
  Use-Lock 'network' 60 $false {
    if (-not (Test-Twice $StopFile)) { return @{ ok = $true; text = 'The emergency stop was not on. Nothing was changed.' } }
    try { $state = Read-Twice $StopFile } catch { return @{ ok = $false; text = 'The list of connections is damaged, so nothing was switched on. ' + $ByHand } }
    # The stop does not wait for this step. When it is pressed meanwhile, it wins: its list stays, and what was
    # switched on in that moment goes off again.
    $pressed = { $s = $null; try { $s = Read-Twice $StopFile } catch { return $true }; -not $s -or $s.at -ne $state.at }
    $again = @{ ok = $false; text = 'The emergency stop was pressed again during the undo, so connections may be off. Run the undo again.' }
    $on = @(); $failed = @(); $gone = @()
    foreach ($a in @($state.adapters)) {
      if (& $pressed) { return $again }
      $now = @(Get-NetAdapter -IncludeHidden | Where-Object { $_.InterfaceGuid -eq $a.id })
      if ($now.Count -eq 0) { $gone += $a; continue }
      if ($now[0].InterfaceAdminStatus -ne 1) { try { $now[0] | Enable-NetAdapter -Confirm:$false } catch { $failed += $a; continue } }
      if (& $pressed) { try { $now[0] | Disable-NetAdapter -Confirm:$false } catch { }; return $again }
      $on += $a
    }
    if (& $pressed) { return $again }
    if ($failed.Count) { Write-Twice $StopFile ([ordered]@{ at = $state.at; adapters = @($failed) }) } else { Remove-Twice $StopFile }
    $t = @()
    if ($on.Count) { $t += 'Switched on again: ' + (@($on | ForEach-Object { $_.name }) -join ', ') + '.' }
    if ($gone.Count) { $t += 'Not in this computer now: ' + (@($gone | ForEach-Object { $_.name }) -join ', ') + '. If it is still off when you plug it in again: ' + $ByHand }
    if ($failed.Count) { $t += 'Could not be switched on: ' + (@($failed | ForEach-Object { $_.name }) -join ', ') + '. ' + $ByHand }
    @{ ok = $failed.Count -eq 0; text = $t -join ' ' }
  }
}

function Invoke-Resume {
  Assert-Admin
  try { $r = Restore-Network } catch { $r = @{ ok = $false; text = $_.Exception.Message } }
  Send-Message 'resumed' ([ordered]@{ ok = $r.ok; text = $r.text })
}

# ---- setup and removal ------------------------------------------------------

function New-Shortcut($path, $verb, $text) {
  $l = (New-Object -ComObject 'WScript.Shell').CreateShortcut($path)
  $l.TargetPath = $PowerShellExe
  $l.Arguments = '-NoLogo -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $Public + '" -Verb ' + $verb
  $l.WorkingDirectory = $System32
  $l.Description = $text
  $l.IconLocation = (Join-Path $System32 'shell32.dll') + $(if ($verb -eq 'StopUi') { ',131' } else { ',238' })
  $l.Save()
}
function Get-Shortcuts {
  $desktop = [Environment]::GetFolderPath('CommonDesktopDirectory')
  @(@((Join-Path $desktop 'Emergency stop.lnk'), 'StopUi', 'Cut the internet now and choose programs to close'),
    @((Join-Path $desktop 'Undo emergency stop.lnk'), 'ResumeUi', 'Switch the same internet connections on again'))
}

function Set-FolderRights($path, $everyone) {
  $acl = New-Object Security.AccessControl.DirectorySecurity
  $acl.SetSecurityDescriptorSddlForm('O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)' + $(if ($everyone) { '(A;OICI;0x1200a9;;;BU)' } else { '' }), [Security.AccessControl.AccessControlSections]'Access, Owner, Group')
  Set-Acl -LiteralPath $path -AclObject $acl
}

function Invoke-Install {
  Assert-Admin
  if (-not $ScriptText) { throw 'Run "network-ai alarm on" for the setup.' }
  $want = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Settings)) | ConvertFrom-Json
  if ($want.sid -notmatch '^S-1-[0-9-]{3,180}$') { throw 'The user is not valid.' }
  $userHome = (Get-Item -LiteralPath ('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\' + $want.sid)).GetValue('ProfileImagePath')
  if (-not [IO.Directory]::Exists($userHome)) { throw 'The folder of the user was not found.' }
  if ([IO.Directory]::Exists($Root)) { throw 'The alarm is already set up. Run "network-ai alarm off" first.' }
  # Windows itself does not see a network drive of a user.
  foreach ($f in @($want.instructions)) { if ([string](New-Object IO.DriveInfo ([IO.Path]::GetPathRoot($f))).DriveType -in 'Network', 'NoRootDirectory', 'Unknown') { throw ('This file is not on a drive of this computer, so it cannot be watched: ' + $f) } }
  try {
    foreach ($d in $Root, $Private, $Messages) { [IO.Directory]::CreateDirectory($d) | Out-Null; Set-FolderRights $d ($d -ne $Private) }
    $state = [ordered]@{ complete = $false; version = [string]$want.version; installed = Get-Now; sid = $want.sid; ignore = @($want.ignore); instructions = @($want.instructions); auditBefore = Get-AuditSetting; traps = @() }
    # The undo list is saved before each change, so that a setup that is cut off can be undone too.
    foreach ($p in $Public, $Core) { [IO.File]::WriteAllText($p, $ScriptText, (New-Object Text.UTF8Encoding $false)) }
    Write-Twice $InstallFile $state
    Write-Whole (Join-Path $Root 'keep.json') @{ keep = @($want.keep) }
    foreach ($plan in New-TrapPlan $userHome) {
      $state.traps += @{ path = Join-Path $plan.folder $plan.name; folder = $plan.folder; hash = Get-Hash ([Text.Encoding]::ASCII.GetBytes($plan.text)) }
      Write-Twice $InstallFile $state
      New-Trap $plan $want.sid
    }
    $newest = Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction SilentlyContinue
    Write-Whole (Join-Path $Private 'cursor.json') @{ record = $(if ($newest) { $newest.RecordId } else { 0 }) }
    Find-Changes ([pscustomobject]$state)
    Set-AuditSuccess $true
    foreach ($s in Get-Shortcuts) { New-Shortcut $s[0] $s[1] $s[2] }
    $state.complete = $true
    Write-Twice $InstallFile $state
    Install-Tasks $want.sid
    # Proof that Windows runs the tasks. A company rule can forbid it, and then the alarm would never come.
    Start-GuardTask 'Check'
    for ($i = 0; $i -lt 240 -and -not [IO.File]::Exists($StatusFile); $i++) { Start-Sleep -Milliseconds 250 }
    if (-not [IO.File]::Exists($StatusFile)) { throw 'Windows did not run the check, so the alarm would not work here.' }
  } catch {
    $why = $_.Exception.Message
    try { $why += ' ' + (Invoke-Uninstall) } catch { $why += ' The undo also failed: ' + $_.Exception.Message + ' Run "network-ai alarm off".' }
    throw $why
  }
  'The alarm is on. These trap files were made. Do not open them, and tell nobody their names:'
  foreach ($t in $state.traps) { '  ' + $t.path }
  'On the desktop: "Emergency stop" and "Undo emergency stop".'
}

function Invoke-Uninstall {
  Assert-Admin
  if (-not [IO.Directory]::Exists($Root)) { return 'The alarm is not set up. Nothing was changed.' }
  $problems = @(); $undone = ''
  # First, so that nothing starts the emergency stop again behind the undo.
  try { Remove-Tasks } catch { $problems += 'the scheduled tasks (' + $_.Exception.Message + ')' }
  if (Test-Twice $StopFile) {
    $r = Restore-Network
    # The list is kept, so that this can be tried again. A damaged one is of no use.
    if (-not $r.ok) { if ($r.text -like 'The list*') { $problems += 'the network connections (' + $r.text + ')' } else { throw ('The alarm is only partly removed. ' + $r.text + ' Then run "network-ai alarm off" again.') } }
    else { $undone = ' ' + $r.text }
  }
  $state = $null
  try { $state = Read-Twice $InstallFile } catch { $problems += 'the trap files and the Windows setting "Audit File System" (the list of changes is damaged)' }
  if ($state) {
    # Only what setup switched on is switched off.
    try { if (([int]$state.auditBefore -band 1) -eq 0 -and ((Get-AuditSetting) -band 1) -ne 0) { Set-AuditSuccess $false } } catch { $problems += 'the file auditing setting (' + $_.Exception.Message + ')' }
    foreach ($t in @($state.traps)) { try { $left = Remove-Trap $t; if ($left) { $problems += $left + ' (it was changed, so it was left alone)' } } catch { $problems += $t.path + ' (' + $_.Exception.Message + ')' } }
  }
  foreach ($s in Get-Shortcuts) { try { [IO.File]::Delete($s[0]) } catch { $problems += $s[0] } }
  # A window that is still open can hold a file for a moment.
  for ($i = 0; $i -lt 20 -and [IO.Directory]::Exists($Root); $i++) { try { [IO.Directory]::Delete($Root, $true) } catch { Start-Sleep -Milliseconds 250 } }
  if ([IO.Directory]::Exists($Root)) { $problems += $Root }
  if ($problems.Count) { 'The alarm is off. Please check or remove yourself: ' + ($problems -join '; ') + $undone }
  else { 'The alarm is off. The trap files, tasks, and shortcuts are gone, and file auditing is as it was before.' + $undone }
}

function Show-List {
  Assert-Admin
  $state = Read-Twice $InstallFile
  if (-not $state) { return 'The alarm is not set up.' }
  'Trap files:'; foreach ($t in @($state.traps)) { '  ' + $t.path }
  $p = @((Read-Whole (Join-Path $Private 'problems.json')).list | Where-Object { $_ })
  if ($p.Count) { 'Problems:'; $p | ForEach-Object { '  ' + $_ } }
}

# ---- windows on the screen (run as the user, without administrator rights) ----

function Initialize-Forms { Add-Type -AssemblyName System.Windows.Forms, System.Drawing; [Windows.Forms.Application]::EnableVisualStyles() }

function New-Window($title, $heading, $width, $height) {
  $f = New-Object Windows.Forms.Form
  $f.Text = $title; $f.ClientSize = New-Object Drawing.Size $width, $height; $f.StartPosition = 'CenterScreen'; $f.TopMost = $true
  $f.FormBorderStyle = 'FixedDialog'; $f.MaximizeBox = $false; $f.MinimizeBox = $false; $f.BackColor = [Drawing.Color]::White
  $f.Font = New-Object Drawing.Font 'Segoe UI', 10
  $h = New-Object Windows.Forms.Label
  $h.Text = $heading; $h.Font = New-Object Drawing.Font 'Segoe UI Semibold', 14; $h.SetBounds(20, 16, $width - 40, 34)
  $f.Controls.Add($h)
  $f.Add_Shown({ $this.WindowState = 'Normal'; $this.Activate() })
  $f
}
function Add-Button($form, $text, $x, $width, $action) {
  $b = New-Object Windows.Forms.Button
  $b.Text = $text; $b.SetBounds($x, $form.ClientSize.Height - 52, $width, 36); $b.Add_Click($action)
  $form.Controls.Add($b); $b
}

function Format-Time($iso) { try { [DateTime]::Parse($iso, $null, 'RoundtripKind').ToLocalTime().ToString('g') } catch { '' } }

function Format-Message($m) {
  $n = [Environment]::NewLine
  switch ($m.kind) {
    'trap' {
      $who = if ($m.link) { 'Windows does not say which. It gave the file a second name:' + $n + '    ' + $m.link } elseif ($m.program) { [IO.Path]::GetFileName($m.program) + $n + '    Place: ' + $m.program } else { 'Windows itself, or another computer in your network' }
      $chain = @($m.chain)
      $t = 'A TRAP FILE WAS TOUCHED, ' + (Format-Time $m.touchedAt) + $n + '    Program: ' + $who + $n + '    File: ' + $m.file
      if ($chain.Count -gt 1) { $t += $n + '    Started by: ' + ((@($chain | Select-Object -Skip 1) | ForEach-Object { $_.name }) -join ', then ') }
      if ($chain.Count -eq 0 -and $m.program) { $t += $n + '    It has already ended.' }
      $t + $n + '    If you did not open this file yourself, press Emergency stop.'
    }
    'instructions' { 'INSTRUCTIONS OF AN AI TOOL CHANGED, ' + (Format-Time $m.at) + $n + ((@($m.changes) | ForEach-Object { '    ' + $_.what + ': ' + $_.file }) -join $n) + $n + '    This is fine if you, or a tool you were using, changed them.' }
    'problem' { 'THE ALARM NEEDS ATTENTION, ' + (Format-Time $m.at) + $n + ((@($m.problems) | ForEach-Object { '    ' + $_ }) -join $n) + $n + '    To repair it: network-ai alarm off, then network-ai alarm on.' }
    'resumed' { 'THE EMERGENCY STOP WAS UNDONE, ' + (Format-Time $m.at) + $n + '    ' + $m.text }
    default { '' }
  }
}

# Messages that this user has not closed yet. Remembered by their random number, so a program cannot mark a future one as read.
function Get-SeenFile { Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'network-ai-guard-seen.txt' }
$script:Closed = @{}   # in case the file cannot be written
function Get-NewMessages {
  $seen = $script:Closed.Clone(); try { [IO.File]::ReadAllLines((Get-SeenFile)) | ForEach-Object { $seen[$_] = $true } } catch { }
  @(Get-ChildItem -LiteralPath $Messages -Filter '*.json' -File | Sort-Object LastWriteTimeUtc | ForEach-Object { try { Read-Whole $_.FullName } catch { } } | Where-Object { $_ -and $_.kind -ne 'stopped' -and -not $seen[$_.id] })
}
function Set-Seen($list) {
  foreach ($m in $list) { $script:Closed[$m.id] = $true }
  $there = @{}; Get-ChildItem -LiteralPath $Messages -Filter '*.json' -File | ForEach-Object { $there[$_.BaseName] = $true }
  $old = @(); try { $old = @([IO.File]::ReadAllLines((Get-SeenFile)) | Where-Object { $there[$_] }) } catch { }
  try { [IO.File]::WriteAllLines((Get-SeenFile), [string[]]@($old + @($list | ForEach-Object { $_.id }) | Select-Object -Unique)) } catch { }
}

function New-MessageWindow {
  $f = New-Window 'Network-AI alarm' 'Message from the Network-AI alarm' 640 400
  $box = New-Object Windows.Forms.TextBox
  $box.Multiline = $true; $box.ReadOnly = $true; $box.ScrollBars = 'Vertical'; $box.BackColor = [Drawing.Color]::White; $box.BorderStyle = 'None'; $box.TabStop = $false
  $box.SetBounds(22, 58, 596, 270); $f.Controls.Add($box)
  $script:Box = $box
  $script:Shown = @()
  $script:Fill = {
    $list = @(Get-NewMessages)
    if ($list.Count -ne $script:Shown.Count) {
      $script:Shown = $list
      $gap = [Environment]::NewLine + [Environment]::NewLine
      $script:Box.Text = (@($list | Sort-Object { $_.kind -ne 'trap' }) | ForEach-Object { Format-Message $_ }) -join $gap
    }
  }
  $stop = Add-Button $f 'Emergency stop: cut the internet' 20 290 { $script:Choice = 'stop'; $this.FindForm().Close() }
  $stop.BackColor = [Drawing.Color]::Firebrick; $stop.ForeColor = [Drawing.Color]::White; $stop.FlatStyle = 'Flat'
  $ok = Add-Button $f 'Close' 440 180 { $this.FindForm().Close() }
  # Not when Windows closes it for a restart: then nobody has read it.
  $f.Add_FormClosed({ if ([string]$_.CloseReason -notin 'WindowsShutDown', 'TaskManagerClosing') { Set-Seen $script:Shown } })
  # Enter on a window that just appeared must not press anything important.
  $f.ActiveControl = $ok
  $f
}

function Show-Messages {
  if (@(Get-NewMessages).Count -eq 0) { return }
  Initialize-Forms
  # Again when something came while the window was closing: Windows does not start this task twice.
  while (@(Get-NewMessages).Count -gt 0) {
    $script:Choice = ''
    $f = New-MessageWindow
    & $script:Fill
    $timer = New-Object Windows.Forms.Timer; $timer.Interval = 2000; $timer.Add_Tick({ & $script:Fill }); $timer.Start()
    [Media.SystemSounds]::Exclamation.Play()
    [void]$f.ShowDialog(); $timer.Dispose(); $f.Dispose()
    # As its own program, so that new messages still show beside it.
    if ($script:Choice -eq 'stop') { Start-Process -FilePath $PowerShellExe -ArgumentList ('-NoLogo -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $Public + '" -Verb StopUi') }
  }
}

function Get-ToolName($p) {
  $name = [string]$p.Name -replace '\.exe$', ''
  foreach ($t in $Tools) {
    if (@($t.programs) -contains $name) { return $t.name }
    if ($p.CommandLine -and $ScriptHosts -contains ($name -replace '[\d.]+$', '')) {
      foreach ($k in @($t.packages)) { if ($p.CommandLine -match ('(?:node_modules[\\/]|-m\s+)' + ([regex]::Escape($k) -replace '/', '[\\/]') + '(?:[\\/\s"]|$)')) { return $t.name } }
    }
  }
}

function Test-Kept($name, $path, $keep) { foreach ($k in @($keep)) { if ($k -and ($k -eq $path -or $k -eq $name)) { return $true } }; $false }
$Never = 'system', 'registry', 'idle', 'smss.exe', 'csrss.exe', 'wininit.exe', 'winlogon.exe', 'services.exe', 'lsass.exe', 'svchost.exe', 'explorer.exe', 'dwm.exe', 'sihost.exe', 'taskhostw.exe', 'fontdrvhost.exe', 'msmpeng.exe', 'runtimebroker.exe', 'userinit.exe'
# A name alone proves nothing: a rogue program can call itself svchost.exe. Windows hides the place of its own programs, or they are in its folders.
function Test-PartOfWindows($p) {
  if ($Never -notcontains $p.Name) { return $false }
  $path = [string]$p.ExecutablePath
  if (-not $path -or (Test-Defender $path)) { return $true }
  $windows = $System32 -replace '\\[^\\]*$', ''
  @($windows, $System32, ($windows + '\SysWOW64')) -contains ($path -replace '\\[^\\]*$', '')
}

# What the person can close: programs that touched a trap in the last day (chosen already), those that started them, and known AI tools.
function Get-Candidates($all, $messages, $keep) {
  $byId = @{}; foreach ($p in $all) { $byId[[int]$p.ProcessId] = $p }
  $found = [ordered]@{}
  $add = {
    param($p, $why, $chosen)
    $id = [int]$p.ProcessId
    if ($id -eq $PID -or (Test-PartOfWindows $p)) { return }
    if ($found.Contains([string]$id)) { if ($chosen) { $found[[string]$id].chosen = $found[[string]$id].kept -eq $false }; return }
    $kept = Test-Kept $p.Name $p.ExecutablePath $keep
    $found[[string]$id] = [pscustomobject]@{ pid = $id; name = [string]$p.Name; path = [string]$p.ExecutablePath; started = Get-Started $p; why = $why; kept = $kept; chosen = ($chosen -and -not $kept) }
  }
  foreach ($m in @($messages | Where-Object { $_.kind -eq 'trap' })) {
    $first = $true
    foreach ($c in @($m.chain)) {
      $p = $byId[[int]$c.pid]
      if ($p -and (Get-Started $p) -eq $c.started) { & $add $p $(if ($first) { 'touched a trap file' } else { 'started a program that touched a trap file' }) $first }
      $first = $false
    }
  }
  foreach ($p in $all) {
    $tool = Get-ToolName $p
    if (-not $tool) { continue }
    # Only the first of a family: closing it closes the ones it started.
    $parent = $byId[[int]$p.ParentProcessId]
    if ($parent -and $parent.CreationDate -le $p.CreationDate -and (Get-ToolName $parent) -eq $tool) { continue }
    & $add $p $tool $false
  }
  @($found.Values)
}

# Closes a program and what it started, but never a kept one, this window, or a part of Windows.
function Close-Program($candidate, $keep) {
  $all = @(Get-CimInstance Win32_Process)
  $first = @($all | Where-Object { [int]$_.ProcessId -eq $candidate.pid })
  if ($first.Count -eq 0 -or (Get-Started $first[0]) -ne $candidate.started) { return $true }
  $queue = @($first[0]); $list = @(); $seen = @{}
  while ($queue.Count) {
    $p = $queue[0]; $queue = @($queue | Select-Object -Skip 1)
    if ($seen[[int]$p.ProcessId]) { continue }; $seen[[int]$p.ProcessId] = $true
    if ([int]$p.ProcessId -eq $PID -or (Test-PartOfWindows $p) -or (Test-Kept $p.Name $p.ExecutablePath $keep)) { continue }
    $list += $p
    $queue += @($all | Where-Object { [int]$_.ParentProcessId -eq [int]$p.ProcessId -and $_.CreationDate -ge $p.CreationDate })
  }
  $ok = $true
  foreach ($p in $list) {
    try { $r = Get-Process -Id $p.ProcessId; if ([Math]::Abs(($r.StartTime.ToUniversalTime() - $p.CreationDate.ToUniversalTime()).TotalSeconds) -lt 2) { $r.Kill(); [void]$r.WaitForExit(3000) } }
    catch [Microsoft.PowerShell.Commands.ProcessCommandException] { } catch { $ok = $false }
  }
  $ok
}

function New-StopWindow($candidates, $result) {
  $f = New-Window 'Network-AI emergency stop' $result.heading 700 470
  $t = New-Object Windows.Forms.Label
  $t.Text = $result.text; $t.SetBounds(22, 54, 656, 66); $f.Controls.Add($t)
  $q = New-Object Windows.Forms.Label
  $q.Text = $(if ($candidates.Count) { 'Choose programs to close. Unsaved work in them is lost.' } else { 'No known AI tool is running, and no program that touched a trap file.' })
  $q.Font = New-Object Drawing.Font 'Segoe UI Semibold', 10; $q.SetBounds(22, 126, 656, 22); $f.Controls.Add($q)
  $list = New-Object Windows.Forms.ListView
  $list.View = 'Details'; $list.CheckBoxes = $true; $list.FullRowSelect = $true; $list.HeaderStyle = 'Nonclickable'; $list.SetBounds(22, 154, 656, 246)
  [void]$list.Columns.Add('Program', 150); [void]$list.Columns.Add('Why it is here', 230); [void]$list.Columns.Add('Place', 252)
  foreach ($c in $candidates) {
    $i = New-Object Windows.Forms.ListViewItem $c.name
    [void]$i.SubItems.Add($(if ($c.kept) { $c.why + ' (you keep this)' } else { $c.why })); [void]$i.SubItems.Add($c.path)
    $i.Checked = $c.chosen; $i.Tag = $c
    if ($c.kept) { $i.ForeColor = [Drawing.Color]::Gray }
    [void]$list.Items.Add($i)
  }
  $list.Add_ItemCheck({ param($s, $e) if ($s.Items[$e.Index].Tag.kept) { $e.NewValue = [Windows.Forms.CheckState]::Unchecked } })
  $f.Controls.Add($list)
  $script:List = $list; $script:Info = $q
  $close = Add-Button $f 'Close the chosen programs' 20 230 {
    $keep = Get-Keep
    foreach ($i in @($script:List.CheckedItems)) { if (Close-Program $i.Tag $keep) { $script:List.Items.Remove($i) } else { $i.SubItems[1].Text = 'could not be closed: it needs administrator rights'; $i.Checked = $false } }
    $script:Info.Text = 'Done. Programs that are still in the list are running.'
  }
  $close.Enabled = $candidates.Count -gt 0
  [void](Add-Button $f 'Internet on again' 300 170 { Start-Resume; $this.FindForm().Close() })
  [void](Add-Button $f 'Leave it off' 508 170 { $this.FindForm().Close() })
  $f
}

function Get-Keep { @((Read-Whole (Join-Path $Root 'keep.json')).keep | Where-Object { $_ }) }
function Get-AllMessages { @(Get-ChildItem -LiteralPath $Messages -Filter '*.json' -File | ForEach-Object { try { Read-Whole $_.FullName } catch { } } | Where-Object { $_ }) }

function Wait-Stopped($since) {
  for ($i = 0; $i -lt 180; $i++) {
    $m = @(Get-AllMessages | Where-Object { $_.kind -eq 'stopped' -and [DateTime]::Parse($_.at, $null, 'RoundtripKind') -ge $since } | Select-Object -First 1)
    if ($m.Count) { return $m[0] }
    Start-Sleep -Milliseconds 250
  }
}
function Get-StopResult($m) {
  if (-not $m) { return @{ heading = 'The internet may still be on'; text = 'Windows did not answer in time. Pull the network cable or switch Wi-Fi off yourself.' } }
  if (@($m.left).Count) { return @{ heading = 'The internet may still be on'; text = 'These connections could not be switched off: ' + (@($m.left) -join ', ') + '. Pull the network cable or switch Wi-Fi off yourself. ' + $m.note } }
  @{ heading = 'The internet is off'; text = 'Switched off: ' + (@($m.off) -join ', ') + '. It stays off, also after a restart, until you press "Internet on again" here or "Undo emergency stop" on the desktop. ' + $m.note }
}

function Show-Stop {
  Initialize-Forms
  $since = [DateTime]::UtcNow.AddSeconds(-1)
  $m = $null
  try { Start-GuardTask 'Stop'; $m = Wait-Stopped $since } catch { }
  $day = [DateTime]::UtcNow.AddDays(-1)
  $recent = @(Get-AllMessages | Where-Object { [DateTime]::Parse($_.at, $null, 'RoundtripKind') -ge $day })
  $candidates = @(); try { $candidates = @(Get-Candidates @(Get-CimInstance Win32_Process) $recent (Get-Keep)) } catch { }
  $f = New-StopWindow $candidates (Get-StopResult $m)
  [void]$f.ShowDialog(); $f.Dispose()
}

# Asks for administrator rights for schtasks.exe, not for PowerShell: settings of the user, which a rogue program
# can change, can load other code into PowerShell. The task then runs with the rights and settings of Windows.
function Start-Resume {
  try { Start-Process -FilePath (Join-Path $System32 'schtasks.exe') -Verb RunAs -WindowStyle Hidden -ArgumentList ('/run /tn "' + $TaskFolder + '\Undo"') } catch { }
}

# ---- start ------------------------------------------------------------------

if (-not (Test-Path variable:ScriptText)) { $ScriptText = $null }
try {
  switch ($Verb) {
    'Install' { Invoke-Install }
    'Uninstall' { Invoke-Uninstall }
    'List' { Show-List }
    'Watch' { Invoke-Watch }
    'Check' { Invoke-Check }
    'Stop' { Invoke-Stop }
    'Resume' { Invoke-Resume }
    'Show' { Show-Messages }
    'StopUi' { Show-Stop }
    'ResumeUi' { Start-Resume }
  }
  if ($Pause) { [void](Read-Host 'Press Enter to close this window') }
} catch {
  if ($ScriptText) { throw }   # the setup window shows it
  [Console]::Error.WriteLine($_.Exception.Message)
  if ($Pause) { [void](Read-Host 'Press Enter to close this window') }
  exit 1
}
`;

/** The script with the AI tools that this version knows. */
export function guardScript(): string {
  const tools = AI_TOOLS.filter((t) => t.programs || t.packages).map((t) => ({ name: t.name, programs: t.programs ?? [], packages: t.packages ?? [] }));
  const literal = (v: unknown): string => JSON.stringify(v).replace(/'/g, "''");
  return SCRIPT.replace('@@TOOLS@@', () => literal(tools)).replace('@@HOSTS@@', () => literal(SCRIPT_HOSTS));
}
