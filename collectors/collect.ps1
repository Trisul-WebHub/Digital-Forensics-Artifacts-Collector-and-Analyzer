<#
Universal forensics collector for Windows (7 / Server 2008 R2 and later, PowerShell 2.0+).
Installs nothing, changes no setting, uses no network. Run as Administrator.
  -Out DIR (default: "evidence" next to this script)   -Days 30   -MaxMB 1024   -Memory (needs tools\winpmem.exe)   -Credentials (also SAM/SECURITY hives)   -NoZip
#>
param([string]$Out="", [int]$Days=30, [int]$MaxMB=1024, [switch]$Memory, [switch]$Credentials, [switch]$NoZip)
$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
# "Run as administrator" starts in System32, so the default must not depend on the current folder.
if (-not $Out) { $Out = Join-Path $Here "evidence" }
$utf8 = New-Object System.Text.UTF8Encoding($false)
$start = [DateTime]::UtcNow
$since = (Get-Date).AddDays(-$Days)
if (-not (Test-Path -LiteralPath $Out)) { [void](New-Item -ItemType Directory -Path $Out -Force) }
$Out = (Resolve-Path -LiteralPath $Out).ProviderPath
$name = "{0}_windows_{1}" -f $env:COMPUTERNAME, $start.ToString("yyyyMMddTHHmmssZ")
$D = Join-Path $Out $name
[void](New-Item -ItemType Directory -Path $D)
$log = Join-Path $D "collection.log"
$epoch = New-Object DateTime(1970,1,1,0,0,0,[DateTimeKind]::Utc)
$admin = $false
try { $admin = (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch {}
if (-not $admin) { Write-Warning "Not running as Administrator. Security log, hives and other users' data will be missing." }

function Log($action, $result, $output, $what, $note) {
  $n = ("" + $note) -replace "[\r\n\t]+", " "
  $w = ("" + $what) -replace "[\r\n\t]+", " "
  [IO.File]::AppendAllText($log, ("{0}`t{1}`t{2}`t{3}`t{4}`t{5}`r`n" -f [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ"), $action, $result, $output, $w, $n), $utf8)
}
function Dest($rel) {
  $p = Join-Path $D $rel; $dir = Split-Path -Parent $p
  if (-not (Test-Path -LiteralPath $dir)) { [void](New-Item -ItemType Directory -Path $dir -Force) }
  $p
}
# Run a script block; text goes to .txt, objects to .csv
function Run($rel, [scriptblock]$sb) {
  $p = Dest $rel
  try {
    $r = @(& $sb 2>&1 | Where-Object { $_ -ne $null })
    if ($r.Count -eq 0) { Log "RUN" "empty" $rel $sb ""; return }
    if ($rel -like "*.csv") { $r = @($r | Where-Object { $_ -isnot [Management.Automation.ErrorRecord] }); $t = ($r | ConvertTo-Csv -NoTypeInformation) -join "`r`n" }
    else { $t = ($r | Out-String -Width 4096) }
    [IO.File]::WriteAllText($p, $t, $utf8); Log "RUN" "ok" $rel $sb ""
  } catch { Log "RUN" "FAILED" $rel $sb $_.Exception.Message }
}
function Wmi($class, $ns="root\cimv2") {
  if (Get-Command Get-WmiObject -ErrorAction SilentlyContinue) { Get-WmiObject -Namespace $ns -Class $class -ErrorAction Stop }
  else { Get-CimInstance -Namespace $ns -ClassName $class -ErrorAction Stop }
}
# Copy to files\<drive>\<path>, keeping timestamps
function Keep($path) {
  try {
    $i = Get-Item -LiteralPath $path -Force -ErrorAction Stop
    if ($i.PSIsContainer) { return }
    $rel = "files\" + ($i.FullName -replace ":", "")
    if ($i.Length -gt $MaxMB * 1MB) { Log "COPY" "SKIPPED" $rel $i.FullName "larger than $MaxMB MB"; return }
    $p = Dest $rel
    $in = New-Object IO.FileStream($i.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    try { $o = [IO.File]::Create($p); try { $b = New-Object byte[] 1048576; while (($n = $in.Read($b,0,$b.Length)) -gt 0) { $o.Write($b,0,$n) } } finally { $o.Close() } } finally { $in.Close() }
    [IO.File]::SetLastWriteTimeUtc($p, $i.LastWriteTimeUtc)
    Log "COPY" "ok" $rel $i.FullName ""
  } catch { Log "COPY" "FAILED" "" $path $_.Exception.Message }
}
function Tree($dir, [string[]]$patterns=@("*"), [switch]$All) {
  if (-not $dir -or -not (Test-Path -LiteralPath $dir)) { return }
  # The list is completed first and skips our own output, so the collector can never copy its own copies.
  $list = @(Get-ChildItem -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue | Where-Object {
    $f = $_; -not $f.PSIsContainer -and -not $f.FullName.StartsWith($D, [StringComparison]::OrdinalIgnoreCase) -and ($All -or $f.LastWriteTime -ge $since) -and @($patterns | Where-Object { $f.Name -like $_ }).Count -gt 0
  })
  foreach ($f in $list) { Keep $f.FullName }
}
function Sha256($path) {
  try {
    $h = New-Object Security.Cryptography.SHA256CryptoServiceProvider
    $s = New-Object IO.FileStream($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    try { ([BitConverter]::ToString($h.ComputeHash($s)) -replace "-", "").ToLower() } finally { $s.Close() }
  } catch { "" }
}
function Step($m) { Write-Host ("[{0}] {1}" -f (Get-Date).ToString("HH:mm:ss"), $m) }

[IO.File]::WriteAllText($log, "#utc`taction`tresult`toutput`tcommand_or_source`tnote`r`n", $utf8)
$off = [TimeZoneInfo]::Local.GetUtcOffset([DateTime]::Now)
$sign = "+"; if ($off.Ticks -lt 0) { $sign = "-" }
$tz = "{0}{1:00}{2:00}" -f $sign, [Math]::Abs($off.Hours), [Math]::Abs($off.Minutes)
$cap = "Windows"; try { $cap = (Wmi Win32_OperatingSystem).Caption } catch {}
$cap = ("" + $cap) -replace '["\\]', ''
[IO.File]::WriteAllText((Join-Path $D "meta.json"), ('{{"tool":"ufir","collector":"collect.ps1 1.0","host":"{0}","os":"windows","release":"{1}","kernel":"{2}","collected_utc":"{3}","tz_offset":"{4}","root":"{5}","days":{6},"collector_pid":{7}}}' -f $env:COMPUTERNAME, $cap, [Environment]::OSVersion.Version, $start.ToString("yyyy-MM-ddTHH:mm:ssZ"), $tz, $(if ($admin) {"yes"} else {"no"}), $Days, $PID), $utf8)

# ---------- 1. volatile ----------
# Reason why a full RAM image cannot be saved on this drive, or "" if it can.
function RamBlock($format, $free, $ram) {
  $gb = "{0:N0} GB" -f ($ram / 1GB)
  if ($format -match '^FAT' -and $ram -gt 3.5GB) { return "this drive is $format, which cannot hold a file over 4 GB, and this computer has $gb of RAM. Format the USB drive as exFAT or NTFS (this erases it, so copy your files off first), or use -Out with another external drive." }
  if ($free -gt 0 -and $free -lt ($ram + 2GB)) { return ("only {0:N0} GB is free on this drive and this computer has $gb of RAM. Use a larger drive." -f ($free / 1GB)) }
  ""
}
$ramNote = ""
if ($Memory) {
  $wp = Join-Path $Here "tools\winpmem.exe"
  $fmt = ""; $free = 0; $ram = 0
  try { $ram = [double](Wmi Win32_ComputerSystem).TotalPhysicalMemory } catch {}
  try { $dv = New-Object IO.DriveInfo([IO.Path]::GetPathRoot($D)); $fmt = $dv.DriveFormat; $free = [double]$dv.AvailableFreeSpace } catch {}
  $why = RamBlock $fmt $free $ram
  if ($why) { $ramNote = "RAM NOT CAPTURED: " + $why; Write-Warning $ramNote; Log "RUN" "SKIPPED" "memory" "winpmem" $why }
  elseif (Test-Path -LiteralPath $wp) { Step "RAM image"; $raw = Dest "memory\memory.raw"; $m = & $wp $raw 2>&1 | Out-String; $rc = $LASTEXITCODE
    [IO.File]::WriteAllText((Dest "memory\winpmem_output.txt"), $m, $utf8)
    $got = 0; if (Test-Path -LiteralPath $raw) { $got = (Get-Item -LiteralPath $raw).Length }
    $note = "{0:N0} MB written" -f ($got / 1MB); Log "RUN" "rc=$rc" "memory\memory.raw" "winpmem.exe memory.raw" $note
    if ($got -lt 100MB) { $ramNote = "RAM capture failed (antivirus, Secure Boot or low disk space?). See memory\winpmem_output.txt."; Write-Warning ($ramNote + " Collection continues.") }
    elseif ($got -lt $ram * 0.95 -or $m -match "Failed to write|terribly wrong") { $ramNote = "RAM IMAGE IS INCOMPLETE ($note) and cannot be analysed. See memory\winpmem_output.txt."; Write-Warning $ramNote; Log "RUN" "INCOMPLETE" "memory\memory.raw" "winpmem.exe" $ramNote } else { Step ("RAM image: " + $note) } }
  else { $ramNote = "RAM NOT CAPTURED: tools\winpmem.exe not found."; Write-Warning $ramNote; Log "RUN" "SKIPPED" "memory" "winpmem" "tools\winpmem.exe not found" }
}
Step "Processes and network"
Run "process\processes.csv" { Wmi Win32_Process | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, @{n="Created";e={ if ($_.CreationDate -is [string]) { $_.ConvertToDateTime($_.CreationDate).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") } elseif ($_.CreationDate) { $_.CreationDate.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") } }} }
Run "network\netstat.txt" { netstat -ano }
Run "network\dns_cache.txt" { ipconfig /displaydns }
Run "network\ipconfig.txt" { ipconfig /all }
Run "network\arp.txt" { arp -a }
Run "network\routes.txt" { route print }
Run "network\smb_sessions.txt" { net session; net use; net share }
Run "users\logged_in.txt" { quser }
Run "network\firewall_state.txt" { netsh advfirewall show allprofiles }

# ---------- 2. system / persistence ----------
Step "System, users and persistence"
Run "system\systeminfo.txt" { systeminfo }
Run "system\hotfixes.csv" { Wmi Win32_QuickFixEngineering | Select-Object HotFixID, Description, InstalledBy, InstalledOn }
Run "users\local_users.csv" { $dc = (Wmi Win32_ComputerSystem).DomainRole -ge 4; if (-not $dc) { Wmi Win32_UserAccount | Where-Object { $_.LocalAccount } | Select-Object Name, SID, Disabled, PasswordRequired, Lockout } }
Run "users\administrators.txt" { net localgroup Administrators }
Run "users\domain_admins.txt" { if ((Wmi Win32_ComputerSystem).PartOfDomain) { net group "Domain Admins" /domain; net group "Enterprise Admins" /domain } }
Run "persistence\services.csv" { Wmi Win32_Service | Select-Object Name, DisplayName, State, StartMode, StartName, PathName, ProcessId }
Run "persistence\drivers.csv" { Wmi Win32_SystemDriver | Select-Object Name, State, StartMode, PathName }
Run "persistence\scheduled_tasks_raw.csv" { schtasks /query /v /fo csv | ConvertFrom-Csv }
Tree (Join-Path $env:windir "System32\Tasks") -All
Run "persistence\wmi_subscriptions.txt" { foreach ($c in "__EventFilter","__EventConsumer","__FilterToConsumerBinding") { Wmi $c "root\subscription" | Format-List * } }
Run "persistence\bits_jobs.txt" { bitsadmin /list /allusers /verbose }
Run "persistence\autoruns.csv" {
  $keys = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run","HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce","HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run","HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon","HKLM:\SYSTEM\CurrentControlSet\Control\Lsa","HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender","HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection","HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths"
  $keys += @(Get-ChildItem "Registry::HKEY_USERS" -ErrorAction SilentlyContinue | ForEach-Object { "Registry::" + $_.Name + "\Software\Microsoft\Windows\CurrentVersion\Run"; "Registry::" + $_.Name + "\Software\Microsoft\Windows\CurrentVersion\RunOnce" })
  $keys += @(Get-ChildItem "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" -ErrorAction SilentlyContinue | Where-Object { $_.GetValue("Debugger") } | ForEach-Object { "Registry::" + $_.Name })
  foreach ($k in $keys) { $i = Get-Item -LiteralPath $k -ErrorAction SilentlyContinue; if ($i) { foreach ($v in $i.GetValueNames()) { New-Object PSObject -Property @{ Key=$i.Name; Value=$v; Data=(@($i.GetValue($v)) -join " ") } | Select-Object Key, Value, Data } } }
}
Run "system\defender.txt" { Get-MpComputerStatus; Get-MpPreference | Select-Object Exclusion*, Disable*; Get-MpThreatDetection }
Run "system\shadow_copies.txt" { vssadmin list shadows }
Keep (Join-Path $env:windir "System32\drivers\etc\hosts")
$users = @(Get-ChildItem -LiteralPath (Join-Path $env:SystemDrive "\Users") -Force -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer })
foreach ($u in $users) {
  Tree (Join-Path $u.FullName "AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine") -All
  Tree (Join-Path $u.FullName "AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup") -All
}
Tree (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\Startup") -All

Step "Registry hives"
$h = @(@("HKLM\SYSTEM","SYSTEM"), @("HKLM\SOFTWARE","SOFTWARE"))
if ($Credentials) { $h += ,@("HKLM\SAM","SAM"); $h += ,@("HKLM\SECURITY","SECURITY") }
foreach ($x in @(Get-ChildItem "Registry::HKEY_USERS" -ErrorAction SilentlyContinue)) { if ($x.PSChildName -match '^S-1-5-21-[\d-]+$') { $h += ,@(("HKU\" + $x.PSChildName), ("NTUSER_" + $x.PSChildName)) } }
foreach ($x in $h) { $p = Dest ("registry\" + $x[1]); $m = reg.exe save $x[0] $p /y 2>&1 | Out-String; Log "RUN" "rc=$LASTEXITCODE" ("registry\" + $x[1]) ("reg save " + $x[0]) $m }
if ((Get-Command esentutl.exe -ErrorAction SilentlyContinue) -and [Environment]::OSVersion.Version.Major -ge 10) {
  $am = Join-Path $env:windir "AppCompat\Programs\Amcache.hve"; $p = Dest "registry\Amcache.hve"; esentutl.exe /y $am /vss /d $p 2>&1 | Out-Null; Log "RUN" "rc=$LASTEXITCODE" "registry\Amcache.hve" "esentutl /y Amcache.hve /vss" ""
}

# ---------- 3. logs ----------
Step "Event logs"
[void](Dest "evtx\x")
foreach ($c in @(wevtutil.exe el)) {
  if (-not $c) { continue }
  $gli = wevtutil.exe gli "$c" 2>$null | Out-String
  if ($gli -match "numberOfLogRecords:\s*0\s" -or $gli -notmatch "numberOfLogRecords") { continue }
  $rel = "evtx\" + ($c -replace '[\\/:*?"<>|]', '_') + ".evtx"
  $m = wevtutil.exe epl "$c" (Join-Path $D $rel) 2>&1 | Out-String
  Log "RUN" "rc=$LASTEXITCODE" $rel ("wevtutil epl " + $c) $m
}
Step "Web, firewall, DNS, antivirus and Exchange logs (last $Days days)"
$iis = @((Join-Path $env:SystemDrive "\inetpub\logs"), (Join-Path $env:windir "System32\LogFiles"))
$ac = Join-Path $env:windir "System32\inetsrv\config\applicationHost.config"
if (Test-Path -LiteralPath $ac) {
  Keep $ac
  try { [xml]$x = Get-Content -LiteralPath $ac; $iis += @($x.SelectNodes("//logFile[@directory]") | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.directory) }) } catch { Log "RUN" "FAILED" "" "read IIS log path" $_.Exception.Message }
}
# Pattern keeps logs that ransomware has renamed (u_ex230101.log.xyz)
foreach ($i in ($iis | Select-Object -Unique)) { Tree $i @("*.log*","*.txt") }
Tree (Join-Path $env:windir "System32\dns") @("*.log")
Tree (Join-Path $env:windir "debug") @("netlogon*")
Tree (Join-Path $env:ProgramData "Microsoft\Windows Defender\Support") @("MPLog*","MPDetection*")
if ($env:ExchangeInstallPath) { Tree (Join-Path $env:ExchangeInstallPath "Logging\HttpProxy"); Tree (Join-Path $env:ExchangeInstallPath "Logging\ECP") }
foreach ($g in "C:\xampp\apache\logs","C:\Apache*\logs","C:\nginx\logs","C:\Program Files\Apache Software Foundation\*\logs") { foreach ($r in @(Resolve-Path $g -ErrorAction SilentlyContinue)) { Tree $r.ProviderPath } }
Tree (Join-Path $env:windir "Prefetch") @("*.pf")
Keep (Join-Path $env:windir "System32\sru\SRUDB.dat")

# ---------- 4. files ----------
Step "Changed files"
$sw = $null
try {
  $sw = New-Object IO.StreamWriter((Dest "files\changed_files.tsv"), $false, $utf8)
  $hw = New-Object IO.StreamWriter((Dest "files\suspect_location_hashes.txt"), $false, $utf8)
  $stack = New-Object Collections.Stack
  foreach ($r in @("$env:SystemDrive\Users","$env:ProgramData","$env:SystemDrive\inetpub","$env:windir\Temp","$env:windir\Tasks","$env:windir\System32","$env:windir\SysWOW64","$env:SystemDrive\PerfLogs","$env:SystemDrive\Temp")) { if (Test-Path -LiteralPath $r) { $stack.Push($r) } }
  $cut = $since.ToUniversalTime(); $n = 0
  while ($stack.Count -gt 0 -and $n -lt 1000000) {
    $dir = New-Object IO.DirectoryInfo($stack.Pop())
    if ($dir.FullName -eq $D) { continue }
    try { $items = $dir.GetFileSystemInfos() } catch { continue }
    foreach ($f in $items) {
      if ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
      if ($f -is [IO.DirectoryInfo]) { $stack.Push($f.FullName); continue }
      if ($f.LastWriteTimeUtc -lt $cut -and $f.CreationTimeUtc -lt $cut) { continue }
      $n++
      $sw.WriteLine(("{0}`t{1}`t{2}`t{3}`t{4}" -f [Math]::Floor(($f.LastWriteTimeUtc - $epoch).TotalSeconds), $f.Length, [Math]::Floor(($f.CreationTimeUtc - $epoch).TotalSeconds), $f.Attributes, $f.FullName))
      if ($f.Extension -match '^\.(exe|dll|ps1|bat|cmd|vbs|js|hta|scr|aspx|ashx|asmx|jsp|php|tmp)$' -and $f.Length -lt 40MB -and $f.FullName -match '\\(Temp|Public|inetpub|PerfLogs|ProgramData|Downloads)\\') { $hw.WriteLine((Sha256 $f.FullName) + "  " + $f.FullName) }
    }
  }
  Log "RUN" "ok" "files\changed_files.tsv" "directory walk, files changed or created in the last $Days days" "$n files"
} catch { Log "RUN" "FAILED" "files\changed_files.tsv" "directory walk" $_.Exception.Message }
finally { if ($sw) { $sw.Close() }; if ($hw) { $hw.Close() } }

# ---------- 5. seal ----------
Step "Hashing"
$mw = New-Object IO.StreamWriter((Join-Path $D "MANIFEST.sha256"), $false, $utf8)
Get-ChildItem -LiteralPath $D -Recurse -Force | Where-Object { -not $_.PSIsContainer -and $_.Name -ne "MANIFEST.sha256" } | ForEach-Object { $mw.WriteLine((Sha256 $_.FullName) + "  ./" + ($_.FullName.Substring($D.Length + 1) -replace '\\', '/')) }
$mw.Close()
$result = $D
if (-not $NoZip -and -not $Memory) {
  try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
    [IO.Compression.ZipFile]::CreateFromDirectory($D, "$D.zip", [IO.Compression.CompressionLevel]::Fastest, $true)
    [IO.File]::WriteAllText("$D.zip.sha256", (Sha256 "$D.zip") + "  $name.zip`n", $utf8); $result = "$D.zip"
  } catch { Write-Warning "Zip not created (needs .NET 4.5). Copy the folder instead." }
}
Step "Done"
if ($ramNote) { Write-Host ""; Write-Warning $ramNote; Write-Host "Everything else was collected." }
Write-Host "EVIDENCE=$result"
