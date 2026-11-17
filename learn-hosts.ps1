<#
.SYNOPSIS
  Adds every domain a web page used to the [allow_hosts] list in cheatblock.ini.

.DESCRIPTION
  1. With CheatBlock NOT running, open the exam site in Chrome/Edge, press F12,
     open the Network tab, tick "Preserve log", then use the site normally
     (log in, open the test, start audio/video, etc.).
  2. Right-click any request -> "Save all as HAR" (or the download-arrow icon).
  3. Run:  powershell -ExecutionPolicy Bypass -File .\learn-hosts.ps1 exam.har
     to preview the domains, then add -Apply to write them into cheatblock.ini.
  4. Run build.bat so build\cheatblock.ini gets the update.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\learn-hosts.ps1 .\exam.har -Apply
#>
param(
    [Parameter(Mandatory = $true, Position = 0)] [string[]] $HarFile,
    [string] $Config = (Join-Path $PSScriptRoot 'cheatblock.ini'),
    [switch] $Apply
)

$ErrorActionPreference = 'Stop'

# Pull hosts out of every "url": "http(s)/ws(s)://host..." in the HAR. A regex
# copes with multi-hundred-MB HARs that ConvertFrom-Json in PowerShell 5.1 can't.
$pattern = '"url"\s*:\s*"(?:https?|wss?)://([^/:"?#\\]+)'
$found = New-Object 'System.Collections.Generic.SortedSet[string]'
foreach ($f in $HarFile) {
    $text = [IO.File]::ReadAllText((Resolve-Path $f))
    foreach ($m in [regex]::Matches($text, $pattern)) {
        [void]$found.Add($m.Groups[1].Value.ToLowerInvariant().TrimEnd('.'))
    }
}
if ($found.Count -eq 0) { Write-Host 'No URLs found in the HAR file.'; exit 1 }

# Hosts already allowed.
$lines = [IO.File]::ReadAllLines($Config)
$start = [Array]::FindIndex($lines, [Predicate[string]]{ $args[0].Trim() -ieq '[allow_hosts]' })
if ($start -lt 0) { throw "No [allow_hosts] section in $Config" }
$end = $start + 1
while ($end -lt $lines.Count -and $lines[$end].Trim() -notmatch '^\[.+\]$') { $end++ }

$existing = @{}
$lastEntry = $start
for ($i = $start + 1; $i -lt $end; $i++) {
    $t = $lines[$i].Trim()
    if ($t -and -not $t.StartsWith('#') -and -not $t.StartsWith(';')) {
        $existing[$t.ToLowerInvariant()] = $true
        $lastEntry = $i
    }
}

$new = @($found | Where-Object { -not $existing.ContainsKey($_) -and -not $existing.ContainsKey("www.$_") })

Write-Host "Domains used by the page: $($found.Count)"
foreach ($h in $found) {
    $mark = if ($new -contains $h) { '+ ' } else { '  ' }
    Write-Host "  $mark$h"
}
if ($new.Count -eq 0) { Write-Host "`nAll of them are already in [allow_hosts]."; exit 0 }

if (-not $Apply) {
    Write-Host "`n$($new.Count) new domain(s) marked +. Re-run with -Apply to add them to $Config"
    exit 0
}

$out = New-Object System.Collections.Generic.List[string]
$out.AddRange([string[]]$lines[0..$lastEntry])
$out.Add("# added by learn-hosts.ps1 on $(Get-Date -Format 'yyyy-MM-dd HH:mm')")
$out.AddRange([string[]]$new)
if ($lastEntry + 1 -lt $lines.Count) { $out.AddRange([string[]]$lines[($lastEntry + 1)..($lines.Count - 1)]) }
[IO.File]::WriteAllLines($Config, $out)

Write-Host "`nAdded $($new.Count) domain(s) to $Config. Run .\build.bat to copy it next to the exe."
