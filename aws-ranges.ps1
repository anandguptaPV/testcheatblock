<#
.SYNOPSIS
  Writes AWS's published IP ranges for a service/region into [allow_ranges]
  in cheatblock.ini.

.DESCRIPTION
  S3 (and similar AWS endpoints) return a different IP address on almost
  every DNS lookup, so allowing individual addresses is unreliable. This
  pulls the official list from https://ip-ranges.amazonaws.com/ip-ranges.json
  and replaces the matching generated block. Re-run it now and then: AWS
  updates the list a few times a month.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\aws-ranges.ps1                  # preview S3 us-east-1
  powershell -ExecutionPolicy Bypass -File .\aws-ranges.ps1 -Apply           # write it
  powershell -ExecutionPolicy Bypass -File .\aws-ranges.ps1 -Region us-west-2 -Apply
#>
param(
    [string] $Service = 'S3',
    [string] $Region = 'us-east-1',
    [string] $Config = (Join-Path $PSScriptRoot 'cheatblock.ini'),
    [switch] $Apply
)

$ErrorActionPreference = 'Stop'

$json = Invoke-RestMethod 'https://ip-ranges.amazonaws.com/ip-ranges.json'
$v4 = @($json.prefixes      | Where-Object { $_.service -eq $Service -and $_.region -eq $Region } | ForEach-Object ip_prefix   | Sort-Object -Unique)
$v6 = @($json.ipv6_prefixes | Where-Object { $_.service -eq $Service -and $_.region -eq $Region } | ForEach-Object ipv6_prefix | Sort-Object -Unique)
if ($v4.Count + $v6.Count -eq 0) { throw "No ranges for service '$Service' in region '$Region'." }

Write-Host "$Service $Region : $($v4.Count) IPv4 + $($v6.Count) IPv6 ranges (AWS list published $($json.createDate))"
if (-not $Apply) { Write-Host "Re-run with -Apply to write them into $Config"; exit 0 }

$begin = "# BEGIN aws $Service $Region"
$end   = "# END aws $Service $Region"
$block = @("$begin (generated $(Get-Date -Format 'yyyy-MM-dd') by aws-ranges.ps1 - do not edit by hand)") + $v4 + $v6 + @($end)

$lines = [System.Collections.Generic.List[string]]::new([string[]][IO.File]::ReadAllLines($Config))

# Drop a previously generated block for the same service/region.
$b = $lines.FindIndex([Predicate[string]]{ $args[0].StartsWith($begin) })
if ($b -ge 0) {
    $e = $lines.FindIndex($b, [Predicate[string]]{ $args[0].Trim() -eq $end })
    if ($e -lt 0) { throw "Found '$begin' without '$end' in $Config" }
    $lines.RemoveRange($b, $e - $b + 1)
    $insertAt = $b
} else {
    $s = $lines.FindIndex([Predicate[string]]{ $args[0].Trim() -ieq '[allow_ranges]' })
    if ($s -lt 0) {
        $lines.Add('')
        $lines.Add('[allow_ranges]')
        $lines.Add('# Allowlist mode only: CIDR blocks that are always reachable.')
        $s = $lines.Count - 1
    }
    # Append at the end of the section, after any other generated blocks.
    $insertAt = $s + 1
    while ($insertAt -lt $lines.Count -and $lines[$insertAt].Trim() -notmatch '^\[.+\]$') { $insertAt++ }
    while ($insertAt -gt $s + 1 -and -not $lines[$insertAt - 1].Trim()) { $insertAt-- }
}
$lines.InsertRange($insertAt, [string[]]$block)
[IO.File]::WriteAllLines($Config, $lines)

Write-Host "Updated [allow_ranges] in $Config. Run .\build.bat to copy it next to the exe."
