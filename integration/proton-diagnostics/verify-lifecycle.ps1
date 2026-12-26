param(
  [string]$ControllerUri = 'http://127.0.0.1:39089',
  [string]$OutputDirectory = (Join-Path $PSScriptRoot '../../.proton-build/lifecycle')
)
$ErrorActionPreference = 'Stop'
function Send([string]$Path, $Body = @{}) {
  Invoke-RestMethod ($ControllerUri + $Path) -Method Post -ContentType application/json -Body ($Body | ConvertTo-Json -Compress) -TimeoutSec 60
}
function Require($Condition, [string]$Message) { if (-not $Condition) { throw $Message } }
function VerifyInternet {
  $results = @('example.com','www.cloudflare.com','1.1.1.1') | ForEach-Object { Send '/url' @{host=$_; freshTls=$true} }
  foreach ($result in $results) { Require ($result.status -eq 200 -and $result.ms -lt 2000) 'Recovery HTTPS failed or took >=2 seconds' }
  return $results
}
New-Item -ItemType Directory -Force $OutputDirectory | Out-Null
$original = Send '/state'
$rows = @()
try {
  Require ($original.protonLoggedIn -and $original.identityUnchanged) 'Saved sessions unavailable'
  Send '/disconnect' | Out-Null
  foreach ($delay in @(25,100)) {
    $started = Send '/connect/start'
    Start-Sleep -Milliseconds $delay
    $disconnected = Send '/disconnect'
    $end = [DateTime]::UtcNow.AddSeconds(5)
    do {
      $after = Send '/state'
      if (-not $after.connectTaskRunning) { break }
      Start-Sleep -Milliseconds 50
    } while ([DateTime]::UtcNow -lt $end)
    Require (-not $after.connectTaskRunning -and $after.connectTaskError -eq '') 'Cancelled connection did not finish cleanly'
    # Observe beyond the cancellation itself, catching a late HTTP completion.
    Start-Sleep -Milliseconds 1000
    $after = Send '/state'
    Require ($after.state -eq 'Disconnected' -and $after.tailnetState -eq 'Running') 'Cancelled preparation restarted Proton or stopped Tailscale'
    $rows += @{test='cancel-preparation'; delayMs=$delay; started=$started; disconnected=$disconnected; after=$after; urls=@(VerifyInternet)}
  }
  $failed = Send '/test/handshake-timeout'
  Require ($failed.state -eq 'Disconnected' -and $failed.tailnetState -eq 'Running') 'Handshake timeout left dead capture active'
  Require ($failed.failure -match 'handshake timed out' -and $failed.failureMs -ge 14000 -and $failed.failureMs -lt 25000) 'Expected bounded handshake failure was not observed'
  $rows += @{test='handshake-timeout'; result=$failed; urls=@(VerifyInternet)}
  Send '/connect' | Out-Null
  $stopped = Send '/tailnet/stop'
  Require ($stopped.state -eq 'Disconnected' -and $stopped.tailnetState -ne 'Running') 'Full VPN stop left Proton connected'
  $started = Send '/tailnet/start'
  $end = [DateTime]::UtcNow.AddSeconds(15)
  do {
    $started = Send '/state'
    if ($started.tailnetState -eq 'Running') { break }
    Start-Sleep -Milliseconds 100
  } while ([DateTime]::UtcNow -lt $end)
  Require ($started.tailnetState -eq 'Running' -and $started.state -eq 'Disconnected') 'Tailnet restart revived the stopped Proton connection'
  $rows += @{test='full-stop-start'; stopped=$stopped; started=$started; urls=@(VerifyInternet)}
} finally {
  $rows | ConvertTo-Json -Depth 10 | Set-Content (Join-Path $OutputDirectory 'lifecycle.json')
  $state = Send '/state'
  if ($state.tailnetState -ne 'Running') { Send '/tailnet/start' | Out-Null }
  Send '/disconnect' | Out-Null
  $final = Send '/state'
  $final | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $OutputDirectory 'sessions.json')
  Require ($final.protonLoggedIn -and $final.identityUnchanged -and $final.nodeFingerprint -eq $original.nodeFingerprint) 'Saved session or node changed'
}
'PASS: cancelled preparations, handshake-failure recovery and full VPN stop/start; saved sessions preserved'
