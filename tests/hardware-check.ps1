# Hardware acceptance helper (manual). Requires a running ELEVATED worker:
#   (admin terminal)  .\run.cmd serve
# Then, from a normal terminal:
#   powershell -File tests\hardware-check.ps1 -VendorId 046D -ProductId C534 -Seconds 10 [-Replug]
#
# What it does: arm -> start -> (you move the mouse / replug) -> mark -> stop,
# then checks the pcap structure and, when tshark is available, decodes it.
# It records evidence under the worker output root. It does NOT decide PASS
# for a product; it only reports what was observed.
param(
    [Parameter(Mandatory = $true)][string]$VendorId,
    [Parameter(Mandatory = $true)][string]$ProductId,
    [int]$Seconds = 10,
    [switch]$Replug,
    [int]$Runs = 1,
    [int]$WarmupSeconds = 3   # capture runs from arm; give pre-roll something to hold
)
$ErrorActionPreference = "Stop"
$exe = Join-Path (Split-Path $PSScriptRoot -Parent) "bin\usbpcap_worker.exe"
if (-not (Test-Path $exe)) { throw "build first: build.cmd" }
$tshark = (Get-Command tshark -ErrorAction SilentlyContinue).Source
if (-not $tshark -and (Test-Path "C:\Program Files\Wireshark\tshark.exe")) { $tshark = "C:\Program Files\Wireshark\tshark.exe" }

function Call([string[]]$CliArgs) {
    $text = & $exe @CliArgs --json
    $obj = $text | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { throw "$($CliArgs -join ' ') -> exit $LASTEXITCODE : $($obj.message)" }
    return $obj
}

$status = Call @("status")
if ($status.worker.dry_run) { throw "worker is in dry-run mode; start a real (elevated) worker" }
$arm = Call (@("arm", "--vid", $VendorId, "--pid", $ProductId) + $(if ($Replug) { @("--follow-replug") } else { @() }))
Write-Host ("armed target {0}: hub {1} address {2} ({3})" -f $arm.target.target_id, $arm.target.hub, $arm.target.address, $arm.target.name)
if ($WarmupSeconds -gt 0) {
    Write-Host "warm-up $WarmupSeconds s (use the device so the pre-roll has traffic)"
    Start-Sleep -Seconds $WarmupSeconds
}

$results = @()
for ($i = 1; $i -le $Runs; $i++) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $start = Call @("start", "--label", "hwcheck$i", "--pre-roll-ms", "2000")
    $sw.Stop()
    $startMs = [math]::Round(($start.timing.completed_qpc - $start.timing.received_qpc) * 1000.0 / $start.timing.qpc_frequency_hz, 3)
    Write-Host "[$i/$Runs] session $($start.session_id) (worker-side start handling $startMs ms, client round trip $($sw.ElapsedMilliseconds) ms)"
    if ($Replug) { Write-Host "   -> unplug and re-plug the device now" } else { Write-Host "   -> move the mouse / use the device now (do not type secrets)" }
    Start-Sleep -Seconds $Seconds
    Call @("mark", "--session", $start.session_id, "--text", "operator window end") | Out-Null
    $stop = Call @("stop", "--session", $start.session_id, "--post-roll-ms", "500")
    $s = $stop.session
    $line = [ordered]@{
        run = $i; session = $s.session_id; records = $s.capture.records; window_complete = $s.window.complete
        address_history = ($s.targets[0].address_history -join ","); pcap = $s.capture.pcap
    }
    if ($tshark) {
        & "C:\Program Files\Wireshark\capinfos.exe" -c -M $s.capture.pcap 2>&1 | Out-Null
        $line.capinfos_ok = ($LASTEXITCODE -eq 0)
        # one pass: epoch|address|transfer type|info column
        $rows = @(& $tshark -r $s.capture.pcap -T fields -E separator="|" -e frame.time_epoch -e usb.device_address `
                    -e usb.transfer_type -e _ws.col.Info 2>$null)
        $line.records_before_start = @($rows | Where-Object { [decimal]($_.Split('|')[0]) * 1000000 -lt $s.start_unix_us }).Count
        $line.addresses = (@($rows | ForEach-Object { $_.Split('|')[1] } | Sort-Object -Unique) -join ",")
        $line.interrupt_frames = @($rows | Where-Object { $_.Split('|')[2] -eq "0x01" }).Count
        $line.control_requests = @($rows | Where-Object { $_.Split('|')[2] -eq "0x02" -and $_ -match "Request" }).Count
        $line.hid_report_descriptors = @($rows | Where-Object { $_ -match "Response HID Report" }).Count
        $line.set_report_requests = @($rows | Where-Object { $_ -match "SET_REPORT Request" }).Count
    }
    $results += [pscustomobject]$line
    $line | Format-List | Out-String | Write-Host
}
Call @("disarm", "--target", "$($arm.target.target_id)") | Out-Null
$results | ConvertTo-Json -Depth 4
