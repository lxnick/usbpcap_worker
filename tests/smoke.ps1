# Automated contract tests for usbpcap_worker.
# - native build with -Werror
# - offline unit tests (JSON, ring, pcap stream parser, path checks)
# - dry-run worker over a private named pipe: full IPC/session flow, negative
#   paths and cleanup. Dry-run does NOT open the USBPcap driver and is not
#   hardware evidence.
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$src = Join-Path $root "src"
$compiler = (Get-Command gcc -ErrorAction SilentlyContinue).Source
if (-not $compiler -and (Test-Path "C:\msys64\mingw64\bin\gcc.exe")) { $compiler = "C:\msys64\mingw64\bin\gcc.exe" }
if (-not $compiler) { throw "MinGW gcc was not found" }

$temp = Join-Path ([IO.Path]::GetTempPath()) ("usbpcap-worker-test-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $temp | Out-Null
$exe = Join-Path $temp "usbpcap_worker.exe"
$unit = Join-Path $temp "unit_tests.exe"
$outRoot = Join-Path $temp "captures"
$pipe = "\\.\pipe\usbpcap_worker-test-" + [guid]::NewGuid().ToString("N")
$cflags = @("-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-D_WIN32_WINNT=0x0A00", "-DWINVER=0x0A00",
            "-D__USE_MINGW_ANSI_STDIO=1", "-I$src", "-I$(Join-Path $root 'third_party\usbpcap')")
$libsrc = @("worker.c", "client.c", "capture.c", "devices.c", "pcapio.c", "pcapsum.c", "ring.c", "json.c", "util.c") | ForEach-Object { Join-Path $src $_ }
$worker = $null
$failures = 0

function Assert($cond, $msg) {
    if (-not $cond) { throw "ASSERT: $msg" }
}

# Runs a native command and returns its exit code; stderr is discarded
# (Windows PowerShell 5.1 turns native stderr into terminating errors under Stop).
function Invoke-NativeExit {
    param([string]$File, [string[]]$NativeArgs)
    $old = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try { & $File @NativeArgs 2>&1 | Out-Null; return $LASTEXITCODE } finally { $ErrorActionPreference = $old }
}

function Invoke-Client {
    param([string[]]$CliArgs)
    $old = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try { $text = & $exe @CliArgs --pipe $pipe --json 2>$null; $code = $LASTEXITCODE } finally { $ErrorActionPreference = $old }
    $obj = $null
    try { $obj = ($text | Out-String) | ConvertFrom-Json } catch { }
    return [pscustomobject]@{ Code = $code; Json = $obj; Text = ($text | Out-String) }
}

function Read-PcapSummary([string]$path) {
    $bytes = [IO.File]::ReadAllBytes($path)
    Assert ($bytes.Length -ge 24) "pcap shorter than global header"
    $magic = [BitConverter]::ToUInt32($bytes, 0)
    $dlt = [BitConverter]::ToUInt32($bytes, 20)
    $pos = 24; $count = 0; $addrs = @{}; $lastTs = 0
    while ($pos -lt $bytes.Length) {
        Assert ($bytes.Length - $pos -ge 16) "truncated record header at $pos"
        $sec = [BitConverter]::ToUInt32($bytes, $pos); $usec = [BitConverter]::ToUInt32($bytes, $pos + 4)
        $incl = [BitConverter]::ToUInt32($bytes, $pos + 8)
        Assert ($bytes.Length - $pos - 16 -ge $incl) "truncated record body at $pos"
        $ts = [uint64]$sec * 1000000 + $usec
        Assert ($ts -ge $lastTs) "records not in time order"
        $lastTs = $ts
        $addr = [BitConverter]::ToUInt16($bytes, $pos + 16 + 19)
        $addrs[[int]$addr] = $true
        $pos += 16 + $incl; $count++
    }
    return [pscustomobject]@{ Magic = $magic; Dlt = $dlt; Count = $count; Addresses = @($addrs.Keys | Sort-Object) }
}

try {
    # ---- build ----
    & $compiler @cflags -municode (Join-Path $src "main.c") @libsrc -o $exe -lsetupapi -ladvapi32 -lshell32
    if ($LASTEXITCODE -ne 0) { throw "native build failed with exit $LASTEXITCODE" }
    & $compiler @cflags (Join-Path $root "tests\unit_tests.c") (Join-Path $src "json.c") (Join-Path $src "ring.c") `
        (Join-Path $src "pcapio.c") (Join-Path $src "pcapsum.c") (Join-Path $src "util.c") -o $unit -lshell32 -ladvapi32
    if ($LASTEXITCODE -ne 0) { throw "unit test build failed with exit $LASTEXITCODE" }

    # ---- unit tests ----
    & $unit
    if ($LASTEXITCODE -ne 0) { throw "unit tests failed" }

    # ---- CLI contract without worker ----
    & $exe version | Out-Null
    Assert ($LASTEXITCODE -eq 0) "version exit"
    Assert ((Invoke-NativeExit $exe @("bogus-option-test", "--nope")) -eq 1) "unknown option must exit 1"
    $r = Invoke-Client @("status")
    Assert ($r.Code -eq 3) "status without worker must exit 3 (got $($r.Code))"
    Assert ($r.Json.status -eq "UNAVAILABLE") "unavailable JSON"
    Assert ((Invoke-NativeExit $exe @("serve", "--snaplen", "10", "--dry-run", "--pipe", $pipe)) -eq 1) "invalid serve option must exit 1"

    # ---- dry-run worker ----
    $stdout = Join-Path $temp "worker.stdout"; $stderr = Join-Path $temp "worker.stderr"
    $worker = Start-Process -FilePath $exe -ArgumentList @("serve", "--dry-run", "--pipe", $pipe, "--output-root", $outRoot) `
        -WindowStyle Hidden -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
    $null = $worker.Handle   # PS 5.1: keep the handle so ExitCode is available later
    $deadline = [DateTime]::UtcNow.AddSeconds(5)
    do { Start-Sleep -Milliseconds 50; $r = Invoke-Client @("status") } while ($r.Code -ne 0 -and [DateTime]::UtcNow -lt $deadline)
    Assert ($r.Code -eq 0) "dry-run worker did not become ready: $(Get-Content $stderr -Raw)"
    Assert ($r.Json.schema_version -eq 1 -and $r.Json.tool.name -eq "usbpcap_worker") "status identity"
    Assert ($r.Json.worker.dry_run -eq $true) "dry_run flag"

    # second worker on the same pipe must refuse
    $dup = Start-Process -FilePath $exe -ArgumentList @("serve", "--dry-run", "--pipe", $pipe, "--output-root", $outRoot) `
        -WindowStyle Hidden -PassThru -Wait
    Assert ($dup.ExitCode -eq 1) "second worker must fail (exit $($dup.ExitCode))"

    $r = Invoke-Client @("devices")
    Assert ($r.Code -eq 0 -and $r.Json.devices.Count -eq 2) "dry-run devices"
    $r = Invoke-Client @("devices", "--vid", "1234", "--pid", "5678")
    Assert ($r.Code -eq 0 -and $r.Json.devices.Count -eq 1 -and $r.Json.devices[0].address -eq 6) "devices filter"
    $r = Invoke-Client @("devices", "--vid", "FFFF", "--pid", "0001")
    Assert ($r.Code -eq 2) "devices no match -> 2"

    # negative arm paths
    $r = Invoke-Client @("arm")
    Assert ($r.Code -eq 1 -and $r.Json.error.code -eq "INVALID_ARGUMENT") "arm without target"
    $r = Invoke-Client @("arm", "--vid", "1234")
    Assert ($r.Code -eq 1) "arm with vid only"
    $r = Invoke-Client @("arm", "--vid", "12345", "--pid", "1")
    Assert ($r.Code -eq 1) "arm bad hex"
    $r = Invoke-Client @("arm", "--vid", "FFFF", "--pid", "0001")
    Assert ($r.Code -eq 2) "arm unknown device -> 2"
    $r = Invoke-Client @("arm", "--hub", "1", "--addr", "200")
    Assert ($r.Code -eq 1) "arm addr out of range"
    $r = Invoke-Client @("start")
    Assert ($r.Code -eq 1 -and $r.Json.error.code -eq "NOT_ARMED") "start before arm"

    # arm the mouse (addr 6); the keyboard (addr 3) must never appear
    $r = Invoke-Client @("arm", "--vid", "1234", "--pid", "5678", "--retain-s", "30", "--buffer-mb", "8")
    Assert ($r.Code -eq 0 -and $r.Json.target.address -eq 6) "arm: $($r.Text)"
    $targetId = $r.Json.target.target_id
    $r = Invoke-Client @("arm", "--vid", "1234", "--pid", "5678")
    Assert ($r.Code -eq 0 -and $r.Json.already_armed -eq $true) "arm idempotent"

    Start-Sleep -Milliseconds 400
    $t0 = [Diagnostics.Stopwatch]::StartNew()
    $r = Invoke-Client @("start", "--label", "smoke r01", "--pre-roll-ms", "300")
    $t0.Stop()
    Assert ($r.Code -eq 0 -and $r.Json.session_id -match "-smoke_r01$") "start: $($r.Text)"
    $sid = $r.Json.session_id
    $r = Invoke-Client @("disarm", "--target", "$targetId")
    Assert ($r.Code -eq 1 -and $r.Json.error.code -eq "CONFLICT") "disarm during session must conflict"
    $r = Invoke-Client @("mark", "--session", $sid, "--text", "power cut")
    Assert ($r.Code -eq 0 -and $r.Json.mark_index -eq 0) "mark"
    $r = Invoke-Client @("mark", "--session", "nope", "--text", "x")
    Assert ($r.Code -eq 2) "mark unknown session -> 2"
    Start-Sleep -Milliseconds 300
    $r = Invoke-Client @("stop", "--session", $sid, "--out", (Join-Path $temp "outside"))
    Assert ($r.Code -eq 1 -and $r.Json.error.code -eq "INVALID_ARGUMENT") "stop with out outside root"
    $r = Invoke-Client @("stop", "--session", $sid, "--post-roll-ms", "100")
    Assert ($r.Code -eq 0) "stop: $($r.Text)"
    $sess = $r.Json.session
    Assert ($sess.capture.records -gt 0) "stop produced no records"
    Assert ($sess.marks.Count -eq 1 -and $sess.marks[0].text -eq "power cut") "marks in sidecar"
    Assert ($sess.window.complete -eq $true) "window complete"
    $pcap = Read-PcapSummary $sess.capture.pcap
    Assert ($pcap.Magic -eq [uint32]2712847316 -and $pcap.Dlt -eq 249) "pcap header"
    Assert ($pcap.Count -eq $sess.capture.records) "pcap record count matches sidecar"
    Assert (($pcap.Addresses -join ",") -eq "6") "pcap must only contain address 6 (got $($pcap.Addresses -join ','))"
    $sidecar = Get-Content -LiteralPath $sess.capture.session_json -Raw | ConvertFrom-Json
    Assert ($sidecar.session_id -eq $sid -and $sidecar.schema_version -eq 1) "session.json"
    # pre-roll: records before the start mark are included
    Assert ($sess.window.from_unix_us -lt $sess.start_unix_us) "pre-roll window"
    $r = Invoke-Client @("stop", "--session", $sid)
    Assert ($r.Code -eq 2) "second stop -> 2"

    # snapshot into an explicit directory inside the root, then refuse overwrite
    $snapDir = Join-Path $outRoot "snap-test"
    $r = Invoke-Client @("snapshot", "--last-s", "1", "--out", $snapDir)
    Assert ($r.Code -eq 0 -and $r.Json.session.capture.records -gt 0) "snapshot: $($r.Text)"
    $r = Invoke-Client @("snapshot", "--last-s", "1", "--out", $snapDir)
    Assert ($r.Code -eq 1 -and $r.Json.error.code -eq "IO_ERROR") "snapshot must not overwrite evidence"

    # status reflects the hub capture; disarm closes it
    $r = Invoke-Client @("status")
    Assert ($r.Json.hubs.Count -eq 1 -and $r.Json.targets.Count -eq 1) "status hub/target"
    Assert ($r.Json.hubs[0].filter_addresses -contains 6) "hub filter"
    $r = Invoke-Client @("disarm", "--target", "999")
    Assert ($r.Code -eq 2) "disarm unknown -> 2"
    $r = Invoke-Client @("disarm", "--all")
    Assert ($r.Code -eq 0) "disarm all"
    $r = Invoke-Client @("status")
    Assert ($r.Json.hubs.Count -eq 0 -and $r.Json.targets.Count -eq 0) "capture closed after disarm"

    # malformed request straight on the pipe
    $client = New-Object IO.Pipes.NamedPipeClientStream(".", $pipe.Substring(9), [IO.Pipes.PipeDirection]::InOut)
    $client.Connect(2000)
    $client.ReadMode = [IO.Pipes.PipeTransmissionMode]::Message
    $payload = [Text.Encoding]::UTF8.GetBytes("{not json")
    $client.Write($payload, 0, $payload.Length)
    $buf = New-Object byte[] 65536
    $n = $client.Read($buf, 0, $buf.Length)
    $client.Dispose()
    $bad = [Text.Encoding]::UTF8.GetString($buf, 0, $n) | ConvertFrom-Json
    Assert ($bad.status -eq "FAILED" -and $bad.error.code -eq "BAD_REQUEST") "malformed request"
    $r = Invoke-Client @("frobnicate")
    Assert ($r.Code -eq 1 -and $r.Json.error.code -eq "UNKNOWN_COMMAND") "unknown command"

    # ---- shutdown ----
    $r = Invoke-Client @("shutdown")
    Assert ($r.Code -eq 0) "shutdown"
    Assert ($worker.WaitForExit(5000)) "worker did not exit after shutdown"
    Assert ($worker.ExitCode -eq 0) "worker exit code $($worker.ExitCode)"
    $worker = $null
    $r = Invoke-Client @("status")
    Assert ($r.Code -eq 3) "status after shutdown -> 3"

    Write-Host ("usbpcap_worker smoke: PASS (start round trip incl. process launch {0} ms)" -f $t0.ElapsedMilliseconds)
}
catch {
    $failures++
    Write-Host "usbpcap_worker smoke: FAIL - $($_.Exception.Message)"
}
finally {
    if ($worker -and -not $worker.HasExited) { Stop-Process -Id $worker.Id -Force -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue
}
exit $failures
