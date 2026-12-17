# Automated contract tests for usbpcap_mcp (stdio MCP server).
# - builds usbpcap_worker and usbpcap_mcp with -Werror into a temp folder
# - starts a dry-run worker on a private pipe and drives usbpcap_mcp over
#   stdin/stdout: initialize, tools/list, every tool, argument validation,
#   JSON-RPC errors, summary privacy, worker-unavailable path, EOF exit.
# Dry-run does NOT open the USBPcap driver and is not hardware evidence.
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$src = Join-Path $root "src"
$compiler = (Get-Command gcc -ErrorAction SilentlyContinue).Source
if (-not $compiler -and (Test-Path "C:\msys64\mingw64\bin\gcc.exe")) { $compiler = "C:\msys64\mingw64\bin\gcc.exe" }
if (-not $compiler) { throw "MinGW gcc was not found" }

$temp = Join-Path ([IO.Path]::GetTempPath()) ("usbpcap-mcp-test-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $temp | Out-Null
$exe = Join-Path $temp "usbpcap_worker.exe"
$mcpExe = Join-Path $temp "usbpcap_mcp.exe"
$outRoot = Join-Path $temp "captures"
$pipe = "\\.\pipe\usbpcap_mcp-test-" + [guid]::NewGuid().ToString("N")
$cflags = @("-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-municode", "-D_WIN32_WINNT=0x0A00", "-DWINVER=0x0A00",
            "-D__USE_MINGW_ANSI_STDIO=1", "-I$src", "-I$(Join-Path $root 'third_party\usbpcap')")
$worker = $null
$mcp = $null
$failures = 0
$script:nextId = 100

function Assert($cond, $msg) { if (-not $cond) { throw "ASSERT: $msg" } }

function Start-Mcp {
    # .NET Framework creates the child's stdin writer with Console.InputEncoding and
    # writes its preamble immediately; use BOM-less UTF-8 so the test controls the bytes.
    try { [Console]::InputEncoding = New-Object Text.UTF8Encoding $false } catch { }
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = $mcpExe
    $psi.Arguments = "--pipe $pipe"
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [Text.Encoding]::UTF8
    $psi.CreateNoWindow = $true
    $p = [Diagnostics.Process]::Start($psi)
    $null = $p.StandardError.ReadLineAsync()   # banner; keep stderr drained
    return $p
}

function Send-Raw([string]$line) {
    $bytes = [Text.Encoding]::UTF8.GetBytes($line + "`n")
    $mcp.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
    $mcp.StandardInput.BaseStream.Flush()
}

function Read-Message([int]$TimeoutMs = 15000) {
    $task = $mcp.StandardOutput.ReadLineAsync()
    if (-not $task.Wait($TimeoutMs)) { throw "no MCP response within $TimeoutMs ms" }
    $line = $task.Result
    Assert ($null -ne $line) "MCP stdout closed"
    $obj = $line | ConvertFrom-Json
    Assert ($obj.jsonrpc -eq "2.0") "every stdout line must be a JSON-RPC message: $line"
    return [pscustomobject]@{ Line = $line; Msg = $obj }
}

function Invoke-Rpc([string]$Method, $Params) {
    $id = $script:nextId++
    $req = [ordered]@{ jsonrpc = "2.0"; id = $id; method = $Method }
    if ($null -ne $Params) { $req.params = $Params }
    Send-Raw ($req | ConvertTo-Json -Depth 10 -Compress)
    $r = Read-Message
    Assert ($r.Msg.id -eq $id) "response id $($r.Msg.id) does not match request $id; line: $($r.Line)"
    return $r.Msg
}

function Invoke-Tool([string]$Name, $Arguments) {
    $p = [ordered]@{ name = $Name }
    if ($null -ne $Arguments) { $p.arguments = $Arguments }
    $m = Invoke-Rpc "tools/call" $p
    Assert ($null -eq $m.error) "tools/call $Name returned a protocol error: $($m.error.message)"
    $text = $m.result.content[0].text
    Assert ($m.result.content[0].type -eq "text") "$Name content type"
    return [pscustomobject]@{ IsError = [bool]$m.result.isError; Text = $text; Data = $m.result.structuredContent; Raw = $m }
}

try {
    # ---- build ----
    $wsrc = @("main.c", "worker.c", "client.c", "capture.c", "devices.c", "pcapio.c", "pcapsum.c", "ring.c", "json.c", "util.c") | ForEach-Object { Join-Path $src $_ }
    & $compiler @cflags @wsrc -o $exe -lsetupapi -ladvapi32 -lshell32
    if ($LASTEXITCODE -ne 0) { throw "worker build failed" }
    $msrc = @("mcp.c", "client.c", "pcapsum.c", "pcapio.c", "json.c", "util.c") | ForEach-Object { Join-Path $src $_ }
    & $compiler @cflags @msrc -o $mcpExe -ladvapi32 -lshell32
    if ($LASTEXITCODE -ne 0) { throw "mcp build failed" }

    & $mcpExe version | Out-Null
    Assert ($LASTEXITCODE -eq 0) "mcp version"
    $old = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    & $mcpExe --bogus 2>&1 | Out-Null; $code = $LASTEXITCODE
    & $mcpExe --pipe "not-a-pipe" 2>&1 | Out-Null; $code2 = $LASTEXITCODE
    $ErrorActionPreference = $old
    Assert ($code -eq 1 -and $code2 -eq 1) "bad mcp arguments must exit 1"

    # ---- dry-run worker ----
    $worker = Start-Process -FilePath $exe -ArgumentList @("serve", "--dry-run", "--pipe", $pipe, "--output-root", "`"$outRoot`"") `
        -WindowStyle Hidden -PassThru
    $null = $worker.Handle
    $deadline = [DateTime]::UtcNow.AddSeconds(10)
    do { Start-Sleep -Milliseconds 100; & $exe status --pipe $pipe 2>$null | Out-Null } while ($LASTEXITCODE -ne 0 -and [DateTime]::UtcNow -lt $deadline)
    Assert ($LASTEXITCODE -eq 0) "dry-run worker did not start"

    # a UTF-8 BOM at stream start must be tolerated (some .NET writers emit one)
    $mcp = Start-Mcp
    $bomPing = [byte[]](0xEF, 0xBB, 0xBF) + [Text.Encoding]::UTF8.GetBytes('{"jsonrpc":"2.0","id":1,"method":"ping"}' + "`n")
    $mcp.StandardInput.BaseStream.Write($bomPing, 0, $bomPing.Length)
    $mcp.StandardInput.BaseStream.Flush()
    $m = (Read-Message).Msg
    Assert ($m.id -eq 1 -and $null -ne $m.result) "ping after BOM: $($m | ConvertTo-Json -Compress)"
    $mcp.StandardInput.Close()
    $null = $mcp.WaitForExit(5000)

    $mcp = Start-Mcp

    # ---- lifecycle ----
    $init = Invoke-Rpc "initialize" @{ protocolVersion = "1999-01-01"; capabilities = @{}; clientInfo = @{ name = "t"; version = "0" } }
    Assert ($init.result.protocolVersion -eq "2025-06-18") "unsupported version must fall back to 2025-06-18"
    $init = Invoke-Rpc "initialize" @{ protocolVersion = "2025-06-18"; capabilities = @{}; clientInfo = @{ name = "t"; version = "0" } }
    Assert ($init.result.protocolVersion -eq "2025-06-18") "negotiated version"
    Assert ($init.result.serverInfo.name -eq "usbpcap_mcp") "serverInfo"
    Assert ($null -ne $init.result.capabilities.tools) "tools capability"
    Assert ($init.result.instructions -match "elevated") "instructions"
    Send-Raw '{"jsonrpc":"2.0","method":"notifications/initialized"}'
    Send-Raw '{"jsonrpc":"2.0","method":"notifications/whatever","params":{}}'
    $ping = Invoke-Rpc "ping" $null      # notifications produced no output, so the next line is the ping reply
    Assert ($null -ne $ping.result) "ping"

    # ---- tools/list ----
    $list = Invoke-Rpc "tools/list" @{}
    $names = @($list.result.tools | ForEach-Object { $_.name })
    $expected = @("usb_status", "usb_list_devices", "usb_arm", "usb_disarm", "usb_start", "usb_mark", "usb_stop", "usb_snapshot", "usb_summarize")
    Assert ((Compare-Object $names $expected) -eq $null) "tool names: $($names -join ',')"
    foreach ($t in $list.result.tools) {
        Assert ($t.inputSchema.type -eq "object" -and $t.inputSchema.additionalProperties -eq $false) "$($t.name) schema"
        Assert ($t.title -and $t.annotations) "$($t.name) title/annotations"
        Assert ($t.description.Length -gt 40) "$($t.name) description"
    }
    $armDef = $list.result.tools | Where-Object name -eq "usb_arm"
    Assert ($armDef.description -match "keystrokes") "usb_arm must warn about keystrokes"
    Assert ((@($list.result.tools | Where-Object name -eq "usb_summarize")).annotations.readOnlyHint -eq $true) "summarize read-only"
    Assert (-not ($names -contains "usb_shutdown")) "no shutdown tool"

    # ---- status / devices ----
    $r = Invoke-Tool "usb_status" @{}
    Assert (-not $r.IsError) "usb_status: $($r.Text)"
    Assert ($r.Data.worker.dry_run -eq $true) "structuredContent.worker.dry_run"
    Assert (($r.Text | ConvertFrom-Json).status -eq "COMPLETED") "text content is the JSON response"
    $r = Invoke-Tool "usb_list_devices" @{ vid = "1234"; pid = "5678" }
    Assert (-not $r.IsError -and @($r.Data.devices).Count -eq 1) "filtered device list"

    # ---- argument validation (tool errors, not protocol errors) ----
    $r = Invoke-Tool "usb_arm" @{ vendor = "1234" }
    Assert ($r.IsError -and $r.Text -match "unknown argument 'vendor'") "unknown argument"
    $r = Invoke-Tool "usb_arm" @{ vid = 1234; pid = "5678" }
    Assert ($r.IsError -and $r.Text -match "must be a string") "type check"
    $r = Invoke-Tool "usb_arm" @{ hub = 1.5; address = 6 }
    Assert ($r.IsError -and $r.Text -match "integer") "integer check"
    $r = Invoke-Tool "usb_arm" @{ hub = 1e300; address = 6 }
    Assert ($r.IsError -and $r.Text -match "integer") "huge number rejected"
    $r = Invoke-Tool "usb_arm" @{}
    Assert ($r.IsError) "arm without target must fail"
    $r = Invoke-Tool "usb_start" @{ label = "early" }
    Assert ($r.IsError -and $r.Data.error.code -eq "NOT_ARMED") "start before arm"

    # ---- capture flow ----
    $r = Invoke-Tool "usb_arm" @{ vid = "1234"; pid = "5678"; follow_replug = $true }
    Assert (-not $r.IsError) "arm: $($r.Text)"
    $targetId = $r.Data.target.target_id
    Start-Sleep -Milliseconds 300
    $r = Invoke-Tool "usb_start" @{ label = "mcp"; pre_roll_ms = 200 }
    Assert (-not $r.IsError -and $r.Data.session_id) "start"
    $sid = $r.Data.session_id
    $r = Invoke-Tool "usb_mark" @{ session_id = $sid }
    Assert ($r.IsError -and $r.Text -match "missing required argument 'text'") "required argument"
    $markText = "$([char]0x65B7)$([char]0x96FB) power cut"   # non-ASCII mark (kept ASCII-only source for PS 5.1)
    $r = Invoke-Tool "usb_mark" @{ session_id = $sid; text = $markText }
    Assert (-not $r.IsError) "mark"
    Start-Sleep -Milliseconds 300
    $r = Invoke-Tool "usb_stop" @{ session_id = $sid; post_roll_ms = 100 }
    Assert (-not $r.IsError) "stop: $($r.Text)"
    $pcap = $r.Data.session.capture.pcap
    Assert (Test-Path -LiteralPath $pcap) "pcap written"
    Assert ($r.Data.session.capture.records -gt 0) "records"

    # ---- summarize ----
    $r = Invoke-Tool "usb_summarize" @{ session_id = $sid }
    Assert (-not $r.IsError) "summarize: $($r.Text)"
    Assert ($r.Data.time_reference -eq "session_start" -and $r.Data.session_id -eq $sid) "session time reference"
    Assert ($r.Data.records -eq $r.Data.records_matched -and $r.Data.records -gt 0) "summary records"
    Assert ((@($r.Data.addresses | ForEach-Object { $_.address }) -join ",") -eq "6") "only the armed address"
    Assert ($r.Data.marks[0].text -eq $markText) "mark text round trip (UTF-8)"
    Assert ($r.Data.marks[0].t_ms -gt 0) "mark after start"
    $r2 = Invoke-Tool "usb_summarize" @{ session_id = $sid; include_control_data = $true; max_events = 5 }
    Assert (-not $r2.IsError -and $r2.Text -notmatch "_hex") "interrupt payload never returned"
    $r = Invoke-Tool "usb_summarize" @{ pcap = $pcap; address = 3 }
    Assert (-not $r.IsError -and $r.Data.records_matched -eq 0) "summarize by path + address filter"
    $outside = Join-Path $temp "outside.pcap"
    Copy-Item -LiteralPath $pcap -Destination $outside
    $r = Invoke-Tool "usb_summarize" @{ pcap = $outside }
    Assert ($r.IsError -and $r.Text -match "output root") "pcap outside output root rejected"
    $r = Invoke-Tool "usb_summarize" @{ pcap = (Join-Path $outRoot "..\outside.pcap") }
    Assert ($r.IsError -and $r.Text -match "output root") "dot-dot path rejected"
    $r = Invoke-Tool "usb_summarize" @{ session_id = "..\x" }
    Assert ($r.IsError -and $r.Text -match "only") "session_id characters"
    $r = Invoke-Tool "usb_summarize" @{ session_id = $sid; pcap = $pcap }
    Assert ($r.IsError -and $r.Text -match "exactly one") "session_id xor pcap"
    $r = Invoke-Tool "usb_summarize" @{ session_id = "no-such-session" }
    Assert ($r.IsError -and $r.Text -match "cannot open") "missing session"

    # ---- snapshot / disarm ----
    $r = Invoke-Tool "usb_snapshot" @{ last_s = 1 }
    Assert (-not $r.IsError -and (Test-Path -LiteralPath $r.Data.session.capture.pcap)) "snapshot"
    $r = Invoke-Tool "usb_disarm" @{ target_id = $targetId }
    Assert (-not $r.IsError) "disarm"
    $r = Invoke-Tool "usb_disarm" @{ target_id = 999 }
    Assert ($r.IsError) "disarm unknown target"

    # ---- JSON-RPC errors ----
    $m = Invoke-Rpc "tools/call" @{ name = "usb_nope" }
    Assert ($m.error.code -eq -32602) "unknown tool -> -32602"
    $m = Invoke-Rpc "resources/list" @{}
    Assert ($m.error.code -eq -32601) "unknown method -> -32601"
    Send-Raw '{"jsonrpc":"2.0","id":7,'
    $m = (Read-Message).Msg
    Assert ($m.error.code -eq -32700 -and $null -eq $m.id) "parse error -> -32700 with id null"
    Send-Raw '[{"jsonrpc":"2.0","id":8,"method":"ping"}]'
    $m = (Read-Message).Msg
    Assert ($m.error.code -eq -32600) "batch -> -32600"
    Send-Raw '{"id":9,"method":"ping"}'
    $m = (Read-Message).Msg
    Assert ($m.error.code -eq -32600 -and $m.id -eq 9) "missing jsonrpc -> -32600"
    Send-Raw '{"jsonrpc":"2.0","id":"s-1","method":"ping"}'
    $m = (Read-Message).Msg
    Assert ($m.id -eq "s-1" -and $null -ne $m.result) "string id echoed"
    Send-Raw ""   # blank lines are ignored
    $m = Invoke-Rpc "ping" $null
    Assert ($null -ne $m.result) "still responsive"

    # ---- worker gone ----
    & $exe shutdown --pipe $pipe | Out-Null
    Assert ($worker.WaitForExit(5000)) "worker exit"
    $worker = $null
    $r = Invoke-Tool "usb_status" @{}
    Assert ($r.IsError -and $r.Text -match "elevated terminal" -and $r.Text -match "Do not try") "worker unavailable guidance"
    $r = Invoke-Tool "usb_summarize" @{ pcap = $pcap }
    Assert ($r.IsError) "without a worker the default output root is used, so a temp-root pcap is outside it"

    # ---- EOF ----
    $mcp.StandardInput.Close()
    Assert ($mcp.WaitForExit(5000)) "mcp must exit on stdin EOF"
    Assert ($mcp.ExitCode -eq 0) "mcp exit code $($mcp.ExitCode)"
    $mcp = $null

    Write-Host "usbpcap_mcp smoke: PASS"
}
catch {
    $failures++
    Write-Host "usbpcap_mcp smoke: FAIL - $($_.Exception.Message)"
}
finally {
    if ($mcp -and -not $mcp.HasExited) { Stop-Process -Id $mcp.Id -Force -ErrorAction SilentlyContinue }
    if ($worker -and -not $worker.HasExited) { Stop-Process -Id $worker.Id -Force -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue
}
exit $failures
