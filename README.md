# usbpcap_worker

`usbpcap_worker` is a native Windows persistent USB capture worker built on the
**official, Microsoft-signed USBPcap driver**. It keeps the capture running in
an in-memory ring buffer, so test scripts and AI agents can mark `start` /
`stop` in one IPC round trip and get a pcap that also contains the seconds
*before* `start` (pre-roll).

It does not install, modify or redistribute a driver, does not install a
Windows service, does not listen on the network and does not start
automatically.

## Status

- Tool version: `0.1.0`
- Implementation: native C11 + Win32 API, MinGW gcc, single executable
  (worker and client)
- Driver: USBPcap 1.5.4.0 (official release), IOCTL interface from
  [`third_party/usbpcap/USBPcap.h`](third_party/usbpcap/README.md)
- Automated contract coverage: build with `-Werror`, offline unit tests (JSON,
  ring buffer, pcap stream parser incl. split/corrupt input, path checks) and a
  dry-run worker exercising the full IPC/session flow, negative paths and
  shutdown
- Hardware evidence (limited, 2026-12-17, Logitech receiver 046D:C534, see
  [`docs/validation-20261217.md`](docs/validation-20261217.md)): 53 sessions
  without UAC prompts, all pcaps intact, pre-roll present, one re-plug followed
  (address 11 -> 12, HID report descriptors captured), only the target address
  recorded. Worker-side `start` 0.016-0.126 ms; raw pipe round trip p95
  0.288 ms. hidapi host time vs pcap timestamps agree within 0.07 ms (50/50).
  The pipe rejects low-integrity and remote-path clients; QPC values line up
  with relay-worker (dry-run). The Wireshark/USBPcapCMD conflict is handled
  both ways (clear `arm` error; worker keeps capturing when another program
  tries to open the hub). Still pending: high load, 10x relay re-plug, a real
  second-account test, relay-driven VBUS cut correlated with the pcap.

## Why a worker

Evaluation (2026-12-17, see the parent repo `docs/evaluation-20261217.md`)
showed the driver itself is fast, but calling `USBPcapCMD` per capture costs a
UAC prompt every time, ~3 s per root hub to find the device address, and a
non-graceful stop. The worker is elevated **once**, keeps the capture handle
open and resolves addresses from the hub driver's cached data.

```
 normal user                                elevated, foreground
 console / scripts ── usbpcap_worker <cmd> ─┐   ┌──────────────────────────────┐
 AI (MCP, planned) ─────────────────────────┼──▶│ usbpcap_worker serve          │
                       named pipe, JSON     │   │  device table (hub IOCTLs)    │
                                            │   │  one capture per root hub ────┼──▶ \\.\USBPcapN
                                            │   │  ring buffer per hub          │
                                            │   │  start/mark/stop → pcap+json  │
                                            │   └──────────────────────────────┘
```

## Build

```powershell
.\build.cmd          # -> bin\usbpcap_worker.exe
```

MinGW-w64 `gcc` (x86_64) is required; there is no runtime dependency. The
supported entry point is `run.cmd`, which builds when the executable is absent.

## Start the worker (elevated, once)

```powershell
# administrator terminal
.\run.cmd serve
```

Options: `--output-root DIR` (default `%LOCALAPPDATA%\usbpcap_worker\captures`),
`--snaplen N` (64..65535), `--kernel-buffer-mb N` (1..128, default 4),
`--refresh-ms N` (device table refresh while armed, default 1000),
`--pipe \\.\pipe\NAME`, `--dry-run` (synthetic packets, no driver, no
elevation; for tests only).

`serve` refuses to run without elevation (exit 4) and fails if no
`\\.\USBPcapN` exists (driver missing or PC not rebooted after install).

## Commands (normal user)

```powershell
.\run.cmd devices [--vid 046D --pid C534] [--local]
.\run.cmd arm --vid 046D --pid C534 [--follow-replug] [--buffer-mb 64] [--retain-s 60]
.\run.cmd arm --hub 2 --addr 11
.\run.cmd start --label r01 [--pre-roll-ms 2000] [--target ID]
.\run.cmd mark --session <id> --text "power cut"
.\run.cmd stop --session <id> [--post-roll-ms 500] [--out DIR]
.\run.cmd snapshot [--last-s 10] [--target ID] [--out DIR]
.\run.cmd disarm (--target ID | --all)
.\run.cmd status
.\run.cmd shutdown
```

Add `--json` to print the raw JSON response. `devices --local` enumerates
in-process without a worker (no elevation needed).

| Command | Meaning |
|---|---|
| `devices` | Device table: root hub (`\\.\USBPcapN`), USB address, VID/PID, speed, port path, PnP name. Built from hub-driver cached data; **no USB request is sent to devices**. |
| `arm` | Start continuous capture of one explicit device into the hub's ring buffer. A whole-hub capture is intentionally not offered (it would record the test PC's keyboard). |
| `start` | Mark a session start (system time + QPC). Capture is already running, so this only costs one IPC round trip. |
| `mark` | Add a timestamped event to the session (stored in `session.json`). |
| `stop` | Write `[start - pre_roll, stop + post_roll]` to `capture.pcap` + `session.json`. |
| `snapshot` | Write the last N seconds without a prior `start` (after-the-fact evidence). |
| `disarm` | Stop capturing a target. Refused while a session uses it. When the last target of a hub is disarmed the hub capture handle is closed. |
| `status` | Worker config, per-hub ring statistics, targets, open sessions. |

### Re-plug / re-enumeration

`--follow-replug` sets driver filter bit 0 so a re-plugged device is captured
from its first enumeration packet, and the worker re-resolves the target's new
address by VID/PID on the same root hub (`address_history`). Address-0
(enumeration) traffic is included in slices for such targets. Limitations: the
device must come back on the same root hub; two identical VID/PID devices on one
root hub cannot be told apart after a re-plug.

## Output

Each `stop`/`snapshot` creates `<output-root>\<session-id>\` (or `--out`, which
must be inside the output root):

```
capture.pcap    DLT_USBPCAP (249), opens in Wireshark / tshark
session.json    schema_version 1: tool, session id, label, start/stop system
                time + unix_us + QPC, pre/post roll, marks, window, targets,
                record count, window.complete
```

Existing files are never overwritten. `window.complete = false` means records
inside the requested window had already been evicted from the ring (raise
`--retain-s` / `--buffer-mb`).

## JSON boundary

Every response has `schema_version: 1`, `tool {name, version}`, `command`,
`status` (`COMPLETED`, `FAILED`, `NOT_FOUND`; the client prints `UNAVAILABLE`
when no worker answers), `message`, optional `error {code, win32_error}` and
`timing {qpc_frequency_hz, received_qpc, completed_qpc, completed_system_time}`.

Wire protocol: one JSON object per named-pipe message (`PIPE_TYPE_MESSAGE`),
`{"cmd":"start","label":"r01"}`; the response is one JSON object. MCP and HTTP
front ends will map 1:1 onto the same commands.

## Exit codes

| Code | Meaning |
|---:|---|
| 0 | Completed |
| 1 | Failed or invalid input |
| 2 | Not found (device, target or session) |
| 3 | Worker unavailable |
| 4 | `serve` needs elevation |

## Security and privacy

- The pipe DACL allows only SYSTEM and the user who started the worker; a
  medium-integrity label lets that user's non-elevated clients connect.
  Remote clients are rejected (`PIPE_REJECT_REMOTE_CLIENTS`), and a second
  worker cannot take over the pipe (`FILE_FLAG_FIRST_PIPE_INSTANCE`).
- Capture requires an explicit target; USB captures can contain keystrokes.
- Output paths are confined to the output root.

## Driver constraints

- USBPcap allows **one capture handle per root hub**. While the worker has a
  target armed on `\\.\USBPcapN`, Wireshark/USBPcapCMD cannot capture that root
  hub (and vice versa: `arm` reports `DRIVER_ERROR` if another program holds it).
- Re-issuing the address filter replaces it in the driver; the worker keeps
  addresses learned from the stream when bit 0 is used.
- USBPcap does not see the address-0 phase of enumeration (GET_DESCRIPTOR at
  address 0, SET_ADDRESS); a re-plug is recorded from the first request at the
  new address. USBPcapCMD behaves the same.
- Timestamps are the driver's system-time stamps; session marks use the same
  clock (`GetSystemTimePreciseAsFileTime`).

## Tests

```powershell
.\test.cmd
```

Builds with `-Werror`, runs the unit tests and a dry-run worker on a private
pipe. Dry-run never opens the driver: it is not hardware evidence.

## Hardware acceptance

With an elevated worker running (`.\run.cmd serve` in an admin terminal):

```powershell
powershell -File tests\hardware-check.ps1 -VendorId 046D -ProductId C534 -Seconds 10
powershell -File tests\hardware-check.ps1 -VendorId 046D -ProductId C534 -Seconds 20 -Replug
powershell -File tests\hardware-check.ps1 -VendorId 046D -ProductId C534 -Seconds 2 -Runs 50
```

Acceptance criteria are listed in [`docs/design.md`](docs/design.md#驗收條件).
Record tool version, date, device identity, observed values and exit codes.

## Roadmap

1. Hardware acceptance of 0.1.0 (capture, replug, 50× start/stop, drop check)
2. `usbpcap_mcp.exe` — stdio MCP server (non-elevated) that forwards to the pipe
3. Optional HTTP on `127.0.0.1` with a token
4. `install-task.cmd` example (logon scheduled task, highest privileges)
