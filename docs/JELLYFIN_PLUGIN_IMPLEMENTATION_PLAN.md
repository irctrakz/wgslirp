# Jellyfin plugin implementation plan

Created: 2026-10-29

W1 was approved at `459f6f1`. W2 was approved at `8b10bbd`.
W3 was approved at `539d884` and recorded in `623f6ff`.
W4 was approved at `553f165` and pushed with approval commit `2155c9e`.
W5 was approved at `bd1de2f` on `codex/jellyfin-integration`.

## Architecture and scope

Build two coordinated projects with a versioned binary protocol between them:

- **wgslirp repository:** retain the Go networking core and deliver a standalone
  helper executable, protocol, destination policy, peer operations and binary releases.
- **Jellyfin plugin repository:** deliver the C# management plugin, dashboard,
  durable settings, helper supervision and plugin packages in
  [irctrakz/jellyfin-plugin-wgslirp](https://github.com/irctrakz/jellyfin-plugin-wgslirp).

The Go executable is the permanent networking implementation. There will be no
C# networking rewrite, shared-library binding, copied Go source or Git submodule
in the plugin repository. The plugin will bundle explicitly pinned binaries;
users will not need Go installed or a separate wgslirp installation.

Linux is the first validated platform, not the final architectural boundary.
The initial purpose is remote access to configured Jellyfin endpoints using
ordinary WireGuard clients and a narrow route to a virtual service address.
NAT traversal, relay services, automatic client integration and per-peer IP
attribution inside Jellyfin are outside the initial scope.

| Concern | Owner |
| --- | --- |
| WireGuard, packets, forwarding and resource limits | wgslirp |
| Destination mapping and enforcement | wgslirp |
| Live peer operations and connection cleanup | wgslirp |
| Helper protocol, portable status and executable releases | wgslirp |
| Persistent settings, peer records and dashboard | Jellyfin plugin |
| Executable selection, supervision and recovery | Jellyfin plugin |
| Client provisioning UI and configuration downloads | Jellyfin plugin |
| Playback acceptance and plugin distribution | Jellyfin plugin |

All package paths and interfaces proposed below are design proposals. Existing
source links identify starting points, not completed integration surfaces.

## Repository 1: wgslirp

Complete these work packages in order, with the early integration overlap
described in the delivery checkpoints below.

### W1 — Define the helper contract and compatibility rules

- [x] Add a protocol specification, machine-readable message definitions,
  example exchanges and reusable compatibility fixtures.
- [x] Use newline-delimited JSON over stdin/stdout, with stderr reserved for logs.
- [x] Define protocol version negotiation, capability reporting, request IDs,
  maximum message size, bounded request queues, timeouts and structured errors.
- [x] Serialize mutations and include process-instance and configuration-revision
  identifiers so clients can recognize stale responses.
- [x] Specify the initial operations.

  | Operation | Purpose |
  | --- | --- |
  | Handshake | Report binary version, protocol versions, platform and capabilities |
  | Validate configuration | Check settings without opening network resources |
  | Start | Start one runtime using explicit configuration |
  | Status | Return state, configuration revision and sanitized statistics |
  | Add/remove peer | Change peer access without restarting unrelated peers |
  | Stop | Shut down, report completion and exit |

- [x] Mark server keys, listener settings, destination mappings, MTU and resource
  budgets as restart-required in protocol version one. Support live peer changes.
- [x] Define readiness as configuration applied and WireGuard listener operational;
  do not equate it with external reachability.
- [x] Define reconciliation after a mutation timeout: the outcome is uncertain
  until status is checked; the caller must not blindly repeat the operation.
- [x] Verify fixtures for successful exchanges, incompatible versions, malformed
  and oversized input, unknown operations, duplicate requests and reconciliation.

**Complete when:** the contract and fixtures are sufficient for independent Go
and C# implementations and all listed protocol behaviors are specified.

Review the [protocol specification](HELPER_PROTOCOL.md),
[message schema](../protocol/v1/message.schema.json) and
[shared compatibility fixtures](../protocol/v1/README.md).

W1 review follow-up:

- [x] Define cancellation, publication and teardown for EOF and fatal pipe or
  queue errors. Add held-start, held-revocation and queue-overflow transcripts.
- [x] Define error precedence separately for the generic envelope and the
  operation payload. Cover inputs that fail multiple checks.
- [x] Check the complete applied peer set on every status response and handle
  repeated handshake requests after negotiation.
- [x] Require a fixed startup failure reason for an occupied address, denied
  permission or other failure. Cover accepted and rejected error shapes.

Verification on 2026-11-12 passed the Draft 2020-12 schema, 19 frame cases,
19 message shapes and 18 session transcripts. In-memory negative checks rejected
an omitted untouched peer, an incorrect error for an invalid envelope, a
success response after EOF and a success response after queue overflow. These
checks exercise the contract and fixture checker. Cancellation and resource
cleanup in a running Go helper remain for later work.

The protocol baseline delivery checkpoint stays open until W1 is accepted in review.

Second W1 review follow-up

- [x] Specify interrupted stdout writes, diagnostic delivery failure and
  shutdown timeout precedence. Cover overflow with no delivered diagnostic,
  overflow followed by a cleanup timeout, and EOF during a partial response.
- [x] Track assigned and reserved addresses across live peer changes. Check
  virtual service address conflicts at validation, startup and live addition.
- [x] Check the bound port and server public key in every running status
  response against the successful startup response.

The revised verification passed the Draft 2020-12 schema, 19 frame cases,
19 message shapes and 23 session transcripts. In-memory probes accepted
overflow without a diagnostic and rejected a lower-priority diagnostic after
a cleanup timeout, output after an interrupted frame, reuse of a revoked
address, both configuration and live-add service address conflicts, and
changes to the bound port or server key. Runtime behavior remains to be
verified against the future helper.

Third W1 review follow-up

- [x] Check requested, default and ephemeral port behavior at startup. Verify
  the reported public key against the fixture's known private/public key pair.
- [x] Reject duplicate guest IP and port mappings, even when their host targets
  differ. Cover peers whose key matches the server key at validation, startup
  and live addition.
- [x] Distinguish clean EOF from unfinished frames. Specify immediate
  oversized-frame rejection and cover the CRLF boundary.

The updated verifier passed the Draft 2020-12 schema, 24 frame cases, 19 message
shapes and 30 session transcripts. Eight in-memory probes confirmed rejection
of incorrect fixed and default ports, an unrelated public key repeated in
startup and status, duplicate mappings accepted by validation or startup,
and a peer matching the server key accepted by validation, startup or live
addition. The protocol baseline still awaits review before W2.

Fourth W1 review follow-up

- [x] Require a reconciliation decision before further requests after a peer
  mutation timeout. Cover a status timeout while the mutation is still pending
  and require closing stdin and reaping before replacing the helper.
- [x] Check the remaining configuration rules for invalid IPv4 ranges,
  duplicate peer addresses and keys, and all-zero keys. Cover validation,
  startup and live peer addition where applicable.

Verification passed the Draft 2020-12 schema, 24 frame cases, 19 message shapes
and 44 session transcripts. Eight in-memory probes rejected retry without a
reconciliation decision, replacement before reaping, another status after
failed reconciliation, and false success replies for the four configuration
examples and an all-zero live peer key. The protocol baseline remains open
for review.

Fifth W1 review follow-up

- [x] Reconcile a late mutation reply against the helper's reported revision.
  Record whether the request applied and whether status satisfies the desired
  peer state separately. Cover stale revision and already absent peer cases.
- [x] Require `peer_not_found` for an absent peer and reject it for an active
  peer. Restrict `peer_limit` and `peer_conflict` to additions.

Verification passed the Draft 2020-12 schema, 24 frame cases, 19 message shapes
and 47 session transcripts. Six in-memory probes rejected impossible removal
errors, success for removal of an absent peer, an incorrect status revision
and an incorrect desired-state decision. W1 awaits review before W2.

Sixth W1 review follow-up

- [x] Cover terminal session errors and stdout failure while reconciliation
  status is queued. Require the old helper to be reaped before replacement.
- [x] Limit `peer_update_failed` to peer addition and removal in the schema.
  Cover both accepted operations and rejection on `status`.

Verification passed the Draft 2020-12 schema, 24 frame cases, 22 message shapes
and 49 session transcripts. Four negative probes rejected replacement before
reaping after either terminal failure, reconciliation replacement without a
pending reconciliation, and `peer_update_failed` on an idle `status` request.
The protocol baseline remains open for review.

Seventh W1 review follow-up

- [x] Cover abrupt helper exit during reconciliation and forced termination
  after closing stdin and waiting the shutdown grace period. Require confirmed
  exit and reaping before replacement in both paths.
- [x] Cover non-peer control deadlines with a startup timeout followed by
  clean exit on EOF and reaping. Reject further requests after that timeout.

Verification passed the Draft 2020-12 schema, 24 frame cases, 22 message shapes
and 52 session transcripts. Seven negative probes rejected replacement before
reaping in all three new paths, forced termination without stdin closure or
the grace period, reaping without confirmed exit, and further requests after a
startup timeout. W1 awaits review before W2.

Eighth W1 review follow-up

- [x] Track controller stdin closure separately from helper request admission.
  Allow one closure after a terminal diagnostic or stdout failure. Exercise
  both paths through exit and reaping, including forced termination after the
  shutdown grace period.

Verification passed the Draft 2020-12 schema, 24 frame cases, 22 message shapes
and 54 session transcripts. Twelve negative probes across the two failure
paths rejected duplicate stdin closure, a clean exit status after failure,
new requests after admission closed, skipping stdin closure or the grace
period before forced termination, and replacement before reaping. W1 awaits
review before W2.

Ninth W1 review follow-up

- [x] Require explicit controller stdin closure and reaping before replacement.
  Cover closure after observed exit for terminal diagnostics, stdout failure
  and abrupt helper exit.

Verification passed the Draft 2020-12 schema, 24 frame cases, 22 message shapes
and 54 session transcripts. Nine negative probes rejected missing closure,
missing reaping and duplicate closure across the three failure paths. Three
positive probes accepted closure after reaping and before replacement. W1
awaits review before W2.

### W2 — Extract a reusable application lifecycle

Starting point: [cmd/wgslirp/main.go](../cmd/wgslirp/main.go).

- [x] Move networking assembly and cleanup into `internal/application`.
- [x] Keep environment parsing and terminal signal handling in the existing CLI.
- [x] Add a thin `cmd/wgslirp-helper` scaffold that accepts typed configuration
  at its runtime boundary. W6 connects the wire protocol.
- [x] Make both entry points use the same runtime construction and shutdown logic.
- [x] Use explicit, validated runtime configuration independent of the helper
  environment.
- [x] Keep one runtime per helper process. Replace the process for restart-required
  changes rather than adding a multi-instance runtime framework.
- [x] Respect existing single-use lifecycle and process-wide pooling/capture
  contracts documented in [runtime lifecycle](CONTRACTS.md#lifecycle-and-concurrency)
  and [configuration and compatibility](CONTRACTS.md#configuration-and-compatibility).
- [x] Preserve the standalone CLI's existing configuration contract and defaults.
- [x] Verify existing standalone behavior, startup-failure cleanup, cancellation
  and repeated shutdown.

**Complete when:** both entry points share runtime ownership without duplicating
the networking lifecycle or changing the standalone CLI's supported behavior.

The runtime validates typed settings before claiming process-wide resources.
It cancels observers and starts socket shutdown before joining WireGuard.
It waits for observers and socket cleanup before releasing capture. Startup
checks cancellation between acquisition steps. The
standalone command retains its existing health and metrics observers.
The helper scaffold exits with an error until W6 provides the protocol controller
and restricted configuration.

Windows amd64 verification used Go 1.23.12. Build, vet, the full unit suite
and the encrypted standalone binary test passed. The binary test exercised
forwarding with fragment reassembly enabled and disabled. Lifecycle subprocess
tests checked typed configuration despite conflicting environment settings,
failed bind cleanup, cancellation during startup and after readiness, and
concurrent close. The lifecycle suite passed ten consecutive runs. Linux
amd64 and ARM64 cross-builds and focused Linux amd64 vet passed. Native Linux
runtime and race validation were unavailable in the initial Windows-only run.

W2 review follow-up

- [x] Close socket admission and cancel pending host dials before waiting
  for WireGuard receive workers. Join socket cleanup before returning.
- [x] Reject unsupported typed socket protocols before opening capture or
  claiming the runtime slot. The regression starts successfully after
  the invalid attempt in the same process.
- [x] Exercise actual Linux SIGTERM on the built standalone binary and
  include the regression in the Linux integration workflow.

The Windows amd64 full unit suite, vet and encrypted standalone binary test
passed, including forwarding with fragment reassembly enabled and disabled.
Linux amd64 integration vet and the Linux ARM64 cross-build passed.

The application and standalone CLI test suites passed as an unprivileged
user in a network-isolated Linux amd64 VM (Alpine kernel 6.12.51). The
standalone binary exited zero on SIGTERM and released its UDP listener.
The encrypted shutdown regression observed a pending host dial before
closing the runtime and verified that shutdown cleared the dial reservation.
The same regression failed at the expected shutdown deadline with the old
runtime supplied through a temporary Go compiler overlay.

The Linux run used the standalone binary directly. The Docker release-image
acceptance job and race-enabled tests were not run for this follow-up.
W2 was approved at `8b10bbd`.

Second W2 review follow-up

- [x] Run the Linux encrypted pending-dial regression in a fresh subprocess
  per test invocation so repeats exercise the process-wide runtime guard.
- [x] Validate exact protocol names at the typed application boundary.
  Preserve the empty default and direct socket library behavior. Verify
  malformed TCP names fail before capture or the runtime slot is claimed.

The first repeated Linux run exposed an intermittent false-ready UDP bind
failure and a SIGTERM race at startup. StartDevice now configures WireGuard
before its single explicit Up call. The standalone command treats startup
cancellation as clean when cleanup succeeds.

The final isolated Linux amd64 VM run passed ten repetitions of the lifecycle
suite, encrypted pending-dial regression and protocol validation. The
standalone SIGTERM test passed five consecutive runs. Linux integration vet,
Linux ARM64 cross-build, Windows unit tests, vet and encrypted forwarding
checks passed. W2 was approved at `8b10bbd`.
The approval checkpoint `a6a57d0` was pushed to GitHub before W3 began.

### W3 — Provide portable status and protocol-safe logging

Starting points: [pkg/logging/logging.go](../pkg/logging/logging.go),
[cmd/wgslirp/metrics_reporter.go](../cmd/wgslirp/metrics_reporter.go) and
[pkg/wireguard/state.go](../pkg/wireguard/state.go).

- [x] Redirect standard Go, wgslirp and WireGuard dependency logging to stderr
  before starting the helper runtime. Preserve standalone logging destinations.
- [x] Reserve stdout exclusively for protocol messages, including error and debug paths.
- [x] Separate portable status from Linux-specific resource collectors.
- [x] Define structured status for runtime state, uptime, effective listener port,
  peer public keys/endpoints/handshakes/transfers, active flows, refusals, buffer
  pressure and a sanitized error for uncertain applied state. The version 1
  response envelope carries the configuration revision.
- [x] Return sanitized peer state without raw WireGuard UAPI output or private keys.
- [x] Use the version 1 counter direction and reset rules. Preserve known zero
  values and return null for unavailable telemetry.
- [x] Collect a fresh snapshot on demand without a background metrics publisher.
- [x] Bound each protocol write to one frame and five seconds. The serial
  controller owns output and a failed write retires the stream.
- [x] Verify protocol-only stdout, secret omission, slow and disconnected
  readers, and pipe closure after interrupted output.

The stdout subprocess tests start the shared runtime in debug mode and exercise
a UDP bind failure. W6 will wire the status snapshot and bounded writer into the
command loop, attach the revision, and verify runtime shutdown and process exit
when the real controller's stdout stalls or disconnects.

The final isolated Linux amd64 run passed three repetitions each of the
runtime lifecycle suite, encrypted pending-dial shutdown, direct standalone
SIGTERM, helper logging, status and output checks. Windows unit tests and vet,
the encrypted TCP/UDP forwarding regression, 100 repetitions of the output
suite, Linux integration vet and Linux ARM64 cross-builds of both binaries
passed. The compatibility verifier passed 24 frame cases, 22 message shapes
and 54 session transcripts. The Docker acceptance and race-enabled suites
were outside this verification run.

W3 review follow-up

- [x] Make inherited Unix stdout interruptible. The helper takes ownership of
  a pollable, nonblocking stdout descriptor. Cancelling or timing out a write
  closes the stream and waits for that write to stop before returning.
- [x] Ignore SIGPIPE in the Unix helper before starting diagnostics. Broken
  stdout returns a write error, and a closed stderr reader leaves the helper
  running so it can finish its work and clean up.
- [x] Read portable TCP metrics from the registry count, shared buffer budget
  and admission counters without taking per-flow locks. Verify both the
  collector and `Runtime.Status` while a real host write is stalled.

In the isolated Linux amd64 VM, the inherited-pipe tests passed three runs
each for partial-write cancellation, the five-second timeout, closed stdout
and closed stderr. The parent drained the cancelled and timed-out pipes while
the child remained alive and observed EOF with no terminating LF. The
runtime status regression passed three runs and the socket metrics regression
passed ten. The encrypted pending-dial test also verified a live peer's
endpoint, handshake timestamp and nonzero transfer counters. Direct
standalone SIGTERM passed three runs.

Windows unit tests, vet, encrypted TCP/UDP forwarding and 100 repetitions
of the output unit tests passed. Linux integration vet, Linux and macOS
ARM64 cross-builds of both binaries, and the compatibility verifier passed.
Native inherited-pipe pressure was verified on Linux. W6 owns the full
controller and runtime teardown test after output failure. W3 awaits review.

Second W3 review follow-up

- [x] Preserve success when the entire response, including LF, was written
  before cancellation can interrupt it. Join the writer and check its result
  before reporting a cancellation as an interrupted frame.
- [x] Route all three helper loggers through one best-effort stderr worker.
  Limit the queue to 32 records of at most 4 KiB each and allow up to 100 ms
  to drain on exit. Drop diagnostics under pressure so a full stderr pipe
  cannot block runtime startup, packet workers or cleanup.

The frame-boundary regression passed 100 Windows output-suite repetitions
and three Linux runs. With a full, unread Linux stderr pipe, the subprocess
started the runtime, wrote a response, closed the runtime and confirmed
cleanup on stdout in all three runs. The Linux subprocess suite also passed
three runs each for broken stdout and stderr, partial-frame cancellation,
the five-second stdout timeout, stalled host-write status and standalone
SIGTERM. The lower-level socket metrics regression passed ten runs.

Windows tests and vet, encrypted TCP/UDP forwarding, Linux integration vet,
Linux and macOS ARM64 cross-builds of both binaries, and all 100 protocol
compatibility cases passed. W3 awaits review before W4.

Third W3 review follow-up

- [x] Interrupt an inherited Unix stdout write with a temporary write
  deadline. Preserve stdout when cancellation occurs before any bytes or
  after the terminating LF, so a terminal diagnostic can still be sent.
  Retire stdout on a partial frame, an I/O failure or a five-second stall.
- [x] Verify a subsequent diagnostic after pre-cancellation, zero-byte
  cancellation during a write and cancellation after LF. The Linux child
  also cancels a write with stdout prefilled and sends its diagnostic after
  the parent drains the pipe.

All six Linux inherited-pipe cases and all three frame-boundary cases
passed three runs each in the isolated amd64 VM. Linux integration vet,
runtime lifecycle, stalled-host status and standalone SIGTERM checks
passed. Windows tests and vet passed, including 100 output-suite repeats,
and the helper cross-built for macOS ARM64. Windows output-unit coverage
uses test writers. In-flight cancellation on inherited Windows pipes
remains part of native acceptance. W3 awaits review before W4.

Fourth W3 review follow-up

- [x] Wait for the production stdout write to encounter `EAGAIN` on a full
  Linux subprocess pipe before sending cancellation. Keep the pipe full
  until the write returns, then drain it and verify stdout contains exactly
  the original fill bytes followed by the complete `queue_full` diagnostic.

The synchronized regression and the other five Linux inherited-pipe cases
passed three runs each in the isolated amd64 VM. Linux integration vet,
frame-boundary tests, runtime lifecycle, stalled-host status and standalone
SIGTERM also passed. W3 was approved at `539d884`.

**Complete when:** portable status is usable by the C# wrapper and control-channel
backpressure cannot cause unbounded buffering or block packet callbacks.

### W4 — Add generic restricted destination mapping

Starting points: [pkg/socket/socket.go](../pkg/socket/socket.go),
[pkg/socket/tcp_connect.go](../pkg/socket/tcp_connect.go),
[pkg/socket/udp_bridge.go](../pkg/socket/udp_bridge.go) and
[pkg/wireguard/wg_tun_wg.go](../pkg/wireguard/wg_tun_wg.go).

- [x] Add an explicit restricted-forwarding mode independent of Jellyfin terminology.
- [x] Support mappings such as:

  ```text
  Guest destination: TCP 10.77.0.1:8096
  Host destination:  TCP 127.0.0.1:8096
  Default action:    deny
  ```

- [x] Preserve guest-visible addresses in synthesized replies while dialing the
  mapped host destination.
- [x] Enforce policy for initial connections, existing-flow handling and
  reassembled packets.
- [x] Disable peer-to-peer overlay routing in the restricted profile so it cannot
  provide a policy bypass.
- [x] Require unique, non-overlapping client IPv4 `/32` addresses in this profile
  and reserve the virtual service address separately.
- [x] Keep WireGuard source-address ownership separate from destination authorization.
- [x] Permit only explicitly mapped TCP services in the initial Jellyfin profile;
  reject other guest traffic unless explicitly supported.
- [x] Leave the standalone router's existing unrestricted behavior available.
- [x] Verify allowed mappings, rejected addresses/ports/protocols, fragment handling,
  reply endpoint preservation and unrestricted-mode regression coverage.

The typed application configuration opts in through an immutable destination
policy. The TCP bridge checks the guest tuple before looking up or changing
flow state, including after reassembly. Only the host dial uses the mapped
tuple. Restricted configuration rejects overlay routing, capture, ICMP echo
and non-passive or conflicting peer assignments. The socket drops non-TCP
traffic and suppresses fragment-expiry replies in restricted mode. W6 will
translate validated protocol requests into this configuration.

Encrypted tests exercised a loopback host listener at a different port from
the virtual service. They verified fragmented SYN and data, guest-visible
reply endpoints, and rejection of a direct host address, an unmapped port,
UDP, and a forged data segment addressed to an unmapped port.

Restricted and unrestricted encrypted forwarding passed five runs each in
the isolated Linux amd64 VM and ten each on Windows. Linux runtime tests
also passed three runs each for mapped and unrestricted pending-dial
cancellation, standalone SIGTERM and helper pipes. Windows unit tests and
vet, Linux integration vet, Linux and macOS ARM64 cross-builds of both
binaries, and all 100 protocol compatibility cases passed. W4 awaits
review before W5.

W4 review follow-up

- [x] Reject unmapped destination IPs before reserving IPv4 reassembly
  storage. Test first and later fragments against a one-datagram budget,
  verify zero current and peak usage for denied traffic, and verify that
  a mapped fragment can still reserve and release the budget.
- [x] Test the restricted application runtime with two encrypted peers.
  Verify that a direct packet to the second peer and a mapped SYN with
  that peer's forged source address cannot reach the peer or open a
  host flow. Verify legitimate mapped payloads from both peers.

The fragment-budget regression passed ten Linux runs and the encrypted
two-peer regression passed three in the isolated amd64 VM. Linux
integration vet, mapped and unrestricted pending-dial shutdown,
standalone SIGTERM and helper pipe checks passed. Windows unit tests
and vet passed, including ten runs each of restricted and unrestricted
encrypted forwarding. Both binaries cross-built for Linux and macOS
ARM64, and all 100 protocol compatibility cases passed. W4 awaits review.

Second W4 review follow-up

- [x] Check the destination port as soon as the first TCP fragment arrives.
  An unmapped port cannot create a reservation, and it releases any
  provisional reservation for that datagram. Later fragments can reserve
  provisional space because they carry no TCP ports.
- [x] Wait for the destination-policy rejection and WireGuard source-address
  rejection in the encrypted two-peer test. Verify that both peers can
  still reach the mapped service and only the expected host flows opened.

Both fragment arrival orders passed ten Linux runs and 100 Windows
repetitions. The encrypted isolation test passed three Linux runs per VM
run. Linux integration vet, lifecycle, SIGTERM and helper pipe checks
passed, as did Windows tests and vet and Linux and macOS ARM64 cross-builds.
Restricted and unrestricted encrypted forwarding passed five runs each on
Linux and ten each on Windows. W4 awaits review before W5.

Third W4 review follow-up

- [x] Retain denied fragment keys for the 60-second reassembly lifetime so
  subsequent fragments cannot recreate the reservation. An admitted first
  fragment can reuse the IP ID and starts with fresh reassembly state.
- [x] Cap denial tracking at 128 keys. If the table fills, temporarily
  refuse new assemblies that arrive without their first fragment. Mapped
  first fragments and existing assemblies can still proceed.
- [x] Verify both arrival orders, zero reservation after subsequent denied
  fragments, IP ID reuse, table saturation and expiry.

All restricted fragment regressions passed ten Linux runs and 100 Windows
repetitions. Linux integration vet, encrypted two-peer isolation, runtime
lifecycle, standalone SIGTERM and helper pipes passed. Windows unit tests,
integration vet, ten runs each of restricted and unrestricted encrypted
forwarding, and both Linux ARM64 cross-builds passed. W4 awaits review.

Fourth W4 review follow-up

- [x] Keep denial tracking through completion of a mapped datagram that
  reuses the IP ID. Verify that a delayed fragment still cannot reopen the
  denied assembly or reserve buffer space after mapped completion.
- [x] Track up to 128 denied keys per source, across the 128 sources the
  restricted runtime admits. Only the saturated source temporarily loses
  new out-of-order assemblies. Verify that another source can reserve and
  continue a mapped assembly with the same IP ID while saturation is active.

The fragment regressions passed ten Linux runs and 100 Windows repetitions.
Linux encrypted two-peer isolation, lifecycle, standalone SIGTERM, helper
pipes and integration vet passed. Windows unit tests, integration vet and
ten runs each of encrypted restricted and unrestricted forwarding passed.
Both binaries cross-built for Linux ARM64. W4 awaits review before W5.

Fifth W4 review follow-up

- [x] Reclaim expired denial keys and source entries before triggering
  overflow. Test a new denial at expiry before the maintenance sweep,
  verifying that its later fragments stay denied and an unrelated
  out-of-order fragment can still reserve space.

Both pre-sweep capacity cases passed ten Linux runs and 100 Windows
repetitions. Linux integration vet, encrypted peer isolation, runtime
lifecycle, standalone SIGTERM and helper pipes passed. Windows unit tests,
integration vet and ten runs each of restricted and unrestricted encrypted
forwarding passed. W4 was approved at `553f165`.

**Complete when:** a WireGuard client can reach a mapped service, and alternate
destinations or forwarding paths cannot escape the configured policy.

### W5 — Add live peer management and complete revocation

Starting points: [pkg/wireguard/device_common.go](../pkg/wireguard/device_common.go),
[pkg/wireguard/device_wg.go](../pkg/wireguard/device_wg.go) and the TCP/UDP flow
registries in `pkg/socket`.

- [x] Add peer-management APIs without unnecessarily breaking existing consumers
  and mocks of the device handle.
- [x] Validate public keys and address ownership before applying peer configuration.
- [x] Associate admitted work with the peer's validated, uniquely assigned source address.
- [x] On revocation, close admission, remove the WireGuard peer, cancel pending
  dials, close owned TCP/UDP flows and release associated buffers and incomplete
  fragment state.
- [x] Recheck admission when asynchronous dials complete so revoked work cannot
  publish a new host connection.
- [x] Return successful revocation only after the peer's cleanup completes;
  document that previously delivered bytes cannot be retracted.
- [x] Do not automatically recycle revoked client addresses in the initial profile.
- [x] Define failure and reconciliation behavior for partially applied WireGuard
  updates. Do not assume the underlying update operation is transactional.
- [x] Stop forwarding if an uncertain update means access policy cannot be
  established safely.
- [x] Verify add/revoke during streaming and pending dials, reconnection rejection,
  resource cleanup and continued service for unrelated peers.

The optional WireGuard peer API preserves the base device interface. The
restricted runtime tracks assignments for the life of the process and opens
socket admission only after confirming the applied peer set. Revocation
closes source admission, cancels pending dials, verifies the WireGuard
removal, joins peer work and discards fragment state and queued TUN replies.
Restricted forwarding admits only TCP. Bytes already delivered cannot be
retracted. If a failed removal leaves the prior policy intact, admission
reopens after cleanup. Existing connections may have been interrupted.
Uncertain applied state closes the runtime. W6 supplies protocol dispatch,
revision checks and process-exit handling.

In the Linux amd64 VM, encrypted live add and revocation during an active
stream, revocation during both pending-dial phases, fragment and reservation
cleanup, and injected UAPI failure reconciliation passed three runs each.
Linux integration vet, runtime lifecycle, direct SIGTERM and inherited
helper pipes passed. Windows unit tests and integration vet, ten runs each
of encrypted restricted and unrestricted forwarding, Linux and macOS ARM64
cross-builds of both binaries, and all 100 protocol fixtures passed.
Race-enabled tests and Docker acceptance were outside this run.

W5 review follow-up

- [x] Close peer-owned host sockets before WireGuard removal waits for the
  peer's workers. Connection publication and revocation share the source
  lock, and socket closure does not wait for a blocked flow lock.
- [x] Inject failed removals with prior, desired and partial applied state.
  Verify closed admission during the update, cleanup of fragment state,
  reopening only with the prior policy verified, and shutdown on uncertainty.
- [x] Restart the revoked encrypted client and observe the server reject
  its fresh WireGuard handshake before checking that no host flow opened.

The stalled-host, failed-removal and encrypted reconnect regressions passed
three runs each in the isolated Linux amd64 VM. Linux pending-dial,
lifecycle, standalone SIGTERM, inherited-pipe checks and integration vet
also passed. Windows unit tests and integration vet, ten runs each of
encrypted restricted and unrestricted forwarding, Linux and macOS ARM64
cross-builds, and all 100 protocol fixtures passed. W5 awaits review.

Second W5 review follow-up

- [x] Serialize queued reply purge with dequeue. Verify a concurrent reader
  waits for the purge, surviving replies stay in FIFO order, and every
  queue reservation is released.
- [x] Make the stalled-write regression model WireGuard joining its receive
  worker inside peer removal. The test requires the blocked write to return
  before the device removal can proceed.

The Linux amd64 rerun passed five repetitions of the queue purge and
encrypted forwarding tests and three each of stalled-write revocation,
failed removal, encrypted reconnect rejection, pending-dial cancellation,
standalone SIGTERM and helper pipes. The first Linux run was killed partway
through the repeated forwarding suite. The rerun used 768 MiB of VM memory.
Windows unit tests and integration vet, 50 runs of the TUN suite, ten each
of restricted and unrestricted encrypted forwarding, and Linux and macOS
ARM64 cross-builds passed. W5 awaits review before W6.

Third W5 review follow-up

- [x] Fill the Linux listener backlog to force asynchronous dial handoff.
  Release the backlog slot, verify the completion worker attached the host
  socket, and stall a write on it. Verify that revocation interrupts the
  write before the simulated WireGuard receive-worker join can proceed.

The Linux amd64 VM passed three runs each of fast and asynchronous
stalled-write revocation, encrypted reconnect rejection, pending-dial
cancellation, standalone SIGTERM and inherited helper pipes. Linux
integration vet passed. Windows unit tests, integration vet and 100
repetitions of the failure-reconciliation tests passed. W5 was approved at
`bd1de2f`.

**Complete when:** revocation removes both tunnel access and associated host work
without restarting other peers or silently leaving uncertain access state.

### W6 — Implement the helper executable and process contract

Dependencies: W1–W5. An early subset can support the vertical slice before live
peer management is complete; do not advertise unsupported capabilities.

- [x] Connect the runtime, protocol, status, policy and peer operations into the helper.
- [x] Negotiate compatibility before accepting private configuration.
- [x] Start once, process requests and exit after shutdown.
- [x] Define behavior for stdin EOF, broken stdout, startup failure and shutdown timeout.
- [x] Initiate shutdown on parent disappearance without requiring a Unix signal.
- [x] Add a bounded final termination path for permanently stuck shutdown.
- [x] Expose executable version information without configuration.
- [x] Report capabilities so callers do not infer features from version strings.
- [x] Verify the real executable through pipes, including abrupt parent termination,
  startup cancellation, unread output, malformed input and repeated stop requests.

**Complete when:** the helper is independently operable through its published
contract and has verified process-lifecycle behavior.

**W6 implementation and checks**

- The executable negotiates protocol v1 and advertises `restricted_tcp` and
  `live_peers`. It validates restricted configuration locally, publishes the
  bound listener and applied peer state, and serializes peer revisions with
  session shutdown. `--version` works without configuration.
- The reader detects EOF and framing or queue errors independently of the
  runtime worker. Shutdown closes restricted forwarding admission, cancels
  the active operation and discards queued work. Cleanup has a ten-second
  deadline. A terminal frame is attempted only with usable stdout.
- Go consumed all 24 shared frame fixtures directly. The Python verifier
  passed all 24 frame cases, 22 schema cases and 54 shared session transcripts.
  Executable tests cover selected session scenarios through real pipes.
- The unprivileged Linux amd64 VM passed negotiation, restricted startup,
  queued status reconciliation, peer add/remove, duplicate stop, occupied
  listener, malformed input, broken stdout, unread stdout and abrupt loss of
  the sole stdin writer. A subprocess with injected startup and teardown
  stalls verified cancellation, queue overflow, suppression of interrupted
  replies, and shutdown-timeout precedence. Linux inherited-pipe regressions,
  standalone SIGTERM, peer isolation and stalled host I/O checks also passed.
- Windows passed the integration suite and repeated helper subprocess tests
  with the built executable. Integration-tagged vet passed on Windows and for
  the Linux target. Linux, macOS and Windows ARM64 cross-builds passed.
  The abrupt pipe-owner test ran on Linux.

**W6 review fixes**

- The request reader shares a gate with each nonblocking response write.
  The write that publishes LF releases its request slot before the reader can
  admit another frame. The real helper test refills the two-request window
  after every reply while the held-startup test still rejects a third request.
- Windows uses byte-counted, nonblocking writes on inherited stdout pipes.
  Native subprocess tests cancel after a zero-byte write, a partial frame and
  a completed LF. They also cover an inherited pipe prefilled in blocking mode.
  A diagnostic arrives after zero bytes or LF. A partial frame closes the pipe
  and leaves exactly the written prefix.
- The session synchronously closes restricted socket and TCP worker admission
  before publishing cancellation. Registration before socket start also
  covers concurrent shutdown during startup. A subprocess test holds status
  on a real restricted runtime and checks packet admission at the transition.
- Terminal output has a one-second budget after the ten-second cleanup budget.
  Stderr drains for at most 100 ms. The Linux regression shortens cleanup,
  holds it past the deadline and leaves both inherited output pipes full until
  the helper exits.
- Windows passed 15 repeated runs of the request-window, forwarding-admission
  and native stdout tests. The full Windows integration suite and integration
  vet passed, along with Linux, macOS and Windows ARM64 cross-builds. The
  fixture verifier passed 24 frame cases, 22 message shapes and 54 transcripts.
- The unprivileged Linux amd64 VM passed the built-helper pipe tests, the
  request-window and forwarding-admission regressions, and the stalled cleanup
  with full stdout and stderr. The scaled-down stalled-cleanup case exited in
  about 1.37 seconds. Linux inherited-pipe cancellation, standalone SIGTERM,
  peer isolation, stalled host I/O and restricted fragment regressions passed.

**W6 follow-up review fixes**

- Async TCP completion checks bridge shutdown under the worker-admission lock
  before attaching a connected host socket. The regression holds the flow lock
  until the completion worker receives the dial result, starts shutdown, and
  verifies host EOF with zero buffered bytes, no attachment and no retained
  reservations. The previous code delivered the buffered bytes in all three
  reproduction runs.
- The Windows subprocess regression fills inherited stdout and waits for the
  native writer to enter its retry path. A test hook holds the first retry
  timer so only session cancellation can release it. Closing stdin yields
  exit zero with only the prefill on stdout. Malformed stdin yields exit one
  and exactly one `invalid_frame` diagnostic after the prefill. Both cases
  fail if the retry wait's cancellation branch is removed.
- Both new regressions and the existing native Windows boundary tests passed
  20 repeated runs. The dial regression passed ten runs in the unprivileged
  Linux amd64 VM, alongside helper pipe and shutdown checks, stalled host I/O,
  peer isolation and standalone SIGTERM. Windows integration tests and vet,
  Linux integration vet, the shared fixture verifier, and Linux, macOS and
  Windows ARM64 cross-builds also passed.

**W6 shutdown after async attachment**

- If shutdown closes TCP worker admission after a host socket attaches, the
  completion worker retires the flow and releases its buffered data when
  reader admission is refused. Pending and reassembly drains also check bridge
  cancellation before starting each host write.
- The regression pauses async completion after confirming the host socket is
  attached and data is buffered. It closes bridge admission before allowing
  completion to proceed and verifies host EOF with zero payload, no retained
  flow, and no retained reservations. The prior code sent the payload in all
  three runs of the same test with a temporary overlay.
- The regression passed 30 Windows runs alongside the pre-attachment,
  normal async flush, and native Windows pipe regressions. It passed ten runs
  in the unprivileged Linux amd64 VM, alongside the helper pipe, runtime and
  standalone SIGTERM checks. Windows integration tests, Windows and Linux
  integration vet, the shared fixture verifier, and Linux, macOS and Windows
  ARM64 cross-builds also passed.

**W6 shutdown at the host write boundary**

- TCP stop takes ownership of the attached host sockets and closes them before
  publishing cancellation. It does this without acquiring the flow locks
  held by host writers. Socket registration and removal are serialized with
  that transfer for both fast and asynchronous dials.
- The new regression holds the async completion worker after its final
  cancellation check and before the first buffered host write. It completes
  the stop transition before releasing the worker, then verifies host EOF
  with zero payload and releases all flow, socket and reservation state.
  With synchronous socket closure disabled in a temporary overlay, all three
  reproduction runs delivered the buffered payload.
- The fixed boundary passed 30 Windows runs together with the attachment,
  normal flush and native stdout regressions. Ten unprivileged Linux amd64 VM
  runs passed alongside the helper lifecycle, pipe and standalone SIGTERM
  checks. The full Windows integration suite, Windows and Linux integration
  vet, shared fixtures, and Linux, macOS and Windows ARM64 builds passed.

**W6 writes during host socket shutdown**

- Pending, reassembly and established TCP writes share bridge write
  admission. Shutdown rejects new writes and expires the deadlines of
  attached sockets before publishing admission closure. A writer paused after
  arming its deadline cannot rearm it during shutdown. The socket sweep then
  closes host I/O without taking flow locks.
- Two async dial regressions hold the socket sweep after admission closes and
  confirm the host socket is still open. They resume the writer either before
  write admission or after arming its deadline. Both require host EOF with
  zero payload before the sweep resumes, then verify flow and reservation
  cleanup. With both protections disabled in a temporary overlay, each case
  delivered the buffered payload in all three runs.
- Both cases passed 30 focused Windows runs and ten unprivileged Linux amd64
  VM runs. Native Windows stdout cancellation, Linux helper lifecycle and
  pipe tests, and standalone SIGTERM passed. The full Windows integration
  suite, Windows and Linux integration vet, the shared fixture verifier,
  and Linux, macOS and Windows ARM64 builds also passed.

W6 is complete. The protocol session and process lifecycle were approved after
review of the host-write shutdown fix in `24d2997`. W7 follows this checkpoint.

### W7 — Publish versioned binaries and acceptance evidence

- [x] Add binary releases alongside the existing container workflows.
- [x] Add a publication gate for archives, checksums and metadata recording source revision, protocol
  compatibility and supported capabilities.
- [x] Begin Windows/macOS cross-compilation checks during Linux development.
- [x] Keep platform collectors and OS-specific support in dedicated files/packages.
- [x] Distinguish buildable targets from natively validated, supported targets.
- [x] Retain existing networking validation gates and add encrypted tests for
  destination mapping, live peer changes and helper lifecycle.
- [x] Validate Linux x64 first and Linux ARM64 before completing the Linux release.
- [ ] Add native acceptance for every OS/architecture advertised in the final release.

| Stage | Build coverage | Native acceptance |
| --- | --- | --- |
| First integration | Linux x64 plus early Windows/macOS compile checks | Linux x64 |
| Linux release | Linux x64/ARM64 | Both Linux architectures |
| Cross-platform release | Agreed Linux, Windows and macOS matrix | Every advertised target |

**Complete when:** downstream projects can download pinned artifacts and operate
the helper without importing Go source or building locally.

**W7 review checkpoint**

The approved W6 checkpoint was pushed before W7 work began. W7 uses the
existing reviewed-tag release workflow and adds Linux amd64 and arm64 helper
archives as separate assets. The helper matrix builds each binary once, runs
pipe and encrypted acceptance against those bytes, verifies the archives and
merges their checksums into the same release manifest. Windows and macOS
helper builds remain compile coverage at this stage.

Local checks passed for the Windows integration suite and vet, all 100
shared protocol cases, ten release packaging and publication-control tests,
Windows and macOS amd64/arm64 cross-builds, and both Linux archive formats
using actual linked helper binaries. The Linux amd64 VM passed the versioned
helper pipe tests, encrypted mapping with live peer addition and removal,
standalone SIGTERM, and the runtime and socket regression suites. The first
versioned run exposed a test expectation mismatch for injected subprocesses.
The corrected suite distinguishes the built helper's version from the test
binary's version. It passed on rerun.

**W7 review fixes**

- Native acceptance records the exact executable SHA-256, clean Go VCS
  revision, platform, and version, protocol and capabilities observed over
  `hello`. Packaging and publication compare archive contents against that
  record. A correctly checksummed substitute is rejected by the regression.
- Release inputs have stable names scoped to one workflow run. The rerun
  regression models a replaced ARM64 result alongside successful artifacts
  retained from a previous attempt. Both helper and standalone release
  inputs use these names.
- The draft inventory is checked before resuming and again after upload.
  Unexpected, duplicate or missing assets prevent publication. Local CLI
  stubs exercise stale and incomplete inventories as well as upload failures.
- Encrypted acceptance now observes the built helper deny a direct attempt
  to the unmapped host endpoint. It also forwards a fresh WireGuard
  initiation through the same UDP probe before and after revocation and
  requires a response only while the key is authorized.
- All 13 local release-control tests and 100 shared protocol cases passed.
  Windows integration tests and vet passed. The clean, versioned Linux
  amd64 helper passed encrypted acceptance, lifecycle and pipe checks in
  the unprivileged VM, alongside standalone SIGTERM and runtime and socket
  checks. Linux integration vet, release shell syntax, and the Linux ARM64
  helper and acceptance-test cross-build passed. The AMD64 archive packaged
  successfully against the VM's evidence, and a separate unversioned build
  was rejected against the same record.

**W7 release verification follow-up**

- Each standalone checksum sidecar must match the bytes and exact filename
  of its archive. The final manifest hashes the five release archives by
  explicit name. The regression rejects a sidecar that names another archive
  and verifies the five manifest entries.
- Publication checks the paginated draft inventory against the files to be
  uploaded. After upload it also requires matching GitHub asset state, size
  and SHA-256 for each file, including `SHA256SUMS`. It resolves the remote
  tag before touching the draft and again before publishing. The tests cover
  same-name invalid assets, lightweight and annotated tags, and tags moved
  or deleted both before and after upload.
- Native encrypted acceptance sends a SYN to an unmapped port on the mapped
  guest IP and observes the denial before probing direct host access. It
  checks both denials, authorized forwarding, and the fresh revoked-key
  handshake against the versioned helper. The Linux amd64 VM passed and the
  resulting binary packaged against its native acceptance record.
- All 17 release-control tests and 100 protocol fixture cases passed.
  Windows integration and vet, the Linux amd64 helper, runtime, socket and
  standalone SIGTERM checks, Linux integration vet, Bash syntax, and the
  Linux ARM64 helper and acceptance-test cross-build passed. Draft asset
  verification used stubs, and tag peeling was also checked with local Git.

**W7 draft identity**

- Final publication targets the numeric draft ID whose uploaded assets were
  verified. The publish request preserves the tag, prerelease flag, release
  notes and latest-release designation. Both remote tag checks still run.
- The stubbed CLI replaces the verified draft after its asset check. The
  previous workflow published the replacement by tag. The fixed workflow
  tries only the verified ID and stops when that ID is gone.
- All 18 local release-control tests and 100 shared protocol cases passed.
  The publication shell passed Bash syntax validation. The publication
  tests used a stubbed CLI.

**W7 upload and asset replacement**

- Uploads target the checked draft's numeric release ID. Replacement deletes
  only asset IDs from that draft's checked inventory. Final asset verification
  and publication use the same release ID.
- Stubbed regressions replace the draft immediately before asset deletion on
  resume and immediately before the first upload on a fresh draft. Each run
  stops after its original target disappears and leaves the replacement draft
  and its assets untouched.
- All 19 local release-control tests, 100 shared protocol cases, publication
  Bash syntax, and `git diff --check` passed. The release endpoints were
  stubbed.

**W7 draft creation**

- A fresh release uses the numeric ID returned by the draft creation API.
  A resumed release uses the ID from the initial tag lookup. Both paths use
  that ID for inventory checks, uploads, and publication. Remote tag checks
  still run before handling the draft and before publication.
- The stubbed regression swaps the draft immediately after creation. The
  workflow stops when inventory for the original ID is unavailable, before
  deleting or uploading any assets or attempting publication. Restoring the
  second tag lookup in memory sent uploads and publication to the replacement.
- All 20 local release-control tests, 100 shared protocol cases, publication
  Bash syntax, and `git diff --check` passed with stubbed release endpoints.

**W7 code approval**

- [x] W7 code approved at `91b785d`, including the draft creation regression.
- [x] Run the branch acceptance workflow on the native Linux ARM64 runner
  and record the job and evidence before release review.
- The first [branch acceptance run](https://github.com/irctrakz/wgslirp/actions/runs/43950321517)
  passed the shared CI and native pipe tests. The encrypted test timed out on
  the authorized handshake probe on both Linux runners. The probe reused the
  forwarding peer's key soon enough to hit WireGuard's flood and replay
  safeguards. The test now spaces both probes beyond that window. The
  release helper and its assertions are unchanged.
- The [native retry](https://github.com/irctrakz/wgslirp/actions/runs/43951601929)
  passed on commit `3c5537e`. The
  [ARM64 job](https://github.com/irctrakz/wgslirp/actions/runs/43951601929/job/133596353619)
  on `ubuntu-24.04-arm` and the
  [amd64 job](https://github.com/irctrakz/wgslirp/actions/runs/43951601929/job/133596353728)
  passed helper pipe tests, encrypted mapping and denial, live peer revocation,
  and packaging against native acceptance evidence. Each uploaded a helper
  archive, checksum and acceptance record. The binary publication job skipped.
- Downloaded both archive and acceptance artifacts from that run and verified
  their ELF architectures, archive checksums, source revision, and binary
  hashes against the native records.

  | Architecture | Archive artifact ID | Acceptance artifact ID | Helper binary SHA-256 |
  | --- | --- | --- | --- |
  | Linux amd64 | `14267333033` | `14267273119` | `5ca274e3d95522866a5933a3ae15e4036188ce866ef1995a48181456f6501bc1` |
  | Linux ARM64 | `14267118098` | `14267333026` | `8a7f4ba5f202738b6a7ef5d0e0d541a4eb4025e31a105b93f6aa19515b1a0ef4` |

- Local checks passed for both Linux acceptance-test cross-builds, all 20
  release-control tests, all 100 shared protocol cases, and `git diff --check`.

Final cross-platform helper acceptance remains open.

**Independent release gates**

- Standalone `v…` tags retain the image, workload, and native Windows and
  Linux gates. Helper `helper-v…` tags use the native Linux amd64 and ARM64
  helper jobs and their evidence. Each tag publishes its own manifest and
  GitHub Release. Both tag paths require source on `master` and use the same
  checked-draft publisher.
- Full CI still checks the shared runtime and both executables for review.
  Standalone tagged CI scopes its Go checks to the standalone executable and
  shared packages. Helper branch pushes run native acceptance and retain the
  resulting CI artifacts.
- Local verification passed all 23 release controls and 100 protocol cases,
  the standalone-scoped Go build, vet and unit tests, Bash syntax and Actions
  lint. Temporary shallow Git clones verified that both tag namespaces accept
  reviewed source on `master` and reject commits outside it.
- The standalone Windows gate now vets and tests standalone and shared Go
  packages. The native Windows helper tests run independently on helper
  workflow branch pushes. Helper publication requires both the helper-scoped
  shared runtime suite and the native Linux evidence matrix.
- Regression tests execute the Windows and helper Go test steps with stubbed
  commands to check their actual package arguments. All 26 release controls,
  100 protocol cases, Actions lint, native Windows standalone acceptance and
  native Windows helper tests passed locally. The parser rename to
  `parseBoundedUint` preserves its behavior.

**PR #14 post-merge verification**

- [x] [PR #14](https://github.com/irctrakz/wgslirp/pull/14) merged into
  `master` as `969a3c8621725e8a639f4236b873b0dd15859269`. The merge tree
  matches the approved integration commit `ba2b385`.
- [x] [Go Tests](https://github.com/irctrakz/wgslirp/actions/runs/43977451263)
  passed on the merge commit.
- [x] The [helper workflow](https://github.com/irctrakz/wgslirp/actions/runs/43977451221)
  passed the scoped runtime suite, native Linux amd64 and ARM64 acceptance,
  and Windows helper tests. Both Linux archives verified against their
  checksums, native evidence, and the merge commit.
- [x] The [standalone workflow](https://github.com/irctrakz/wgslirp/actions/runs/43977451375)
  passed Windows binary acceptance, native Linux amd64 and ARM64 image
  tests, and all ordinary and race-enabled encrypted workloads. This
  includes all six unpaced-fragment repetitions.
- The regular master workflow promoted the tested dual-architecture image.
  The merge commit's image tag and the moving `latest` tag both resolve to
  `sha256:ceeb4bbc8968403b3a18cce1da7a10075d62354b5591eded0d8bfae2d0a4bcd7`.
- [x] Approve version tagging and publication. Both GitHub Release jobs were
  skipped on the master push. Jellyfin plugin work remains pending review.

**Versioned releases**

- [x] Approved `v1.1.0` and `helper-v0.1.0` resolve to
  `969a3c8621725e8a639f4236b873b0dd15859269`.
- [x] [Helper v0.1.0](https://github.com/irctrakz/wgslirp/releases/tag/helper-v0.1.0)
  published after the [tagged helper workflow](https://github.com/irctrakz/wgslirp/actions/runs/43984886582)
  passed the shared runtime suite and native Linux amd64 and ARM64 acceptance.
  Both public archives and `SHA256SUMS` verified against GitHub's asset
  digests and the workflow artifacts. Both executables record the clean Go
  revision `969a3c8` and match their native acceptance records.

  | Helper archive | SHA-256 |
  | --- | --- |
  | Linux amd64 | `8f095ce7a7e5f10b5999f9b4e9bdc3e7a3d3ce83ecda6542d056721e539c76e2` |
  | Linux ARM64 | `55a311cbd98637ab50afbe12bf1b22475702f211e9d0bcc70a8485f661576031` |

- [x] [Standalone v1.1.0](https://github.com/irctrakz/wgslirp/releases/tag/v1.1.0)
  published after the [tagged standalone workflow](https://github.com/irctrakz/wgslirp/actions/runs/43984886567)
  passed Windows amd64 binary acceptance, both native Linux image tests, and
  all encrypted workloads. All three public archives and `SHA256SUMS`
  verified against GitHub's asset digests and the tested workflow artifacts.
  The Linux archives record the released dual-architecture container
  digest `sha256:7691131e09dcfa1fec6646c37dac6b88ead7674a635db11e58f2149183b57c60`.

  | Standalone archive | SHA-256 |
  | --- | --- |
  | Linux amd64 | `a83a8bc2ec47d84b52bdba2388978025998eae4db266da95c6110340a31d4fcb` |
  | Linux ARM64 | `aebcdfa52c179ec9bcc942b677e8f6c61430013af536048e4967fa8680a89166` |
  | Windows amd64 | `a4b7f495b568dcde4d08cb6a204b02dd9932a0a6edef95d82425724413bcf5ff` |

- [x] Review and approve the published release evidence. W7 is complete for
  the published standalone and Linux helper targets.

**W7 security review**

- A pattern scan of the tracked checkout and 1,534 blobs reachable from local
  Git refs found no live credential in the integration branch. Current
  WireGuard-sized literals appear in tests and protocol fixtures. The other
  base64 matches are Go dependency checksums. The credential-looking URL is
  part of the standalone log redaction regression.
- The local `backup/pre-squash` history retains two example WireGuard private
  key values, a packet capture, and obsolete binaries. These are outside the
  histories reachable from the integration branch and `origin/master`. The
  review could not establish whether the example keys were ever used outside
  the examples.
- The helper status path reads WireGuard configuration internally, derives
  the server public key, and emits a typed status response. Configuration
  failures use protocol error codes. Live CI credentials come from GitHub
  Actions secrets.

**Maintainability review**

- The helper and standalone entry points share the application runtime.
  The platform pipe adapters and the protocol controller have distinct
  responsibilities. The release tests reuse the helper process harness and the
  packet encoder.
- The session, socket and peer lifecycle each own a different shutdown
  boundary. Keep the existing race regressions when changing lock or
  cancellation ordering. A future cleanup can reduce test hook surface after
  equivalent deterministic coverage is available.
- The v1 schema and Go decoder both express parts of the wire contract.
  The fixtures and executable handshake assertions check drift, including the
  capability list used in release metadata.
- Two follow-ups identified in the W7 review are to move the publication shell
  step to a script that CI and the stubbed tests can invoke directly, and to
  share the restricted peer limit across Go parsing, validation, live updates
  and status. The protocol schema remains covered by the compatibility
  fixtures. No refactoring was done during this review.

## Repository 2: Jellyfin plugin

### J1 — Create the plugin skeleton and protocol client

Dependency: W1. This work can proceed while the Go runtime work is underway.

- [x] Select one initial Jellyfin server version and pin compatible framework and
  package versions.
- [x] Separate the protocol client from the Jellyfin entry point and keep the
  boundary ready for the J2 supervisor.
- [x] Implement the shared protocol fixtures in C#, including request correlation,
  bounded reads, cancellation and compatibility failures.
- [x] Reject incompatible helpers before sending secrets or starting forwarding.

**Complete when:** the C# client passes shared fixtures independently of a running
Jellyfin instance and enforces the agreed compatibility boundary.

**J1 review checkpoint**

- The separate local `jellyfin-plugin-wgslirp` repo contains the skeleton and
  stream-based client at `ed9a9d3`. It targets Jellyfin 12.4 and .NET 10 with
  locked package versions. The v1 schema and fixtures match upstream
  `969a3c8` byte for byte.
- Locked restore, Release build, and Actions lint passed. The C# checks
  passed 24 frame fixtures, 22 schema cases, 54 transcript checks and 11
  client replays. Failure checks covered compatibility, correlation, partial
  EOF, cancellation, stalled writes, and reconciliation deadlines.
- An unprivileged Linux amd64 VM ran the same suite against the
  checksum-verified `helper-v0.1.0` executable. The client negotiated,
  validated configuration, started on an ephemeral port, retrieved running
  status, and stopped the helper with exit code zero.

**J1 review fixes**

- Plugin commit `dcc9918` on local branch `codex/j1-review-fixes` completes
  peer reconciliation before admitting another request and seals the session
  when a successful mutation disagrees with the peer snapshot. It also
  verifies fixed and default startup ports and preserves the startup port
  and server public key across running status replies.
- Requests use bounded UTF-8 JSON input so oversized parameters are rejected
  before parsing or encoding. Read and write deadlines also cover streams
  that block synchronously before returning their task.
- Locked restore, Release build and five repeated C# runs passed. The suite
  covered all four regressions, 24 frame fixtures, 22 schema cases, 54
  transcript checks and 11 client replays. The same suite passed in an
  unprivileged Linux amd64 VM. The checksum-verified `helper-v0.1.0` binary
  passed negotiation, validation, startup, status and clean shutdown.

**J1 follow-up fixes**

- On `codex/j1-review-fixes`, a stdout read timeout fault seals the session
  with `pipe_failure` without writing a reconciliation request. A genuine peer
  response deadline still queues status behind the original mutation.
- A successful peer mutation must report exactly `expected_revision + 1` on
  both the direct reply and reconciliation paths. A stale success seals the
  session, including when the queued status agrees with the stale revision
  and shows the intended peer state.
- Locked restore and Release build passed with zero warnings and errors. Five
  C# suite runs passed, including the stdout fault regression, both stale
  success regressions, 24 frame fixtures, 22 schema cases, 54 transcript
  checks and 11 client replays. The updated suite also passed in an
  unprivileged Linux amd64 VM. The checksum-verified published helper
  `helper-v0.1.0` passed `hello`, `validate`, `start`, `status` and `stop`.
  The smoke runner reported `WGSLIRP_J1_EXIT=0`.
- Reconciliation rejects duplicate public keys and duplicate IPv4 addresses
  across the full applied-peer snapshot. Separate regressions exercise each
  conflict among peers unrelated to the mutation and verify that queued
  requests cannot write after reconciliation fails. The duplicate-key case
  reproduced the bug before the fix.
- After the snapshot fix, locked restore, Release build, five C# suite runs
  and `git diff --check` passed. The updated suite and published helper smoke
  also passed in the unprivileged Linux amd64 VM. The checksum-verified
  helper v0.1.0 completed `hello`, `validate`, `start`, `status` and `stop`
  with `WGSLIRP_J1_EXIT=0`.
- [x] Review J1 before starting J2. Approved after the snapshot uniqueness fix.
  Plugin commit `7d106c0` was pushed to `codex/j1-review-fixes`; plan commit
  `541e080` was pushed to `codex/jellyfin-integration`. Both remote branch
  heads were verified against the local commits.

### J2 — Implement helper discovery and supervision

Dependency: W6 for real integration.

- [x] Select the binary by operating system and process architecture.
- [x] Launch directly, without a shell, using redirected stdin/stdout/stderr.
- [x] Handle readiness, clean shutdown, process reaping, bounded restart backoff
  and duplicate-start prevention.
- [x] Keep Jellyfin operational when the helper fails and expose a useful plugin error.
- [x] Put executable permissions, forced termination and process ownership behind
  small platform adapters; avoid Unix-signal dependencies in shared lifecycle code.
- [x] Manage owned processes by retained handles, never executable-name searches.
- [x] Provide an internal helper-path override for development; use pinned bundled
  binaries in packaged installations.
- [x] Verify start/stop/crash/restart, Jellyfin shutdown and failed-launch behavior.

**Complete when:** the wrapper reliably owns one helper without duplicate or
orphaned processes in the tested lifecycle scenarios.

**J2 review checkpoint**

- The new `Wgslirp.Runtime` library on the plugin review branch owns the
  process lifecycle independently of the protocol client and Jellyfin entry
  point. Discovery uses the process architecture and pins the published
  v0.1.0 Linux amd64 and ARM64 executable digests. Both pins were checked
  against the checksum-verified published archives. Unsupported packaged
  platforms and missing or altered executables produce safe error codes.
- The supervisor negotiates compatibility before sending configuration,
  validates the transient configuration, and waits for startup acknowledgement.
  Concurrent starts share one worker. Automatic restarts are limited to three,
  with exponential delays from one second capped at thirty seconds. Cleanup
  precedes replacement. Graceful shutdown has a twenty-second deadline,
  followed by forced termination and a five-second reap deadline. A failed
  termination retains the owned process handle and prevents another launch
  until cleanup succeeds. Stderr is consumed with a fixed-size buffer and
  its raw contents are discarded.
- Jellyfin registration provides one supervisor and a hosted shutdown hook.
  The development helper-path override is available to trusted callers and is
  absent from plugin configuration. J3 will supply persisted desired state
  and enable startup from that configuration. Bundled binary distribution
  remains part of plugin packaging.
- Locked restore, Release build and `git diff --check` passed. Native Windows
  subprocess checks passed concurrent starts, clean stop/restart, disposal,
  canceled startup, stderr saturation, forced shutdown, crash recovery,
  finite restart attempts, incompatible helpers, failed launch, failed
  termination, duplicate-launch rejection during failed cleanup, and cleanup
  retry. All shared J1 fixtures and regressions also passed.
- The same subprocess suite passed under an unprivileged Linux amd64 VM.
  The checksum-verified published Go helper v0.1.0 passed pinned bundled
  discovery, readiness, clean stop, process reaping and restart through the
  supervisor. The existing `hello`/`validate`/`start`/`status`/`stop` smoke
  also passed. The combined runner reported `WGSLIRP_J1_EXIT=0`.
- Full Jellyfin server boot and native Linux ARM64 execution were not run in
  this checkpoint. The shutdown callback delegates to the tested supervisor
  lifecycle; plugin registration was compiled against pinned Jellyfin 12.4.

**J2 review fixes**

- Startup publishes its shared readiness task while holding the lifecycle
  gate, then releases the gate before waiting. Stop and disposal can cancel
  an in-progress resolver or handshake. A canceled starter checks its worker
  generation before cleaning up, so it cannot stop a replacement worker.
  Regressions stop and dispose during a resolver blocked on cancellation,
  and stop a child after an explicit marker confirms receipt of `hello`.
- Disposal closes admission while preserving retryable cleanup. A failed
  termination retains the process handle and cancellation source. Successful
  cleanup disposes the source and clears the completed worker. Regressions
  recover from failed disposal through both `DisposeAsync` and `StopAsync`,
  verify that the child is reaped, and keep subsequent startup rejected.
- Native launch first executes the existing binary. Unix permission repair
  is attempted only after an execution-permission failure and a missing
  owner execute bit. Linux acceptance launches the original root-owned
  executable as the unprivileged service user and verifies its mode is
  preserved. A separate owned copy starts without execute bits and exercises
  permission repair before pinned startup.
- Stderr draining has its own lifetime through the stop exchange and process
  cleanup. A child writes one MiB of stderr before acknowledging `stop`;
  the regression verifies graceful exit, reaping and zero forced kills.
- Locked restore, Release build with zero warnings/errors, native Windows
  subprocess and shared protocol checks, and `git diff --check` passed.
  The updated suite also passed in the unprivileged Linux amd64 VM. The
  checksum-verified helper v0.1.0 passed direct execution, pinned bundled
  discovery, readiness, stop, reaping and restart. The existing protocol
  smoke passed `hello`, `validate`, `start`, `status` and `stop`. The combined
  runner reported `WGSLIRP_J1_EXIT=0` in `j2-four-fixes-linux.log`.
- Repeated starts share initial readiness while the first attempt is pending.
  After that attempt finishes, they report the worker's current runtime
  state. Calls during automatic recovery return false until the helper is
  running, and a successful retry supersedes an initial launch failure.
  The crash regression holds the replacement resolver after cleanup and
  before launch, verifies false readiness and zero duplicate launches, then
  releases the retry and verifies true readiness. A second regression fails
  exactly one launch and verifies true readiness after automatic recovery.
  The new crash regression reproduced the stale-success bug before the fix.
- After the readiness fix, locked restore, Release build with zero warnings
  or errors, native Windows subprocess and shared protocol checks, and
  `git diff --check` passed. Both recovery regressions and the rest of the
  suite also passed in the unprivileged Linux amd64 VM. The checksum-verified
  helper v0.1.0 passed direct and pinned bundled startup, permission handling,
  clean stop, reaping and restart, plus the existing protocol smoke. The
  combined runner reported `WGSLIRP_J1_EXIT=0` in `j2-readiness-fix-linux.log`.
- [x] Review J2 before starting J3. Approved after the recovery readiness fix.
  Plugin commit `b9121a4` and plan commit `10fdab5` were pushed to their
  respective review/integration branches and verified against the remote heads.

### J3 — Implement persistent desired state and reconciliation

- [x] Persist server settings, peer records and assigned addresses in the plugin.
  Keep active networking state in Go.
- [x] Separate ordinary settings, secrets and transient status.
- [x] Use private Linux directories/files and equivalent permission handling in
  later platform adapters.
- [x] Send complete desired configuration to a fresh helper on startup.
- [x] Persist peer-mutation intent and track completion explicitly. Report
  revocation success only after helper acknowledgement.
- [x] Reconcile interrupted operations using durable desired state and reported
  runtime state; do not assume a transaction spans both processes.
- [x] Verify interruption before and after mutation boundaries cannot silently
  resurrect revoked peers or mark unapplied settings active.

**Complete when:** restart and crash recovery preserve desired access policy and
accurately distinguish pending, applied and failed changes.

**J3 review checkpoint**

- `DesiredStateStore` persists versioned server settings, peer assignments,
  permanent address reservations and idempotent operation IDs in `desired.json`.
  Immutable private-key files are separate and referenced by opaque IDs. A
  process-owned exclusive lock prevents competing writers. Generation checks
  reject stale saves. Writes flush a private temporary file before atomic
  replacement, with directory fsync on Linux. Required JSON fields include
  revocation markers; incomplete or corrupt state fails closed. Uncommitted
  temporary files are excluded from recovery, which reads the committed state
  file and its referenced secret.
- Linux state directories use 0700 and files use 0600. The Windows adapter
  applies a protected ACL for the current user. Storage opens lazily inside
  reconciliation so storage failures become plugin status errors. The local
  Windows test runtime's missing ACL assembly was restored from Microsoft's
  SHA512-verified runtime archive before native acceptance.
- `DesiredStateController` serializes changes and commits peer intent before
  sending live helper mutations. Outcomes distinguish pending, applied,
  failed, uncertain and superseded operations. Revoked addresses remain
  reserved across process replacement. A successful response and matching
  authoritative status precede persisted completion. An interrupted mutation
  preserves the desired target and its unresolved outcome.
- Supervisor session leases exclude policy changes from concurrent startup
  snapshots. Every automatic restart fetches full configuration from current
  durable state. Reconciliation verifies the exact applied peer set and
  acknowledges interrupted intent after recovery. Transient applied status
  carries the verified helper session and generation; process replacement or
  shutdown invalidates that status. Superseded additions are not reported as
  applied when a later revocation removed them before startup.
- Jellyfin's hosted lifetime now reconciles saved policy once per second and
  stops the owned helper on shutdown. Settings, enablement and peer changes
  have internal controller entry points. Endpoint settings, provisioning and
  administrator HTTP/dashboard integration remain in their later stages.
- Locked restore, Release build with zero warnings/errors, native Windows
  checks and `git diff --check` passed. Tests cover secret separation, Windows
  ACLs, Linux file modes, exclusive ownership, stale-generation rejection,
  idempotent live changes, permanent reservations, interruption after intent
  commit, failed completion persistence, an actual child crash after removal
  before its response, recovery in a new store/controller/helper, superseded
  intents, corrupt state and missing revocation markers. Existing J1/J2
  protocol and lifecycle regressions also passed.
- The same suite passed under the unprivileged Linux amd64 VM user. The
  checksum-verified published Go helper v0.1.0 passed durable startup, live
  revocation acknowledgement and restart with the revoked peer absent. The
  existing pinned discovery, permission, lifecycle and protocol smoke tests
  also passed. `j3-persistence-linux.log` reports `WGSLIRP_J1_EXIT=0`.
- Full Jellyfin server boot and native Linux ARM64 execution were not run at
  this checkpoint. The service registration and hosted lifecycle compile
  against the pinned Jellyfin 12.4 packages.

**J3 directory durability fix**

- Initialization now synchronizes the private state directory and each
  ancestor, proceeding outward to the filesystem root, before opening the
  writer or publishing a secret or state file. Reopening an existing path
  repeats this synchronization so directories left by a failed initialization
  are not assumed durable. Input directory paths are normalized to avoid
  duplicate leaf entries from trailing separators.
- The internal directory-sync boundary is shared by initialization and atomic
  writes. Production uses the native Linux implementation. Tests trace the
  calls and inject failures without exposing a new public storage API.
- Regressions verify initialization syncs before ownership and publication,
  secret-directory sync before state publication, and state-directory sync
  before commit acknowledgement. Failures at the leaf, parent, outer ancestor,
  secret and state boundaries prevent successful acknowledgement. Every
  failure is retried both with the same store and after reopening it. Tests
  also exercise the real Linux error path using a non-directory descriptor
  target and retain the visible generation after a post-rename sync failure.
- Locked restore, Release build with zero warnings/errors, native Windows
  checks and `git diff --check` passed. The same regressions and all existing
  protocol, lifecycle and persistence checks passed as the unprivileged Linux
  amd64 VM user. The checksum-verified published Go helper v0.1.0 passed
  durable startup, live revocation, restart without restoring the peer and
  the existing helper smoke. `j3-directory-durability-linux.log` reports
  `WGSLIRP_J1_EXIT=0`.
- Synchronization ordering and failures are covered by regressions. A physical
  power-loss test was not performed.

**J3 anchor and fixture cleanup fixes**

- Directory initialization now stops at a declared existing durable anchor.
  Jellyfin supplies its established data directory; generic store callers
  default to the existing parent or supply an explicit anchor when creating
  nested directories. Anchor containment is validated and a missing anchor
  fails initialization. The complete owned chain is synchronized again on
  reopen, preserving recovery from partially completed initialization while
  avoiding read-open requirements above the anchor.
- A native Linux regression uses a writable private data directory beneath a
  traversal-only ancestor. Saving and reopening succeed, and an observed sync
  trace confirms that the ancestor is never opened. Additional cases reject
  out-of-anchor paths and missing anchors. Existing sync ordering and all
  same-store/reopen failure regressions now use an explicit durable anchor.
- The flood fixture now guarantees supervisor disposal on assertion failure.
  Child launch, inspection and disposal share a lock; disposed fixtures reject
  late launches. Regressions inject an assertion during startup and after
  readiness, verify that the original exception survives cleanup, await the
  supervisor's stopped state, check child reaping, and reject late admission.
- Existing protocol, shutdown, recovery and test timeout values were retained.
  The temporary pinned SDK was restored from Microsoft's SHA512-verified
  archive after missing CLI/compiler files prevented validation.
- Locked restore, Release build with zero warnings/errors, the complete native
  Windows suite and `git diff --check` passed. A rebuilt Linux image included
  the current assemblies and a clean acceptance entry point. The full suite
  passed under the unprivileged Linux amd64 user with unchanged timeout values,
  followed by the published Go helper v0.1.0 smoke tests for durable startup,
  live revocation, restart without restoring the peer, permissions and process
  lifecycle. `j3-anchor-cleanup-linux.log` reports `WGSLIRP_J3_EXIT=0`.
- [x] Review J3 before starting J4. Approved after anchored synchronization
  and guaranteed fixture cleanup passed review.
  Plugin commit `79a9f64` and plan commit `1f3f587` were committed and pushed
  before J4 work began.

### J4 — Implement endpoint settings and client provisioning

- [x] Configure public WireGuard endpoint, virtual Jellyfin endpoint and actual
  host destination as distinct values, including container deployments.
- [x] Support peer public-key import first.
- [x] Add generated client configurations with narrow service routes, MTU and
  optional keepalive. Keep WireGuard key operations in Go rather than adding a
  second cryptographic implementation in C#.
- [ ] Return generated client private keys through explicit provisioning and avoid
  retaining them by default. Define configuration re-download behavior accordingly.
  Deferred for a Go protocol extension: the pinned v1 helper supports public-key
  import and has no key-generation operation. The import-first path exports a
  template completed locally with the client's existing private key. Every
  re-download contains the placeholder again; client private keys stay local.
- [x] Verify ordinary WireGuard clients can import the configuration and reach
  Jellyfin without tunneling unrelated Internet traffic.

| Address | Meaning |
| --- | --- |
| Public WireGuard endpoint | Where the client sends encrypted UDP |
| Virtual Jellyfin endpoint | The address opened through WireGuard |
| Host destination | Where the helper actually connects |

**Complete when:** an administrator can provision a client that reaches the
intended Jellyfin service using the documented address and routing model.

**J4 import-first review checkpoint**

- `EndpointSettings` separates the advertised UDP host/port, the helper's
  listener port, the virtual Jellyfin IPv4/TCP endpoint and the host-side IPv4
  destination. The latter is interpreted in the helper's network namespace,
  including container bridge destinations. HTTP/HTTPS URLs, MTU and optional
  keepalive are configured explicitly. Validation rejects malformed hosts,
  injection characters, unspecified/multicast public addresses, invalid ports
  and noncanonical subnet settings. Existing resource limits are preserved.
- `ImportPeerAsync` allocates a /32 under the controller's durable mutation
  serialization. It excludes the subnet's network/broadcast addresses, virtual
  service address and all historical assignments. Idempotent retries preserve
  their original allocation; exhausted pools fail. Imported peers use the J3
  acknowledgement/recovery path. Existing state without provisioning metadata
  remains supported by the generic J3 configuration entry point.
- `GetClientConfigurationAsync` requires applied current policy and verifies
  the helper's authoritative peer snapshot before rendering the active server
  public key. The template has one virtual-service /32 route, assigned client
  /32, MTU, optional keepalive and bracketed public IPv6 literals. Revoked peers
  cannot export a configuration. The private-key placeholder is completed
  locally by the client. This implementation follows the v1 public-key-import
  baseline; generated-key provisioning remains unchecked above.
- Windows checks passed endpoint validation, distinct NAT/container mapping,
  IPv6 formatting, narrow routes, keepalive omission, pool exhaustion,
  permanent reservations, idempotent import, stored endpoint settings,
  acknowledged live import and revoked-export rejection. Locked restore and
  Release build passed with zero warnings/errors. `git diff --check` passed.
- A test-only Go client uses the pinned WireGuard Go implementation and an
  in-memory network stack. The test completes the exported template locally
  with the RFC 7748 client key, establishes an encrypted TCP connection through
  the published helper to the host listener, and verifies the echo. It checks
  the exact virtual /32 route and rejects an unrelated Internet connection.
  No WireGuard cryptographic implementation was added to C#.
- Initial emulated Linux runs stopped in existing C# fake-helper startup and
  recovery fixtures. The runner now dispatches fake-helper mode through a
  small entry point before invoking the full acceptance runner. All existing
  checks and their timeout values were retained. Final Windows acceptance and
  the complete unprivileged Linux amd64 suite passed. The final TCG VM used
  four virtual CPUs and 2 GiB memory. `j4-provisioning-linux-final.log` reports
  `WGSLIRP_J4_EXIT=0`, including the new encrypted-template test and all existing
  J1–J3 and published-helper smoke checks.
- Linux CI now builds the pinned test-only Go client and requires the encrypted
  provisioning acceptance alongside helper smoke. The temporary Go toolchain
  was restored from the SHA256-verified official Go 1.23.12 archive after
  missing standard-library files prevented the initial test-client build.
- Full Jellyfin boot, native desktop WireGuard GUI import, and native ARM64
  execution were not run at this checkpoint. Encrypted acceptance used the
  standard Go WireGuard device and the mapped TCP echo fixture.
**J4 review fixes and validation (2026-11-28)**

- [x] Reject virtual service addresses that conflict with any active or revoked
  client assignment. Validation runs under the controller mutation lock before
  stopping the helper or saving settings. Regressions exercise active and revoked
  reservations and verify unchanged policy bytes, generation, secret identity,
  helper session, launch count, applied state and active client template.
- [x] Require a fixed nonzero listener port for provisioning. Public and listener
  ports may still differ for NAT. Regressions reject zero both during endpoint
  construction and during reconfiguration of an applied policy, preserving the
  saved policy and running session. Generic J3 settings without provisioning
  metadata retain their existing compatibility behavior.
- [x] Await the fixture's startup task before asserting completed cleanup.
  Deterministic regressions hold startup completion beyond disposal, both during
  handshake and after readiness, then release and await it before verifying the
  stopped supervisor and reaped children. The original injected assertion remains
  preserved. Existing timeout values were not changed; the awaited completion
  uses the existing five-second fixture bound.
- [x] Windows locked restore and Release build passed with zero warnings/errors.
  The complete Windows acceptance suite passed three consecutive runs after the
  fixes, including all four immediate/delayed startup-cleanup cases and the new
  endpoint regressions. Repeat logs are `j4-review-fixes-windows-1.log` and
  `j4-review-fixes-windows-2.log` in the local acceptance workspace.
- [x] Linux amd64 acceptance passed using the rebuilt image containing the fixed
  assemblies, with the existing four-vCPU/2-GiB TCG VM configuration. This included
  all protocol/lifecycle/durable-state/provisioning regressions, pinned helper
  discovery and restart, durable revocation, encrypted mapped TCP from the client
  template, narrow routes, and helper hello/validate/start/status/stop.
  `j4-review-fixes-linux.log` reports `WGSLIRP_J4_EXIT=0`.
- [x] `git diff --check` passed in both repositories. J4 remains uncommitted for
  another review; J5 has not started. The import-first scope and unverified full
  Jellyfin boot, desktop GUI import and ARM64 acceptance remain as documented above.
- [x] Review J4 before starting J5. Approved 2026-12-05 after reservation,
  listener-port and deterministic cleanup fixes passed review. J4's import-first
  scope is complete; generated-key provisioning remains explicitly deferred to a
  Go protocol extension. Plugin commit `eec938a` and plan commit `4b52251` were
  pushed and verified remotely before J5 began.

### J5 — Add the dashboard and administrator API

- [x] Add enable/disable, endpoint settings, peers, provisioning, revocation,
  connection status and diagnostics.
- [x] Enforce administrator authorization in server endpoints, not only the UI.
- [x] Omit secrets from normal configuration responses.
- [x] Distinguish saved settings from applied settings.
- [x] Explain interruptions for restart-required changes and apply them through
  an explicit operation.
- [x] Present actionable errors for occupied ports, unsupported architectures,
  incompatible helpers, permissions and unreachable targets.
- [x] Verify non-administrators cannot manage peers or retrieve provisioning
  material and that pending/failed operations are accurately displayed.

**Complete when:** administrators can operate the plugin without inspecting raw
protocol messages, and the UI accurately represents applied state.

**J5 implementation review checkpoint (2026-12-05)**

- The embedded Jellyfin configuration page provides endpoint editing, explicit
  apply and enable/disable, public-key import, template export/download,
  revocation, operation outcomes, observed activity, reconciliation retry and
  bounded TCP target diagnostics. Form edits remain local until Apply. Both the
  UI and server require interruption acknowledgement for Apply/enable/disable.
  The first apply imports a server private key; a blank key on later applies
  retains its identity. Generated client keys remain outside the pinned helper's
  import-first scope.
- All eight `/Wgslirp` routes use the pinned Jellyfin
  `MediaBrowser.Common.Api.Policies.RequiresElevation` policy. Requests are
  limited to 16 KiB; successful administrator responses are marked no-store.
  Status projects only endpoint settings, public assignments, sanitized operation
  results and observed telemetry. Private keys and secret-file identifiers are
  omitted. Errors use fixed guidance rather than exception messages, filesystem
  paths or raw helper output. The dashboard uses text nodes, keeps keys out of
  browser storage, clears its key field after submission/page exit, and clears
  exported templates when policy or server identity changes.
- `GetSnapshotAsync` serializes status with durable mutations and verifies the
  current helper peer snapshot/session before reporting applied state and live
  telemetry. Saved and verified applied generations are separate. Saved enabled
  policy is pending before startup reconciliation. Pending, failed, uncertain and
  superseded operation outcomes stay visible; counter strings preserve exact
  values and handshake observations do not imply continuous connectivity.
- Startup preserves the protocol's safe `address_in_use` and `permission_denied`
  reasons so the dashboard can give actionable guidance. Discovery errors cover
  unsupported platforms, missing helpers and incompatible/checksum-mismatched
  binaries. The target diagnostic connects only to the saved numeric IPv4/TCP
  destination, has a three-second deadline and sends no application payload.
  It does not claim to test external UDP publication, TLS or playback.
- Windows: locked restore and Release build passed with zero warnings/errors.
  The existing protocol/runtime/durable-state/provisioning suite passed. The new
  HTTP suite passed anonymous 401 and non-admin 403 checks on every route, with
  no state reads/side effects before authorization; secret-free success/error
  responses; required restart confirmation; saved disabled versus pending/applied
  policy; idempotent import; safe endpoint rejection; identity retention; template
  export and revoked-export denial; reachable/unreachable target diagnostics;
  pre-reconciliation startup state; and failed startup reason reporting.
  Logs: `j5-windows-protocol.log` and `j5-windows-admin.log`.
- Linux amd64: the complete unprivileged suite passed in the four-vCPU/2-GiB
  TCG VM, including existing helper smoke, encrypted template TCP/narrow-route
  acceptance, the new HTTP authorization/state suite, and HTTP apply/enable/
  import/export/revoke/status/diagnostics against published helper v0.1.0.
  `j5-admin-linux.log` reports `WGSLIRP_J5_EXIT=0`.
- The local temporary SDK was incomplete. An isolated SDK 10.0.404 and the Linux
  ASP.NET runtime 10.0.15 were restored from SHA512-verified official archives.
  Existing lifecycle/protocol timeout values were not changed. Dashboard
  JavaScript syntax and `git diff --check` passed. Windows and Linux CI now run
  the HTTP suite; Linux also requires its published-helper mode. These J5 changes
  are local and have not yet run in remote CI.
- The HTTP harness exercises real ASP.NET routing/authorization with a fixture
  elevation policy under Jellyfin's pinned policy name. An installed Jellyfin
  server supplies the real elevation handler. Full Jellyfin boot, dashboard
  browser acceptance in Jellyfin, ARM64 execution and actual media playback were
  not run at this checkpoint; they remain integration acceptance work.
**J5 dashboard review fixes and validation (2026-12-05)**

- [x] Support import and revocation on LAN HTTP origins. Use native randomUUID
  when available and a getRandomValues-based v4 UUID fallback otherwise. These
  are mutation operation IDs; WireGuard key operations remain in Go. Regressions
  verify valid/distinct IDs for both actions and stable IDs across lost replies.
- [x] Parse failed Fetch Response bodies asynchronously. Display the API's
  structured code/message guidance using text content; empty, malformed,
  unexpected and network failures keep the safe generic fallback. Legacy
  responseText failures remain supported. Regressions verify both parsing paths
  and that markup in a message remains literal text.
- [x] Invalidate outstanding UI work on page exit. Requests and error parsing
  check the current view before updating it; stale action cleanup cannot unlock
  a newer operation. Returning starts a fresh status read even while an old
  request is pending. Server mutations may complete durably off-page; stale
  completions cannot trigger follow-up refreshes or restore cleared templates,
  service URLs, messages or download controls. The server-key field is still
  cleared on page exit.
- [x] Add nine executable dashboard regressions under
  `tests/Wgslirp.Dashboard.Checks/dashboard.test.cjs`. They run the actual HTML
  script with a small DOM/API boundary and deferred promises, including late
  exports, status reads, mutations and error parsing across navigation. No
  elapsed-time sleeps are used. All nine pass on Windows and Linux. A negative
  run against the preserved pre-fix script failed all three targeted regressions,
  confirming they catch the original findings (`j5-dashboard-old-negative.log`).
- [x] Windows locked restore, Release build, protocol/runtime acceptance, J5 HTTP
  acceptance and dashboard tests passed with zero build warnings/errors.
  Logs: `j5-fixes-windows-protocol.log`, `j5-fixes-windows-admin.log`, and
  `j5-fixes-windows-dashboard.log` in the local acceptance workspace.
- [x] Linux amd64 acceptance passed unprivileged in the existing four-vCPU/2-GiB
  TCG VM. This included all nine dashboard tests, the full existing .NET suite,
  helper hello/validate/start/status/stop smoke, encrypted template TCP and narrow
  routes, J5 HTTP authorization/state checks, and HTTP operations against the
  published helper. `j5-dashboard-fixes-linux-final.log` reports
  `WGSLIRP_J5_FIXES_EXIT=0`. The tested plugin assembly, dashboard source and
  regression script match the current files; the helper matches its pinned
  released binary digest.
- The first Linux run stopped before tests because the official glibc Node
  executable could not launch in the musl VM. The successful run used Node
  v22.23.5 from the Node project's musl builds, verified against its SHA256
  manifest. This is test tooling only. Both CI platforms now run the dashboard
  suite using Node 22. Existing protocol/lifecycle timeouts and the ten-second
  dashboard polling interval remain unchanged. `git diff --check` passed in both
  repositories. Remote CI and full dashboard browser acceptance in Jellyfin have
  not run for these uncommitted fixes.
**J5 real Jellyfin browser acceptance (2026-12-05)**

- [x] Boot the unchanged plugin in real Jellyfin Server/Web 12.4.0 on Linux
  amd64-musl, using a disposable VM, data directory and administrator/reader
  accounts. The server archive came from the official Jellyfin repository;
  its SHA256 is
  `3f072c923cf831246edf9336ecd8daee0b425575246e1b2e9d0ac5deb21f2726`.
  Runtime prerequisites included Alpine fontconfig/fonts and FFmpeg 8.1.4.
  The server and its standard checks were unchanged. The RAM-backed fixture
  needed an 8-GiB VM to provide Jellyfin's required filesystem headroom; this
  is fixture sizing, not a measured plugin memory requirement.
- [x] Verify real plugin discovery and configuration-page registration, and
  navigate through Jellyfin's administrator dashboard to the wgslirp page.
  This used a manual development installation, not a J6 release package.
- [x] Verify every plugin API route against Jellyfin's real authentication and
  elevation handler: all eight returned 401 anonymously and 403 to the reader.
  Ordinary administrator status omitted the fixture private key and secret-file
  identifiers. The reader browser could not open the administrator page.
- [x] Exercise the dashboard over a LAN-style HTTP hostname resolving only to
  loopback. Confirmation errors displayed the structured API guidance. Applying
  settings showed saved-but-disabled generation 1; enabling showed verified
  applied generation 2 and the running helper. The target diagnostic reached the
  actual Jellyfin TCP listener. Client import assigned `10.77.0.2`, and generation
  4 reported applied. Export displayed the local-key placeholder, current server
  public key and only `10.77.0.1/32` as AllowedIPs. A conflicting service-address
  apply was rejected while applied generation 4 remained intact.
- [x] Verify real page exit/return clears a deliberately populated server-key
  field and the exported template, disables Download, and reloads current state.
  Revocation then retained the reserved address, removed export controls and
  showed its applied intent at generation 6. Disabling ended at generation 7,
  policy disabled and helper stopped. The rendered page was inspected visually.
- [x] Fix the browser-discovered Jellyfin component integration gap before
  claiming a clean acceptance pass. The HTTPS `is="emby-checkbox"` input has
  raw label text instead of the child `<span>` expected by Jellyfin 12.4.
  Its attachedCallback calls `querySelector("span").classList` and throws
  `TypeError: Cannot read properties of null (reading 'classList')`. This was
  reproduced on a fresh page load; the matching served bundle identifies the
  failing call at offset 197642. The exception interrupts subsequent custom
  element upgrades, leaving later inputs/buttons with native, inconsistent
  styling. The small DOM regression harness does not load Jellyfin's real
  components, so it cannot catch this integration failure. No product code was
  changed during this verification run.
- [ ] Confirm an actual downloaded template file. The correct template was
  displayed and the Download button activated, but the in-app browser's download
  event did not complete verification. Treat this as unverified, not as a
  demonstrated product defect or a passing download check.
- Evidence is recorded in the local `wgslirp-j5-browser` acceptance workspace:
  `acceptance-inputs.json`, `real-server-api-results.json`,
  `browser-acceptance-results.json` and `jellyfin-browser-final-vm.log`.
  The isolated server/VM were stopped and disposable credentials removed. Normal
  Jellyfin services/data were untouched. Media playback, ARM64 and other browser
  engines remain outside this browser run. J6 has not started.

**J5 checkbox fix, presentation and repeat acceptance (2026-12-05)**

- [x] Supply the child text span required by both native Jellyfin checkbox
  components. Add a regression for the external markup contract; removing the
  HTTPS span in a temporary negative-control copy makes that test fail.
- [x] Refine the dashboard with scoped styling, consistent native controls,
  grouped endpoint fields, clear saved/applied/helper summaries, responsive
  client rows, empty states, restrained destructive actions and expandable
  technical details. Preserve form edits and action feedback during background
  polling. Keep the existing ten-second polling interval and all test timeouts.
- [x] Keep the downloaded template's Blob URL valid until replacement or page
  exit, attach its temporary download anchor to the document, and release both
  correctly. Regressions verify the exact bytes, filename, repeat downloads,
  replacement/exit cleanup and quiet polling. Dashboard checks now pass 12/12.
- [x] Windows: locked restore, Release build (zero warnings/errors), protocol,
  runtime and administrator checks, plus all 12 dashboard checks passed.
- [x] Linux: all 12 dashboard checks, protocol/runtime/durability/provisioning,
  administrator checks and published-helper smoke/HTTP/encrypted-template
  acceptance passed; `WGSLIRP_J5_UI_EXIT=0`. Existing bounds were unchanged.
- [x] Boot the new build in a fresh real Jellyfin 12.4.0 Linux fixture. All eight
  routes again returned anonymous 401 and reader 403. On the LAN-style HTTP
  browser origin, both checkboxes toggled, confirmation guidance displayed,
  settings applied, helper started, client import/export succeeded, the saved
  TCP probe reached Jellyfin, revocation applied and disable stopped the helper.
  Page exit/return cleared the server-key field and template and disabled
  Download. No JavaScript errors were captured. Desktop (1280x900) and narrow
  (390x844) visual inspection confirmed native component styling, readable
  grouping and responsive client rows without horizontal content overflow.
- [x] Resolve the earlier actual browser download acceptance gap (see the final
  QR/download follow-up below). At this earlier checkpoint the revised button was
  clicked with the correct displayed template, but the in-app browser's download
  event timed out after ten seconds. A native Chrome fallback could not attach
  because its existing window was minimized. This is an acceptance limitation,
  not evidence of a successful download or a confirmed product defect. The
  exact-byte Blob/filename/lifetime regression passed on Windows and Linux.
- Evidence: local `wgslirp-j1-linux/j5-ui-windows-{protocol,admin,dashboard}.log`,
  `j5-ui-checkbox-negative.log`, `j5-ui-linux.log`; local `wgslirp-j5-browser/`
  `ui-auth-results.json`, `ui-browser-results.json`, `ui-acceptance-inputs.json`
  and `jellyfin-browser-ui-vm.log`. The earlier checkbox finding above records
  the original failure; this checkpoint records its verified resolution.
  The repeated fixture shut down via HTTP 204, its owned VM stopped and its
  disposable credential file was removed. `git diff --check` passed in both
  repositories. J5 remains pending review; J6 has not started.

**J5 polling, mobile layout and one-time client QR follow-up (2026-12-05)**

- [x] Prevent silent action loss during polling with a native disabled fieldset
  and visible refresh status. Restore controls on success/failure; stale replies
  cannot unlock a newer page. Both regressions passed; removing locking caused
  the negative control to fail. The existing ten-second poll interval and test
  timeouts are unchanged.
- [x] Stack paired fields and status summaries on narrow screens, and place
  HTTPS help below its checkbox. Real Jellyfin inspection and saved desktop /
  mobile screenshots passed in the polling checkpoint. Windows and Linux checks
  passed 14 dashboard tests and all .NET suites, including Linux helper smoke.
- [x] Finish cleanup left by the interrupted browser run: System/Shutdown
  returned HTTP 204, the exact owned VM stopped, and its two disposable
  credential files were removed. No normal Jellyfin installation was changed.
- [x] Add the user-requested browser-local client key generation and one-time
  private QR dialog. Only the public key goes through existing administrator
  import/export APIs. Closing or leaving clears the QR image and private byte
  buffer; the durable public peer remains available for revocation. Explain that
  closing loses the code and private configuration and it cannot be shown again.
  Bundle pinned TweetNaCl and QR libraries locally with provenance and licenses.
- [x] Initial QR regressions passed: RFC 7748 key derivation, secure-randomness
  failure, public-only API requests, close during authorization, navigation / late
  replies and failed setup. Dashboard suite now has 19 passing tests.
- [x] Verify standard ES-module loading (Jellyfin 12 has no global AMD loader),
  secure random key generation and QR rendering. Independently decode a full
  generated WireGuard configuration with ZXing 3.2.1 and compare exact bytes.
  Preserve dependency licenses and source hashes in THIRD_PARTY_NOTICES.md.
- [x] Updated Windows Release build and protocol/runtime/admin suites passed;
  dashboard suite passed 19/19. Ordinary downloads now use a native download
  link to the current Blob URL, with the same replacement/navigation cleanup.
- [x] Verify the one-time QR in real Jellyfin 12.4: the local ES module loads,
  generation authorizes a public peer, and closing/reopening or Escape discards
  the QR image. Independently decode the actual browser-generated GIF with
  ZXing and derive its X25519 public key with Node's crypto implementation:
  it matches the authorized peer. Check the address, server key, endpoint and
  narrow /32 route; the client private key is absent from the status response.
  This checks the QR payload, not scanning with a physical WireGuard client.
- [x] Verify an actual template file using supported native Chrome UI and its
  Save dialog on the fixture's loopback origin. The downloaded file is exactly
  231 bytes and matches the expected placeholder template, SHA-256
  `137075504552db64857ed271e88728caf042c1bfc82d377c1451f4a00c4b278f`.
  Chrome blocked the LAN-style HTTP alias as an insecure download; no browser
  warning was bypassed. In-app download capture still timed out at ten seconds.
  Loopback acceptance resolves the file-download evidence gap, while plain LAN
  HTTP remains subject to browser download protections.
- [x] Suspend background polling while the QR dialog is open so a poll cannot
  silently occupy its action guard. Add a regression for suspension/resumption;
  retain the ten-second interval and every existing check/lifecycle timeout.
  Final Windows Release build has zero warnings/errors; protocol/runtime and
  administrator suites pass, and the dashboard suite passes 20/20.
  A disposable negative control with the old guard fails the new regression.
- [x] Final Linux run passes the same 20 dashboard checks, full protocol/runtime
  and administrator suites, published-helper lifecycle/smoke checks, encrypted
  template forwarding and real-helper HTTP administrator acceptance.
  `WGSLIRP_J5_UI_EXIT=0`; the VM powered down. Existing timeouts are unchanged.
- [x] Revoke the disposable generated peer, receive HTTP 204 from fixture
  shutdown, stop its exact owned VM and close acceptance browsers. Remove the
  disposable credentials, private QR image/configuration test files and the
  blocked partial download. No normal Jellyfin installation was changed.
- Evidence: local `wgslirp-j1-linux/j5-qr-complete-windows-{protocol,admin,dashboard}.log`,
  `j5-qr-complete-linux.log`; `wgslirp-j5-browser/qr-acceptance-inputs.json`,
  `qr-final-automated-inputs.json`, `qr-poll-negative.log`,
  `qr-browser-results.json`, `qr-cleanup-results.json` and
  `jellyfin-qr-esm-vm.log`. The browser evidence precedes the final one-condition
  polling guard; that guard is covered by the final automated regression.
  Saved desktop/mobile page and private-key-warning screenshots are under the
  local `j5-review/` evidence directory; no private QR is included.
- [x] Review J5 before starting J6. Approved 2026-12-07 after native Chrome
  cached-page navigation, private QR cleanup, fresh status restoration and exact
  template-download acceptance. Commit and push this approved baseline before J6.

**J5 native lifecycle and download review fixes (2026-12-07)**

- [x] Share cleanup between Jellyfin page navigation and native window
  `pagehide`: discard the private QR, wipe retained key bytes, clear the server
  key field, revoke template URLs, stop polling and invalidate pending replies.
  On persisted window `pageshow`, request fresh status without restoring secrets.
  Detach the native listeners when navigating away within Jellyfin so a hidden
  plugin page cannot reactivate during another page's cache restoration.
- [x] Explicitly remove the native download anchor's href, keyboard focus and
  enabled presentation while busy, and guard its click independently of the
  disabled fieldset. Restore an existing export after a read-only action; discard
  exports before policy-changing requests, including when their replies are lost.
- [x] Add six dashboard regressions covering displayed QR cache restoration,
  pending import/configuration key wiping and late replies, listener teardown,
  cached export completion, native anchor clicks during polling success/failure,
  and pre-dispatch invalidation for apply/enable/import/revoke/reconcile.
  The harness now models anchors ignoring `disabled` and honors preventDefault.
  Five targeted regressions fail against the pre-fix accepted fixture resource.
- [x] Windows Release build passes with zero warnings/errors; all protocol,
  runtime and administrator checks pass, and dashboard checks pass 26/26.
- [x] Linux passes 26/26 dashboard checks, full protocol/runtime and administrator
  suites, pinned-helper smoke/lifecycle checks, encrypted template forwarding
  and real-helper administrator acceptance. `WGSLIRP_J5_UI_EXIT=0`; the VM
  powered down and was reaped. Windows administrator fixture directories are
  absent; the previous browser fixture's private artifacts remain removed.
  Existing test/lifecycle timeouts and the ten-second poll interval are unchanged:
  the Linux init commands, protocol/runtime/helper inputs and administrator
  check binary match the previous fixture byte for byte. Both repositories pass
  `git diff --check`.
- Evidence: local `wgslirp-j1-linux/j5-lifecycle-download-windows-*.log`,
  `j5-lifecycle-download-linux.log`, `j5-lifecycle-download-inputs.json`,
  `j5-lifecycle-download-timeouts.json`, `j5-lifecycle-download-cleanup.json`;
  local `wgslirp-j5-browser/`
  `j5-lifecycle-download-negative.log`. The new native lifecycle paths have
  deterministic event regressions; full browser cache navigation has not been
  repeated at this checkpoint. Prior real Jellyfin QR/download evidence remains
  recorded above. Changes remain uncommitted for review; J6 has not started.

**J5 real browser cache acceptance (2026-12-07)**

- [x] Resolve the preceding full-browser cache-navigation acceptance gap using
  real Jellyfin 12.4 Linux amd64-musl and native Chrome in an isolated Incognito
  window on loopback. The reviewed plugin DLL hashes are unchanged. Add only a
  fixture-local web console probe for native lifecycle events and an inert
  navigation target; neither is part of the plugin or its release artifacts.
- [x] Generate and display a private client QR, navigate to a different document,
  then use browser Back. Chrome reports native `pageshow.persisted=true`, proving
  an actual cached document restoration. The QR image and dialog are absent on
  restoration. Change the disposable helper to disabled while the browser is
  away; the restored page fetches generation 11 and shows disabled/stopped,
  demonstrating a fresh status read rather than the previous running snapshot.
- [x] Export a template, navigate away and Back, then repeat Forward/Back.
  Native cache-restoration events remain persisted; the textarea is empty and
  Download has no enabled link after restoration. Re-export from the restored
  page and save through Chrome's native Save dialog. The 231-byte file matches
  the current server template exactly, with the private-key placeholder and
  narrow route preserved. SHA-256:
  `ec1286af398ea880edafa5246fca0f8beb0dfb756080c2b90b956679caa40a1c`.
- [x] Keep existing timeouts and the ten-second poll interval unchanged. The
  in-app browser control used a cold reload (`persisted=false`) and returned to
  sign-in; it is not counted as cache acceptance. All 26 dashboard regressions
  pass again. No plugin implementation changes were needed for this acceptance.
- [x] Revoke both disposable generated QR peers, shut down Jellyfin with HTTP
  204, stop the exact owned VM, close the isolated Chrome window and remove its
  disposable credential file. No private QR image/configuration was saved in
  this run. The saved download contains only the ordinary placeholder template.
- Evidence: local `wgslirp-j5-browser/cache-review-{inputs,results,cleanup}.json`,
  `cache-native-qr-console.txt`, `cache-native-restored-state.txt`,
  `cache-native-export-before.txt`, `cache-native-template-{restored,console}.txt`,
  `cache-iab-probe.json`, `cache-restored-client.conf` and
  `jellyfin-cache-review-vm.log`. The console captures include native persisted
  restoration events with QR/dialog/template absent; fixture probe observations
  at pagehide can precede the plugin listener and are not used as cleanup proof.
  Plan changes remain uncommitted for review. J6 has not started.

**J5 approval (2026-12-07)**

- [x] J5 is complete and approved, including the dashboard/API, one-time QR flow,
  Windows/Linux checks and real Jellyfin cached-page/download acceptance.
- [x] Commit and push the approved plugin baseline as `a8e3a91` on
  `codex/j1-review-fixes`. Commit and push this approval checkpoint on
  `codex/jellyfin-integration` before beginning J6 implementation.

### J6 — Package the plugin with pinned helpers

Dependencies: W7 and the selected Jellyfin compatibility baseline.

- [x] Maintain a dependency manifest recording wgslirp release, protocol range,
  artifact names and checksums.
- [x] Download and verify exact artifacts in the plugin release pipeline, then
  bundle them so users need neither Go nor a separate wgslirp installation.
- [x] Keep persistent state outside versioned executable directories.
- [x] Stop the old helper before launching a replacement during upgrades.
- [x] Preserve server identity and peer records across upgrades and compatible rollbacks.
- [x] Bundle supported platform binaries in the plugin package unless measured
  package size justifies another distribution approach.
- [x] Verify clean installation, upgrade and compatible rollback.

**Complete when:** packaged installation and upgrade work with pinned helpers
without losing keys or peer records.

**J6 implementation and acceptance checkpoint (2026-12-07)**

- [x] J5 plugin `a8e3a91` and approval plan `f5b48f8` were committed and pushed
  before J6 implementation. Use the installed Git Credential Manager for scoped
  HTTPS pushes; no global Git settings or credentials were exposed/changed.
- [x] Add `packaging/helper-release.json` as the shared build/runtime dependency
  manifest, pinning `helper-v0.1.0`, source `969a3c8`, protocol 1, both Linux
  architectures and archive/executable SHA-256 values. Embed the same pins in
  runtime discovery; the existing smoke workflow also reads this manifest.
- [x] Add a standard-library Python package builder/verifier and a build-only
  GitHub Actions package pipeline. Verify archive hashes, exact regular-file
  members, executable hashes, SOURCE.json and licenses before bundling. Include
  required .NET dependencies, Jellyfin 12.4 ABI metadata, both Linux helpers and
  provenance/checksum sidecars. Exclude unlisted files and secrets. Publish the
  completed ZIP atomically without overwriting an existing package.
- [x] Build local test versions `1.0.0.0` and `1.0.1.0`, about 4.1 MB each with
  both helpers. Windows locked restore/build has zero warnings/errors; protocol,
  runtime, administrator, 26 dashboard checks and package format/install checks
  pass. Six Python integrity tests cover corrupt archives/executables, false
  provenance, unsafe members, missing inputs, overwrite refusal and whole-package
  checksum coverage. Workflow lint and shell syntax checks pass.
- [x] Linux passes Python integrity tests, all 26 dashboard checks, full .NET
  protocol/runtime/admin suites, published-helper smoke, encrypted forwarding and
  real-helper HTTP acceptance. The package harness verifies actual assembly
  versions, bundled discovery, one helper per phase, stop/reap before replacement,
  and install/upgrade/rollback preserving identity, active/revoked assignments,
  address reservations and intent history. `WGSLIRP_J6_EXIT=0`.
- [x] Install the produced ZIP in real Jellyfin 12.4 Linux x64 with no old manual
  plugin files, and confirm active package version `1.0.0.0` and applied/running
  state. Stop Jellyfin and prove its helper exited before installing `1.0.1.0`;
  repeat for compatible rollback to `1.0.0.0`. All three phases preserve generation
  8, settings, public server identity, active/revoked peers, address reservations
  and intent history. The desired-state and private-identity files have identical
  SHA-256 values throughout. Actual state lives under the server's DataPath,
  outside both versioned plugin directories.
- [x] Final focused Linux checks pass the strengthened complete-file-set assertion,
  the offline shared helper-fetch command, real package verification and atomic
  overwrite refusal: `WGSLIRP_J6_FOCUSED_EXIT=0`. These additions do not change
  product binaries or existing deadlines. Windows package and integrity checks
  pass again. Keep shell workflow files LF on Windows via `.gitattributes`.
- [x] Shut down the real Jellyfin fixture with HTTP 204, verify its final helper
  exited, stop its exact owned VM and remove the disposable credential file.
  Both automated acceptance VMs powered down; no release or catalog was published.
- Existing protocol/lifecycle deadlines and the ten-second dashboard poll remain
  unchanged. Windows validates package format; live package lifecycle acceptance
  is Linux x64. ARM64 is bundled with the W7-native-accepted helper but actual
  ARM64 plugin execution belongs to J7. No release/catalog is published by the
  new workflow. Local test packages have no release provenance commit because
  J6 is uncommitted; CI records its checkout SHA.
- Evidence: local `wgslirp-j6/windows-{protocol,admin,dashboard,packages}.log`,
  `windows-integrity-final.log`, `final-source-inputs.json`,
  `linux-acceptance-verified.log`, `linux-focused.log`, `linux-focused-inputs.json`,
  `jellyfin-{install,upgrade,rollback}-{status,plugin}.json`,
  `jellyfin-{install,upgrade,rollback}-state-hashes.txt`,
  `jellyfin-{upgrade,rollback}-order.txt`, `jellyfin-package-results.json`,
  `cleanup-results.json` and package ZIP/SHA-256/JSON sidecars. Fixture bootstrap
  repairs and an omitted reconciliation in the first
  package harness were corrected before the successful run; timeouts were not
  increased. The approved runtime's enable operation intentionally persists
  intent; the harness must invoke reconciliation before asserting readiness.
**J6 review fixes and repeat acceptance (2026-12-08)**

- [x] Replace harness-runtime lifecycle acceptance with a fresh assembly load
  context for each installed ZIP version. Only framework assemblies may fall
  back to the default context; managed product dependencies come from that ZIP.
  Run installation, upgrade and compatible rollback through the packaged runtime
  and protocol assemblies and the extracted pinned Go helper. Check dependency
  identities/versions and read embedded pins from the packaged runtime itself.
- [x] Add seven managed-package rejection cases: missing and substituted runtime,
  protocol and schema dependencies, plus valid managed assembly bytes with stale
  embedded helper pins. These run on Windows and Linux. The lifecycle phase also
  asserts that its runtime shares the isolated runner's load context.
- [x] Verify all helper SOURCE.json fields consistently at archive and ZIP
  verification, plus provenance sidecar helper release, ordered platforms and
  nullable full lowercase source SHA. Reject false tags/platforms, reordered
  platforms, malformed/empty/non-string source commits and mismatched packaged
  helper source metadata; retain valid local/null and full-SHA build provenance.
- [x] Rebuild each version before publishing its DLLs. The stronger dependency
  check exposed stale version metadata in the older upgrade ZIP; regenerated
  packages now carry matching assembly/dependency versions. Document this build
  sequence and the isolated acceptance behavior in the plugin README.
- [x] Windows locked restore/build (zero warnings/errors), protocol/runtime/admin
  suites, all 26 dashboard checks, all six Python tests with the new negative
  subcases, and final managed-package regressions pass. Workflow lint and packaging
  shell syntax pass.
- [x] Full Linux checks pass: packaging integrity, all 26 dashboard checks,
  protocol/runtime/admin, published-helper smoke, encrypted forwarding, real-helper
  administrator APIs and isolated packaged-runtime lifecycle acceptance.
  `WGSLIRP_J6_EXIT=0`. Final focused Linux acceptance against the final formatted
  harness also passes: `WGSLIRP_J6_FOCUSED_EXIT=0`; input hashes are retained.
- [x] Real Jellyfin 12.4.0 Linux x64 passes clean installation of regenerated
  `1.0.0.0`, upgrade to `1.0.1.0`, and compatible rollback to `1.0.0.0`. Every
  phase reports Active and applied/running, preserves generation 8, endpoint
  settings, public identity, active/revoked peer reservations and intent history,
  and exports the public-key-only template. Desired-state and private-identity
  files are byte-identical across all three phases. Verify each old server/helper
  exited before replacing its ZIP; verify final server/helper exit after HTTP 204,
  stop the exact owned VM and remove its temporary credential file.
- [x] Compare all 16 immutable installed payload files against the tested upgrade
  and rollback archives. Jellyfin normalizes `meta.json` itself; independently
  verify plugin identity/version/status rather than treating that runtime rewrite
  as immutable archive data. Both automated Linux VMs powered off successfully.
  Fixture cache capacity and API bootstrap/header handling were corrected before
  the successful real-server run; product/test deadlines were not increased.
- Existing runtime/protocol deadlines, dashboard polling and workflow timeouts
  remain unchanged. Native ARM64 plugin/playback acceptance remains J7.
- Evidence is retained under local `wgslirp-j6-fixes/`, including Windows logs,
  `linux-acceptance.log`, `linux-focused.log`, input manifests, both regenerated
  ZIPs with checksum/provenance sidecars, `jellyfin-{install,upgrade,rollback}-`
  status/plugin/state-hash evidence, installed payload hashes, replacement-order
  checks, `jellyfin-package-results.json`, `jellyfin-final-shutdown.txt` and
  `cleanup-results.json`. Final source and focused Linux input hashes are verified.
  Changes remain uncommitted for review; no release/catalog was published.
- [x] Review J6 before starting J7. Approved 2026-12-08 after packaged-runtime,
  provenance, regression and acceptance-evidence review. J6 is complete. Plugin
  commit `fd0188c4349b9daa6b171730c07991ed2bb9d455` is pushed on
  `codex/j1-review-fixes`; commit and push this approval before the coverage audit
  and J7 implementation. Earlier uncommitted-build notes describe the acceptance
  runs before this approved checkpoint.

### J7 — Validate actual Jellyfin behavior on Linux

**Coverage checkpoint and J7 start (2026-12-08)**

- [x] Complete and push J6 first: plugin `fd0188c`, approval/plan `103f640`.
- [x] Audit observable test coverage across protocol, supervision, durability,
  administration, dashboard/QR, packaging and encrypted forwarding. Record the
  matrix in plugin `docs/TEST_COVERAGE.md`; no line-coverage percentage is claimed.
- [x] Close concrete pre-J7 gaps at plugin `989a88d`: reject typed SOURCE.json
  mismatches (`true`/`1.0` previously compared equal to integer `1`), add missing,
  extra, traversal, duplicate, symlink and oversized ZIP regressions, and share
  their real offline package fixture. Seven Python tests pass. Windows/Linux
  suites and packaged-runtime install/upgrade/rollback workflows both pass:
  runs `48188144429` and `48188144364`. Existing deadlines remain unchanged.
- [x] Implement repeatable media/API acceptance through actual encrypted peers
  on native Linux x64/ARM64 runners, for host-process and pinned-image container
  deployments. Run the host process directly from the same official image's
  extracted Jellyfin binary/web assets, outside the container; verify native
  runner and image architecture. Keep synthetic duration and soak limits explicit.

**J7 implementation and acceptance checkpoint (2026-12-08)**

- [x] Add a native x64/ARM64, host-process/container four-job matrix with pinned
  official Jellyfin 12.4 images. Package and verify the current plugin checkout
  with the unchanged released Go helper, then import real generated client keys
  through the installed administrator API. No helper/core rewrite or release.
- [x] Extend only the Go acceptance client with a fixed-destination encrypted
  HTTP/WebSocket proxy, bidirectional UDP packet-loss controls and idle-connection
  cleanup. Add Go regressions for loss/restoration and fixed upstream/header
  handling. Keep the existing echo mode and its deadlines unchanged.
- [x] Fix a real ARM64 portability defect found by native acceptance: Linux
  `O_DIRECTORY` is `0x10000` on x64 but `0x4000` on ARM64. Replace the hard-coded
  flag with libc `opendir`/`dirfd`/`fsync`/`closedir`, preserving directory-only
  validation and fail-closed durability. Native regressions synchronize an actual
  directory and reject regular/missing paths. Add ARM64 to the full shared runtime
  CI matrix and select its matching helper for smoke tests.
- [x] Add assertion regressions that reject false denial, full-length interrupted
  streams, timeout-only revocation proof, incorrect WebSocket accept hashes,
  cleanup failures reported as passing evidence, unrelated PID-zero processes and
  redirects outside the virtual origin/base path. Thirteen Python tests pass
  locally; existing Windows/Linux/runtime and workflow timeouts are unchanged.
- [x] Confirm the connection-classification boundary in all four deployments:
  Jellyfin sees `127.0.0.1`; a user whose persisted remote-access permission is
  disabled can authenticate through the helper, and its persisted 100 kbit/s remote
  cap does not prevent direct play of the higher-bitrate fixture. These tunnels
  must be treated as local Jellyfin access; original per-peer IP attribution and
  remote-only restrictions are not provided by this opaque TCP bridge.
- [x] Document native/container reproduction, explicit UDP publishing, namespace
  addresses, executable storage, persistent state, virtual URLs and measured test
  scope in plugin `docs/LINUX_ACCEPTANCE.md` and `docs/TEST_COVERAGE.md`.
- Fixture corrections: private client files use Python's supported exclusive-open
  API; native Ubuntu uses normal ICU globalization; WebSockets use Jellyfin's
  supported Authorization header; relative redirects resolve against the virtual
  origin. Run quick lifecycle/base-path checks before the 120-second stream.
- Revocation cannot promise client EOF after the WireGuard key is removed. Require
  an applied acknowledgement, reconciled policy and closure of the exact helper-
  owned host TCP socket inodes before accepting a truncated client stall. Check
  unaffected-peer playback and denied reconnects independently. A helper crash
  similarly requires the old process to be reaped. Existing read deadlines remain
  unchanged; already-buffered client content cannot be recalled.
- [x] Final tested commit `2cb5b514e4dad0e24cb0cd5cd0d4399a45f24680` passes the
  [four-job native playback matrix](https://github.com/irctrakz/jellyfin-plugin-wgslirp/actions/runs/48195588549),
  [Windows/Linux x64/ARM64 suites](https://github.com/irctrakz/jellyfin-plugin-wgslirp/actions/runs/48195588260)
  and [packaged lifecycle gate](https://github.com/irctrakz/jellyfin-plugin-wgslirp/actions/runs/48195588248).
  A preceding four-job run at `eaa56bc` also passed the same acceptance code.
  Native media acceptance now runs on relevant source/package pushes and pull
  requests, including after merge; checkout credentials are not persisted.
- [x] Download and verify all five GitHub artifact ZIP digests; compare all four
  result JSON files with their job logs and verify their commit/image pins,
  passed assertions, same-helper host cleanup, 120-second duration and cleanup.
  All four deployments tested the exact package-workflow ZIP, SHA-256
  `97cedc4981318f4bd66737f87ef5c90ca87188b5acd3995bf6442286b67e2e11`.
  Its archive and provenance sidecars also pass the current verifier with source
  commit `2cb5b51`. Durable sanitized evidence lives in plugin
  `docs/acceptance/J7-2026-12-08.json`, with readable results in
  `docs/LINUX_ACCEPTANCE.md`.
- [x] Verify complete private fixture deletion and owned helper/server/container
  shutdown in all four successful jobs. No plugin release/catalog was published.
- [x] Push the tested implementation/CI checkpoint `2cb5b51` and subsequent
  documentation/evidence-only commit `bad53ef` to `codex/j1-review-fixes`.
  The latter changes no implementation, tests or workflow files; evidence remains
  bound to the exact tested commit and package above. J6 approval was pushed in
  both repositories before this work began. Checkpoint dates use Los Angeles time;
  linked Actions timestamps are UTC.

| Architecture | Deployment | Stream (s) | Read (MiB) | Peak helper RSS (MiB) | 1 MiB range during transcode (ms) |
| --- | --- | ---: | ---: | ---: | ---: |
| amd64 | native process | 120.060 | 34.34 | 60.89 | 71.8 |
| amd64 | container | 120.044 | 29.78 | 44.89 | 118.7 |
| arm64 | native process | 120.074 | 33.66 | 62.84 | 77.6 |
| arm64 | container | 120.108 | 29.81 | 44.41 | 109.6 |

These are paced synthetic H.264/AAC observations on hosted Ubuntu runners, not
throughput ceilings, whole-server RSS or multi-hour soak results. Both native
architectures decoded direct-play and software-transcoded samples; all four jobs
passed seeks, concurrent peers, WebSocket ping/pong, UDP interruption/restoration,
acknowledged live revocation with kernel host-socket closure, denied reconnect,
unaffected-peer playback and crash recovery without restoring the revoked peer.
After a base-URL restart, media/WebSockets and the resolved relative redirect
`jellyfin/web/` work and the web client returns successfully. Full-policy readiness
after the applied mutation acknowledgement is awaited on the same helper within
the existing 15-second reconciliation budget, after checking host-socket cleanup.

Observed `LocalAddress` is `http://127.0.0.1:8096/jellyfin`, not the remote virtual
URL. Configure clients with the virtual service address; automatic discovery or
advertised-address rewriting is not provided. Treat connections as local Jellyfin
access: remote-only user permission/bitrate enforcement is not a protection here.
Browser/player UI, other codecs, HDR/subtitles, hardware transcoding, high peer
counts and prolonged soaks are outside this measured baseline. Review these limits
before any release decision. Existing product, protocol, UI and workflow deadlines
are unchanged. J7 implementation/acceptance is ready for review, not yet approved.

- [x] Review J7 before starting J8: approved on 2026-12-11 and approval pushed
  before the J8 implementation checkpoint below.

- [x] Test native Linux and a selected Jellyfin container deployment.
- [x] Validate direct play, transcoding, seeking, long streams, concurrent peers,
  network interruption, helper recovery and revocation during playback.
- [x] Determine how Jellyfin classifies helper-originated connections and verify
  remote-access and bitrate restrictions.
- [x] Test WebSockets, redirects, base URLs and advertised addresses.
- [x] Measure resource contention while Jellyfin transcodes.
- [x] Document UDP port publication and executable-storage requirements for containers.
- [x] Record supported behavior and measured limits on Linux x64 and ARM64.

Socket bridging hides the original client IP. Resolve the connection-classification
behavior during the early vertical slice; per-peer IP attribution is a separate
requirement and must not be promised implicitly. A plugin cannot publish an
unpublished container UDP port or add NAT traversal by itself.

**Complete when:** both Linux architectures pass actual plugin/playback acceptance,
with connection-classification and deployment limitations documented.

**JellyGuard branding checkpoint (2026-12-10)**

- [x] Rename the plugin's Jellyfin display name, configuration-menu label,
  dashboard title/heading/accessibility label and package name to `JellyGuard`.
  Name ordinary template downloads `jellyguard-client.conf` and update their
  existing behavior checks. Keep the plugin GUID, configuration-page identifiers,
  assembly names, API routes and durable state location stable.
- [x] Local Release build has zero warnings/errors; all 26 dashboard checks,
  13 Python checks and administrator HTTP checks pass. Build and verify an actual
  offline ZIP whose metadata names `JellyGuard`. Existing timeouts are unchanged.
  At this checkpoint the branding changes were uncommitted and full native media
  evidence covered the pre-branding commit. The subsequent review-fix checkpoint
  below records committed branding and native acceptance. J7 approval is still
  pending and J8 implementation has not started.

**J7 review fixes and JellyGuard acceptance (2026-12-10)**

- [x] Fix both J7 review findings on `codex/j1-review-fixes`: use encrypted
  denied-reconnect probes after helper recovery and Jellyfin/base-URL restart,
  paired with active-peer playback and working client control channels. Flush
  idle connections before probing and update both clients' base paths.
- [x] Own every client process before reading readiness; use `ExitStack` to attempt
  every client/server cleanup despite individual failures. Reap the child even
  when closing stdin fails, and close stdout after wait/kill failures.
- [x] Add regressions for successful/unrelated HTTP responses, failed active-peer
  playback, failed control channels, readiness failure, forced child reaping and
  broken stdin cleanup. All 15 Python checks and 26 dashboard checks pass locally.
- [x] Commit and push the fixes plus JellyGuard branding as plugin `bdbba86`.
  The local Windows Release build passes with zero warnings/errors; protocol,
  lifecycle, durability, provisioning and administrator HTTP checks pass.
- [x] Extend real Jellyfin acceptance to check the installed JellyGuard name,
  stable GUID/XML configuration filename, menu label, dashboard title and ordinary
  template filename before and after restart. Existing product/test/workflow
  timeouts remain unchanged, including the 120-second paced-stream baseline.
- [x] Record passing [Windows/Linux x64/ARM64 suites](https://github.com/irctrakz/jellyfin-plugin-wgslirp/actions/runs/48665783126),
  [package install/upgrade/rollback](https://github.com/irctrakz/jellyfin-plugin-wgslirp/actions/runs/48665783246)
  and all four [native Jellyfin configurations](https://github.com/irctrakz/jellyfin-plugin-wgslirp/actions/runs/48665783119)
  at `bdbba868e8b0f118be656ac42fb4dab8f43d222f`. Each verifies both restart-denial
  probes, JellyGuard before/after restart, media behavior, owned process shutdown
  and private fixture deletion. Paced stream durations are 120.005–120.113 seconds.
- [x] Download and verify all six artifact hashes, including the failed first
  attempt; compare all five media results with their exact job-log JSON. All four
  passing deployments match the package-workflow ZIP, SHA-256
  `f12381186406f54c45da8e9d22804b611668a9d954e2913271cf126735a3a419`.
  Archive/provenance sidecars verify that same source commit, JellyGuard metadata
  and unchanged plugin identity. Save sanitized results/attempts in plugin
  `docs/acceptance/J7-2026-12-10.json` and summarize in `docs/LINUX_ACCEPTANCE.md`.
- [x] Commit and push documentation/evidence-only plugin `3238cf1`; this changes
  no implementation, tests or workflow files. Native evidence remains bound to
  tested implementation/branding commit `bdbba86` rather than the later docs commit.
- ARM64 native initially completed all playback, restart-denial and branding
  assertions but failed final graceful Jellyfin shutdown at the unchanged
  25-second bound. Its owned process group was killed and the result remains
  recorded as failure. A failed-job-only retry at the identical commit passes,
  including graceful cleanup. The other three configurations pass first attempt.
  No deadline was relaxed; no release/catalog was published.
- [x] J7 and JellyGuard rename approved on 2026-12-11. The accepted implementation
  is `bdbba86`, with evidence-only `3238cf1`; the original ARM64 shutdown timeout
  remains documented alongside its same-commit passing retry. J7 is complete.

### J8 — Complete the cross-platform deliverable

- [x] Select the implementation/acceptance matrix: Linux x64/ARM64, Windows x64
  and macOS ARM64/x64. Native candidate execution does not yet advertise a final
  release on an unaccepted platform; Windows ARM64 and other targets are rejected.
- [ ] Add platform executable selection, permissions, termination and packaging
  using the same protocol and supervision model.
- [ ] Address signing or execution-policy requirements in distribution where applicable.
- [ ] Validate native startup, parent disappearance, clean/forced shutdown,
  upgrade replacement, forwarding and actual playback on every advertised target.
- [ ] Publish platform-specific acceptance evidence and deployment instructions.

**Complete when:** every advertised platform passes native acceptance. Producing
a cross-compiled binary alone does not complete platform support.

**J8 implementation checkpoint (2026-12-11, in progress)**

- [x] Commit and push J7 approval before J8: plugin `5c8a301`, plan `b6f34f8`.
- [x] Implement native executable naming, including `.exe` on Windows; validate
  selected targets before development-path or bundle resolution. Keep ordinary
  launch fail-closed against embedded binary pins. Published Linux pins unchanged.
- [x] Generalize archive/package validation to the five selected targets, retaining
  mandatory Linux entries, unique targets, exact native names, checksums/provenance
  and member allowlists. Add synthetic five-target packaging and substitution
  regressions; use native names in packaged lifecycle acceptance.
- [x] Run real directory fsync and invalid-path regressions on macOS; retain Linux
  semantics and existing Windows ACL/file-flush/rename behavior. Do not claim POSIX
  directory-fsync power-loss guarantees for Windows.
- [x] Add native five-runner candidate acceptance from the exact released Go source
  commit, checking clean source and actual Go/runner architecture. Run Go helper
  process/pipe tests, all C# lifecycle/policy/administrator checks and generated
  client encrypted TCP. Explicitly label these as candidate, not release/playback
  acceptance. Preserve ten-minute jobs, 90-second Go suites and C# timeouts.
- CI exposed and corrected an obsolete Linux-only diagnostic assertion and a
  missing Windows-only indirect dependency in the Go acceptance client. Wintun
  was already authenticated by go.sum; pin its existing exact version so builds
  retain `-mod=readonly`. No networking implementation is rewritten into C#.
- Native Windows subsequently passed helper launch/stop/restart but exposed an
  executable deletion sharing lock in the fixture. Reuse the existing three-second
  reap budget for narrowly scoped Windows sharing/access retries, after process
  exit; add a real file-sharing-lock regression and validate the cleanup root.
- Reproduce the previously qualified ARM64 Jellyfin teardown timeout on an early
  J8 run. Add a final five-second host-socket drain while encrypted clients remain
  alive, before their queued FIN/RST packets can be discarded. Retain the original
  25-second server shutdown bound and all earlier failure/retry records. Add drain
  ordering/failure regressions; final media evidence must verify the drain flag.
- [x] Final native candidate commit `17aadef21fbb6577c87f5960d2e8f117bb513bbe`
  passes all five [native platforms](https://github.com/irctrakz/jellyfin-plugin-wgslirp/actions/runs/48843385672),
  [Windows/Linux x64/ARM64 suites](https://github.com/irctrakz/jellyfin-plugin-wgslirp/actions/runs/48843385626)
  and [package install/upgrade/rollback](https://github.com/irctrakz/jellyfin-plugin-wgslirp/actions/runs/48843385679).
  All five candidates pass native Go process/pipe, C# lifecycle/policy/API and
  generated-template encrypted TCP checks. Linux candidate binary hashes exactly
  match published helper pins; Windows/macOS hashes remain candidate observations.
- [x] All four [Linux native/container Jellyfin jobs](https://github.com/irctrakz/jellyfin-plugin-wgslirp/actions/runs/48842772544)
  pass first attempt at `4b5672cea61e17d4b05d0baa8c6e8da0481a22ba`, including final
  host-socket drain, graceful shutdown, fixture deletion and JellyGuard/restart
  denial checks. The later `17aadef` changes only native Windows test fixture
  cleanup; runtime, packaging, helper pins and media assertions are unchanged.
- [x] Verify all 12 artifact hashes and compare five candidate, four media and one
  earlier failed ARM64 result with exact job-log JSON. Both actual package ZIPs,
  per-file hashes and provenance sidecars verify: media build `4b5672c` SHA-256
  `76feee596c848ee41309f9d07d8b88a307a515c8eba894a4376c5551a4a3ec3a`;
  native checkpoint `17aadef` SHA-256
  `5962b593a8da735430ea5da7c1d1ed48b8d1a608e54358c7dc5e9bf45d9c8b19`.
  The four media jobs match their own package gate, not the distinct later build.
  Save sanitized evidence in plugin `docs/acceptance/J8-2026-12-11.json` and explain
  acceptance boundaries in `docs/CROSS_PLATFORM_ACCEPTANCE.md`. All 17 Python and
  26 dashboard tests pass; no existing timeout was increased.
- [x] Commit and push plugin evidence-only `72425f5`; its changes are documentation
  and sanitized results only. Tested implementation and fixture commits remain
  identified above rather than treating the documentation commit as a new test run.
- [ ] Review this J8 checkpoint before further delivery. J8 remains in progress,
  with Linux still the only accepted distributed helper bundle; no release made.
- [ ] Complete Windows/macOS release-helper pins, actual packaged native
  install/upgrade/rollback, downloaded signing/quarantine policy and real Jellyfin
  media acceptance before marking J8 or cross-platform delivery complete.

**J8 macOS stdout review fix (2026-12-11)**

- [x] Add real inherited stdout subprocess-pipe regressions for Darwin, using
  plugin-owned Go tests in an isolated copy of the unchanged pinned source. Fill the
  actual macOS pipe down to byte-level EAGAIN without Linux-only capacity APIs.
- [x] Cover cancellation after observed EAGAIN before any bytes, cancellation after
  the actual LF, partial-frame cancellation/retirement and the existing five-second
  write timeout. Verify exact diagnostic delivery only at valid frame boundaries;
  verify partial-frame EOF before the child exits and reject later diagnostics.
- [x] Gate native macOS evidence on explicit Go JSON pass events for all four
  subcases and the parent test; missing/skipped tests cannot count as success.
  Record the test hash and recheck that the helper checkout stays clean.
  Add evidence regressions; all 19 Python checks pass locally.
- [x] Commit and push plugin `a2a4947` on the review branch. Keep the production
  helper source/version/pins and all existing timeouts unchanged: five-second
  writes, ten-second child bounds, nine-second reads, 90-second Go suites and
  ten-minute native jobs. No release publication or J8 completion.
- The initial test-only overlay exposed a Go 1.23 vet limitation for virtual added
  files; it fails before native pipe execution and does not count as acceptance.
  Replace it in `9579e45` with an isolated temporary copy excluding `.git`, retain
  default vet, and add tests proving source preservation and temporary-copy cleanup.
- [x] Tested plugin `9579e45175a72dac17f21c5583340eebd324b56e` passes the
  [five-platform native gate](https://github.com/irctrakz/jellyfin-plugin-wgslirp/actions/runs/48849198549),
  [Windows/Linux suites](https://github.com/irctrakz/jellyfin-plugin-wgslirp/actions/runs/48849198473)
  and [package lifecycle](https://github.com/irctrakz/jellyfin-plugin-wgslirp/actions/runs/48849200096).
  Both macOS architectures explicitly pass zero-bytes, after-LF, partial-frame
  and timeout cases plus their parent Go test. The real write-timeout case measures
  5.02 seconds on x64 and 5.01 seconds on ARM64, within the unchanged bounds.
- [x] Download and verify six artifact hashes; match five native result JSON files
  and macOS Go case events with job logs. The fixture SHA-256 is
  `a1e63f6f47a7d45611d9a3f6bfc4212b77dd84dbd30fcb4df4907a64352d0328`.
  All five production helper binary hashes match the prior J8 checkpoint; no
  implementation or release pin changes. The Linux-only ZIP, per-file checksums
  and provenance verify against source `9579e45`, SHA-256
  `2bf0a60a021af5ee9753fdb1cce3cc5f41a053a5104b2768ae8e6538084fa015`.
  Save sanitized evidence in plugin
  `docs/acceptance/J8-MACOS-STDOUT-2026-12-11.json`, with readable scope/results in
  `docs/CROSS_PLATFORM_ACCEPTANCE.md`. All 19 Python and 26 dashboard checks pass.
- [x] Commit and push evidence-only plugin `8ea363b`; no implementation, test or
  workflow changes follow tested `9579e45`. Preserve exact tested commit attribution.
- [ ] Review this fix before proceeding; J8 remains in progress.

### Linux catalog release preparation (J8 remains incomplete)

- [x] Prepare a custom Jellyfin repository entry for JellyGuard 1.0.0.0, stable
  GUID and ABI 12.4.0.0, explicitly labeled Linux x64/ARM64 only. Jellyfin's schema
  has no OS filter; do not advertise Windows/macOS distribution or complete J8.
- [x] Freeze the already accepted ZIP from source `9579e45`, not a new build:
  SHA-256 `2bf0a60a021af5ee9753fdb1cce3cc5f41a053a5104b2768ae8e6538084fa015`.
  Generate Jellyfin-required catalog MD5 `a6a51b3ebd41891ebb951d9b3bd3a53e`
  only after authenticating SHA-256, per-file hashes and source/platform provenance.
- [x] Prepare `catalog/manifest.json`, `catalog/release-plan.json`, immutable local
  assets and publication-ready notes. Proposed tag `v1.0.0.0` targets the package
  source commit. Future manifest URL uses the latest GitHub release asset; package
  source URL uses the immutable version tag. No CI/expiring URL in the catalog.
- [x] Add non-publishing preparation/verification tooling and negative regressions
  for checksum/identity/version/ABI/source/URL changes, other platforms, unsafe
  extras, modified notes/plans, publication status and output overwrite refusal.
  All 25 local Python checks pass. Preparation workflow permissions are read-only.
- [x] Add real Jellyfin catalog acceptance for native/container Linux x64/ARM64:
  start without a manually extracted plugin, serve a private test repository,
  reject a bad MD5 before extraction, install through Jellyfin's catalog API,
  restart/load, verify helper permissions/digest and encrypted authenticated access.
- [x] Preparation/harness `af6994188a4df4cfde41050a8ebffd2f0839c43d` passes
  [catalog installation and exact-byte playback](https://github.com/irctrakz/jellyfin-plugin-wgslirp/actions/runs/48928130781)
  on all four native/container Linux x64/ARM64 configurations. Every catalog case
  rejects a downloaded bad-MD5 control before extraction, installs into
  `JellyGuard_1.0.0.0`, restarts/loads JellyGuard, verifies helper execution/digest
  and serves an encrypted authenticated client. Each then passes the full J7
  media suite against the exact frozen release ZIP from `9579e45`, SHA-256 `2bf0a6...`.
  Paced streams run 120.080-120.104 seconds; socket drain, graceful cleanup and
  private fixture deletion pass. No existing timeout is increased.
- [x] Relevant [Windows/Linux suites](https://github.com/irctrakz/jellyfin-plugin-wgslirp/actions/runs/48928130816),
  [five native candidate platforms](https://github.com/irctrakz/jellyfin-plugin-wgslirp/actions/runs/48928130799)
  and [package lifecycle](https://github.com/irctrakz/jellyfin-plugin-wgslirp/actions/runs/48928130841)
  pass. All 25 Python and 26 dashboard tests pass. A newly built preparation-branch
  package is not substituted for the immutable release candidate.
- [x] Download and verify four review-bundle digests, every staged release asset
  hash, and eight exact catalog/media JSON results against job logs. Each bundle
  carries the same manifest SHA-256
  `688b1f187bb26934f6a58d8eac93629a9e265684c4f125ef722e9d7a2aa302e7`,
  release notes/lock and frozen ZIP/checksum/provenance. Save sanitized receipts in
  plugin `docs/acceptance/LINUX-CATALOG-2026-12-11.json`; document reproduction,
  private-mirror scope, proposed source tag, manual-install migration and an
  ID-bound publication checklist in `docs/LINUX_CATALOG_RELEASE.md`.
- [x] Commit and push plugin preparation plus documentation/evidence on
  `codex/j1-review-fixes`, ending at `586da5a243e8545cc947a80c3ae5796c0234cb82`.
  This final documentation commit leaves tested harness `af69941` and frozen
  package source `9579e45` unchanged.
- The intended public manifest URL is the latest stable GitHub release asset;
  version ZIP URLs are immutable. These URLs remain unpublished/unverified until
  separate publication approval. The proposed remote tag was checked absent.
  No tag, release or live catalog was created; J8 is not marked complete.
- [ ] Review release notes, manifest, release asset lock and catalog evidence before
  any tag, GitHub release or live catalog publication. J8 remains incomplete.

## Coordinated delivery checkpoints

| Checkpoint | Required work | Result |
| --- | --- | --- |
| Protocol baseline | W1 | Both repositories can develop against one contract |
| Vertical slice | W2–W4, minimum W6, J1–J2 | C# launches Go; a client streams through a mapped endpoint |
| Managed access | W5–W6, J3–J5 | Durable provisioning and effective live revocation |
| Linux release | W7, J6–J7 | Installable, validated Linux x64/ARM64 plugin |
| Final platform release | Expanded W7 and J8 | Validated binary implementation across the agreed OS matrix |

- [x] Protocol baseline accepted at `459f6f1`, with shared fixtures available
  to both repositories.
- [ ] Vertical slice accepted, including an early decision on Jellyfin connection classification.
- [ ] Managed access accepted, including crash reconciliation and live revocation.
- [x] Linux implementation/package acceptance approved on x64 and ARM64 through J7;
  plugin publication remains a separate decision.
- [ ] Cross-platform release accepted on every advertised target.

Make the vertical slice the first integration milestone, before dashboard polish.
It tests real Jellyfin playback and the treatment of bridged connections early.

The stages are intended as bounded AI-assisted implementation and review work
packages, not estimates based on human development schedules. The main
uncertainties are connection classification, deployment packaging and measured
playback behavior. Record evidence alongside completed items rather than treating
generated code or successful compilation as proof of acceptance.
