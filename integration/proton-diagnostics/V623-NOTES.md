# v623 connection stability

This pass keeps the existing WireGuard implementation and prioritizes connection
correctness. ProTUN and throughput/CPU optimizations are deferred. All live tests
used the existing headless Android VM, without logging out, clearing app data,
replacing the Tailscale node or using the VM GUI. Phone testing remains deferred.

## Corrected failure paths

- Disconnect and a newer connect action retire older preparation immediately.
  Certificate HTTP requests are cancellable, and the backend rejects retired
  requests. A delayed stop cannot tear down a subsequently installed connection.
  Intentional cancellation does not let an old Kotlin caller publish a stale
  error over the latest action.
- Each account connection owns its keypair and captures the Accelerator setting
  used for its certificate. Concurrent preparations can no longer mix one
  request's certificate with another request's key or setting.
- Expired-token refreshes are serialized and callers reuse an already-refreshed
  token. Once rotation begins, saving its result finishes independently of a
  cancelled connection, so cancellation cannot discard a new refresh token.
  An account/session change prevents a retired refresh from overwriting it.
- WireGuard sockets are protected within Bind.Open, before WireGuard can use
  them. Rebinds use the same path. Failed protection closes the bind and fails
  connection setup instead of continuing with a socket that can loop into VPN.
- Proton network changes run on the backend loop and compare Android's selected
  network/address/route key. DNS-only callbacks and IPv6 reachability rechecks
  no longer reopen sockets on the same physical network. Network loss and return
  still update agent connectivity and rebind the device.
- Initial agent authentication, feature acknowledgement and subsequent agent
  reconnects have a 30-second readiness deadline. Repeated Connecting callbacks
  do not extend it. A timeout closes Proton, restores tailnet-only routing using
  the existing retry path, and reports the failure.
- Manual WireGuard handshake failure now tears down the failed device and
  restores routing. Previously it could report Disconnected while retaining
  default-route capture and dropping internet traffic.
- Full VPN stop closes the Proton agent/device, retires preparation and cancels
  readiness timers. A later tailnet restart cannot revive the stopped device.
- Automatic server selection skips logicals with no usable physical server.
  Fastest-server no-op actions are checked on the backend loop so they cannot
  report Connected before a pending older stop closes the same connection.

## Validation

- 34 focused top-level host tests pass with the race detector, including real
  loopback WireGuard reconnects and protection rejection/reopen checks.
- 26 top-level native Android tests pass in a standalone fixture process. API,
  session, key and preference tests use mocked accounts and never access the
  installed app's credentials.
- All 70 Android unit tests pass; normal ARM64/x86-64 APK build passes.
- The exact normal v623 APK passed 24/24 fresh TLS requests across NL#799,
  NL#895 and NL#227, with Accelerator enabled and disabled. Requests took
  111-542 ms. Connection setup was recorded separately at 1.036-1.871 seconds.
- All 24 cached-client connect/disconnect transition requests passed. The 12
  requests after disconnect took 48-75 ms. All six per-address TLS checks passed,
  including two IPv6 destinations.
- Live cancellation tests at 25 and 100 ms observed an in-flight connect task,
  disconnected it, waited for the task to finish and checked again after one
  second. Neither reconnected or stopped Tailscale; all recovery HTTPS passed.
- An unreachable manual loopback peer produced the expected handshake timeout
  and restored routing in 15.304 seconds, with Tailscale still Running.
- Full VPN stop/start left Proton disconnected and restored Tailscale Running.
  All 12 HTTPS checks following these four lifecycle tests passed.
- Both saved logins and the original node fingerprint were preserved. The
  shipping native API has no profiling, trace-control or test-injection exports.

Passing this matrix does not establish that the intermittent numeric-IP TLS
failure is fixed. v622 reproduced it once in 24 requests; v623 did not reproduce
it in this pass. No causal claim or speed/battery improvement is made. That
issue remains under investigation. The v622 fragmented-ICMP quoted-header
reassembly limitation also remains; this pass does not add a general reassembler.
Native IPv6/IPv6-only underlay and real-phone Wi-Fi/mobile/sleep coverage remain
outside the available VM evidence.

## Artifact

- `Protonscale-1.104.4-v623.apk`, version code 623, ARM64 and x86-64.
- APK SHA-256:
  `bfb3e14a70105dbd04bb890fec84fa93b47089ac69995193d5f6f5720cf8a690`.
- Same signing certificate as v622, preserving in-place updates:
  `e1fe72d15c4bba9b88c49162e718168a7c8c72251d8ce9aedb4401482f90ea73`.
- Raw local logs and reports: ignored `.proton-build/stability/`, including
  `host-tests.log`, `android-tests.log`, `build-v623.log`, `shipping/`,
  `lifecycle/` and `shipping-native-api.txt`.
