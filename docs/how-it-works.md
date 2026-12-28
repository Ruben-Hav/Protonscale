# How Protonscale works

Technical notes for people who want to change or debug the code. For what the app
does, see the [README](../README.md), and for building it, see
[Build it yourself](building.md).

Most of the Proton code is in `libtailscale/proton_*.go`. The screens are in
`android/src/main/java/com/tailscale/ipn/ui/view/Proton*.kt`.

## VPN Accelerator

VPN Accelerator is enabled by default for account-based Proton connections.
The switch on the Proton VPN screen saves the setting for the next connection;
disconnect and reconnect Proton VPN after changing it. The client explicitly
requests Proton's `SplitTCP` certificate feature while retaining WireGuard UDP.
Imported WireGuard configurations keep their original server-side settings.

## Connecting

Account connections authenticate the in-tunnel local agent using Proton's CA
bundle and the selected server's certificate name. Forwarding waits for the
server to acknowledge the requested `split-tcp` value. Connected is then
published after Android's VPN validation signal, with a bounded 500 ms wait.
The reserved control host/port is `10.2.0.1:65432`; other application ports still
follow overlapping tailnet subnet routes. Retired-agent callbacks cannot change
a replacement connection or bypass disconnect route restoration.

## Reconnecting

An established account connection that stops working is replaced automatically
([`proton_recovery.go`](../libtailscale/proton_recovery.go)): with a new key and certificate, on another
machine in the same country, retrying after 2 seconds up to 5 minutes until it
works or the user disconnects. Non-tailnet traffic stays blocked meanwhile. This
starts when the agent is not ready for 30 seconds, gives up, or the server does
not answer. Screen-on, leaving Doze and a 30-second timer check the age of the
WireGuard session, because WireGuard's own timers stop while the phone sleeps;
a stale session is renegotiated at once. Deadlines pause without a network, and
certificates are renewed 5 minutes before they expire. A first connection that
never worked, an imported configuration and a logged-out account are not
replaced. Any connect or disconnect action overrides the recovery.

## Server list

Country lists, server lists and connection selection share an immutable,
account-scoped server snapshot for up to five minutes. Concurrent misses share
one request; expired data and failed refreshes are not silently reused.

Servers in one country are grouped by route: normal servers, or Secure Core
servers by the country where traffic enters Proton's network. A country with
Secure Core servers gets an extra step in the location menu. The fastest server
in a country or overall is always a normal server, never Secure Core or Tor.
Auto-connect and the Quick Settings tile use normal servers too, unless
auto-connect is set to a Secure Core route; if that entry country is unavailable,
they use another one. *Fastest in country* keeps the route of the current
connection. Reconnecting prefers the same route. A Secure Core connection
can move to another entry country, but not to a normal server.

## IPv4 and IPv6

IPv4 NAT respects fragment offsets (including tiny TCP fragments), UDP disabled
checksums and quoted ICMP errors. Quoted IP/transport checksums are translated
for socket matching and path-MTU errors, including IPv4 options and short quotes.

Account-based connections use Proton's IPv6 client address when the selected
server advertises IPv6 support. IPv4-only servers return local ICMPv6 no-route
errors, allowing clients to fall back promptly while IPv6 remains captured.
IPv6 translation handles extension headers and quoted ICMPv6 path-MTU errors.

When the physical network has IPv4 but both independent IPv6 reachability
probes fail, tailnet-only mode returns immediate errors for public IPv6 instead
of allowing long TCP timeouts after Proton disconnects. Working physical IPv6,
tailnet/subnet routes, and IPv6 exit nodes retain their routes. Probes use
protected, network-bound TCP connections, run on network changes/disconnect,
and retry failed paths every three minutes while the VPN service is active.

## UDP offload

Proton's WireGuard sockets disable UDP GRO. The pinned wireguard-go enables it on
Android but cannot split merged reads there, so bursts would fail decryption and
downloads would fall to a few KB/s. Logcat reports any recurrence as
`proton: oversized WireGuard read`.

## Packet queue and benchmarks

The Proton packet queue reuses buffers up to 2 KiB and returns them after the
WireGuard slab copy, a queue drop, or tunnel close. Larger packets use an
unpooled fallback. Packet log formatting runs only when a message is emitted.

Benchmark the queue handoff without an account or a running VPN:

```sh
./tool/go test -run '^$' -bench BenchmarkProton -benchmem \
  libtailscale/proton_split.go libtailscale/proton_nat.go \
  libtailscale/proton_trace_disabled.go libtailscale/proton_ipv6.go \
  libtailscale/proton_underlay_probe.go \
  libtailscale/proton_perf_test.go
```

`BenchmarkProtonForward` reports one packet per operation;
`BenchmarkProtonPipeline` reports a batch of 64 packets exchanged by separate
goroutines. These isolate queue/copy/logging overhead; use live transfers to
measure whole-app performance.

For headless connectivity checks and CPU/allocation/contention profiling using
existing logins and a separate traffic-generator UID, see
[the diagnostic harness](../integration/proton-diagnostics/README.md).

## Making a release

Push a tag with the next number, for example after v628:

```sh
git tag v629
git push origin v629
```

[The release workflow](../.github/workflows/protonscale-release.yml) then tests,
builds and signs the app and publishes it on the Releases page. The number becomes
the Android version code, so it has to go up every time. Push only that tag: with
`git push --tags` you would also upload all of Tailscale's tags.

The signing key is stored in the repository secret `KEYSTORE_BASE64`. For a trial
run without publishing, start the workflow by hand from the Actions tab.

The workflow doesn't run the tests that need an emulator. Run
`scripts/test-proton-accelerator.sh` yourself before tagging.

## Taking over a new Tailscale release

Protonscale follows the stable release branches of
[tailscale-android](https://github.com/tailscale/tailscale-android). Use a real
merge, not a squash, so that Git keeps track of what is already included:

```sh
git remote add upstream https://github.com/tailscale/tailscale-android.git
git fetch upstream
git merge upstream/release-branch/1.<minor>
```

Then check that `libtailscale/proton_socket_android.go` still matches the
wireguard-go version in `go.mod`, and run the tests.
