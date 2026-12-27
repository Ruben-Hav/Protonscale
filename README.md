# Protonscale

Tailscale and Proton VPN in one Android app.

Android can only run one VPN app at a time, so normally you have to choose between
reaching your own devices with Tailscale and browsing through Proton VPN.
Protonscale does both at once, in a single VPN connection:

| Traffic | Goes through |
|---|---|
| Your own devices, subnet routes and other tailnet addresses | Tailscale |
| Everything else | Proton VPN, in the country you pick |

> [!IMPORTANT]
> Protonscale is an independent, unofficial project. It is not made, supported or
> approved by Tailscale or Proton. It signs in the way Proton's own Android app
> does, which Proton doesn't officially support for other apps. It can stop
> working at any time, and you use it at your own risk.

## Features

- **Sign in with your Proton account**, including two-factor codes, or paste a
  WireGuard `.conf` file from the Proton dashboard.
- **Choose a country or server**, or take the fastest one. The list shows how busy
  each server is.
- **Reconnects by itself.** If a server stops responding, or the connection died
  while your phone was asleep, the app renews it or switches to another server in
  the same country.
- **Blocks instead of leaking.** While it reconnects, traffic outside your tailnet
  stays blocked. Tailscale keeps working.
- **Quick Settings tile** to turn Proton on and off without opening the app.
- **Auto-connect** to a country of your choice when the VPN starts.
- **VPN Accelerator and custom DNS**, plus IPv6 on Proton servers that support it.

Tailscale's own features are still there. The current version is based on
Tailscale for Android 1.106.8.

## Good to know

- You need a Tailscale account, a Proton account and a 64-bit phone with
  Android 8.0 or newer.
- Protonscale installs next to the official Tailscale app and shows up in your
  tailnet as a separate device. Only one of the two can be connected at a time.
- Use either Proton or a Tailscale exit node for your internet traffic, not both.
- Blocking and automatic reconnecting start once a Proton account connection has
  worked. If the very first attempt fails, or auto-connect fails when the VPN
  starts, your traffic uses your normal internet connection. Check that the app
  says *Connected* if that matters to you.
- Connections from a `.conf` file don't switch to another server by themselves.

**Your login:** your Proton password goes only to Proton's sign-in and is not
stored. The app keeps the resulting session on your phone, in Android's encrypted
storage. Protonscale has no servers of its own.

## Install

1. Download the newest APK from the
   [Releases page](https://github.com/Ruben-Hav/Protonscale/releases) and open it on
   your phone. Android may ask you to allow installs from your browser or file app.
2. Open Protonscale and sign in to Tailscale. Then go to **Settings > ProtonVPN**
   to sign in to Proton and choose a country.

To update, download and open the newer APK. You stay signed in.

### Build it yourself

On Windows you only need
[Docker Desktop](https://www.docker.com/products/docker-desktop/), because the build
tools run inside a container.

1. Get the code:

   ```powershell
   git clone https://github.com/Ruben-Hav/Protonscale.git
   cd Protonscale
   ```

2. Start Docker Desktop, then build. The first time takes a while because it
   downloads the Android tools.

   ```powershell
   .\proton-build.ps1 apk
   ```

3. Copy `tailscale-debug.apk` to your phone and open it, or install it over USB:

   ```powershell
   adb install -r tailscale-debug.apk
   ```

The first build creates `.android-docker/debug.keystore`, the key your app is signed
with. **Keep it safe and private.** Without it you can't update the app, only remove
and reinstall it. Your key differs from the one used for the Releases page, so you
can't update from one to the other. Git ignores the file, so it is never uploaded.

## Development

- [How it works](docs/how-it-works.md): connecting, reconnecting, routing, and
  making a release and taking over new Tailscale releases.
- [Diagnostics](integration/proton-diagnostics/README.md): connectivity checks and
  profiling on an emulator.
- [Tailscale's Android README](https://github.com/tailscale/tailscale-android#readme):
  building without Docker, Android Studio and code formatting.

Run the tests inside the build environment. The second command needs an emulator
or phone connected through ADB, and leaves your app data and logins alone:

```sh
bash scripts/test-proton-device.sh
ANDROID_SERIAL=emulator-5554 bash scripts/test-proton-accelerator.sh
```

## Licenses

- Protonscale is based on
  [tailscale-android](https://github.com/tailscale/tailscale-android), which is
  available under the [BSD 3-Clause license](LICENSE).
- It uses Proton's [go-vpn-lib](https://github.com/ProtonVPN/go-vpn-lib), which is
  licensed under GPL-3.0. If you share a built app, you also have to follow the
  GPL-3.0, which includes making the source code available.

Tailscale is a trademark of Tailscale Inc. Proton and Proton VPN are trademarks of
Proton AG. WireGuard is a registered trademark of Jason A. Donenfeld.
