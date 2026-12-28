# Protonscale

Tailscale and Proton VPN in one Android app.

**[Download the latest version](https://github.com/Ruben-Hav/Protonscale/releases/latest)**
for 64-bit phones with Android 8.0 or newer.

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

## Install

1. Open the [latest release](https://github.com/Ruben-Hav/Protonscale/releases/latest)
   on your phone and download the `.apk` file under **Assets**.
2. Open the file. Android may first ask you to allow installs from your browser or
   file app.
3. Open Protonscale and sign in to Tailscale. Then go to **Settings > ProtonVPN** to
   sign in to Proton and choose a country.

You need a Tailscale account and a Proton account.

### Updates

Install the newer APK over the old one, and you stay signed in. The app doesn't tell
you about new versions. To get a message from GitHub, choose **Watch > Custom >
Releases** at the top of this page. Each release links to the changes since the
previous one.

### Check your download

Every release is signed with the same key, and Android refuses an update that is
signed with another one. The release notes show the checksum of the APK. The SHA-256
fingerprint of the signing certificate is:

```
e1fe72d15c4bba9b88c49162e718168a7c8c72251d8ce9aedb4401482f90ea73
```

## Features

- **Sign in with your Proton account**, including two-factor codes, or paste a
  WireGuard `.conf` file from the Proton dashboard.
- **Choose a country or server**, or take the fastest one. The list shows how busy
  each server is.
- **Secure Core.** Reach a country directly, or through an extra Proton server in
  another country first, such as the Netherlands via Iceland.
- **Reconnects by itself.** If a server stops responding, or the connection died
  while your phone was asleep, the app renews it or switches to another server in
  the same country. A Secure Core connection stays Secure Core.
- **Blocks instead of leaking.** While it reconnects, traffic outside your tailnet
  stays blocked. Tailscale keeps working.
- **Quick Settings tile** to turn Proton on and off without opening the app.
- **Auto-connect** to a country of your choice when the VPN starts, directly or
  through Secure Core.
- **VPN Accelerator and custom DNS**, plus IPv6 on Proton servers that support it.

Tailscale's own features are still there. Each release says which version of Tailscale
for Android it is based on.

## Good to know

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

## Problems and ideas

Open an [issue](https://github.com/Ruben-Hav/Protonscale/issues), and leave out
private details such as email addresses, device names and logins. Please don't contact
Tailscale or Proton about Protonscale, even though the app's *Bug report* screen still
links to Tailscale's support.

## Build it yourself

You only need this if you want to change the app, or don't want to use a ready-made
APK. On Windows, install
[Docker Desktop](https://www.docker.com/products/docker-desktop/) and start it. The
build tools run inside a container.

```powershell
git clone https://github.com/Ruben-Hav/Protonscale.git
cd Protonscale
.\proton-build.ps1 apk
```

The first build takes a while because it downloads the Android tools. The result is
`tailscale-debug.apk`. Copy it to your phone and open it, or install it over USB with
`adb install -r tailscale-debug.apk`.

The first build also creates `.android-docker/debug.keystore`, your own signing key.
**Keep it safe and private.** Without it you can't update your app, only remove and
reinstall it. For the same reason you can't switch between your own build and a
release without reinstalling. Git ignores the file, so it is never uploaded.

## Development

- [How it works](docs/how-it-works.md): connecting, reconnecting and routing.
- [Making a release](docs/how-it-works.md#making-a-release): push a version tag, and
  GitHub builds, signs and publishes the APK.
- [Taking over a new Tailscale release](docs/how-it-works.md#taking-over-a-new-tailscale-release).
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
  licensed under [GPL-3.0](LICENSES/GPL-3.0.txt). That license therefore also applies to the built app, so
  if you share your own build, you have to make its source code available. The source
  of each release is under **Assets** on the Releases page.

Tailscale is a trademark of Tailscale Inc. Proton and Proton VPN are trademarks of
Proton AG. WireGuard is a registered trademark of Jason A. Donenfeld.
