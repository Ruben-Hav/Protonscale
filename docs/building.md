# Build it yourself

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

- [How it works](how-it-works.md): connecting, reconnecting and routing.
- [Making a release](how-it-works.md#making-a-release): push a version tag, and
  GitHub builds, signs and publishes the APK.
- [Taking over a new Tailscale release](how-it-works.md#taking-over-a-new-tailscale-release).
- [Diagnostics](../integration/proton-diagnostics/README.md): connectivity checks and
  profiling on an emulator.
- [Tailscale's Android README](https://github.com/tailscale/tailscale-android#readme):
  building without Docker, Android Studio and code formatting.

Run the tests inside the build environment. The second command needs an emulator
or phone connected through ADB, and leaves your app data and logins alone:

```sh
bash scripts/test-proton-device.sh
ANDROID_SERIAL=emulator-5554 bash scripts/test-proton-accelerator.sh
```
