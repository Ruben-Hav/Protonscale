# Protonscale

**Tailscale and Proton VPN together in one Android app.** Reach your own devices through
Tailscale, while everything else goes through Proton VPN in the country you pick.

### [⬇️ Download the app](https://github.com/Ruben-Hav/Protonscale/releases/latest)

For Android 8 and newer. A few old or very cheap phones are 32-bit, and the app
doesn't install on those.

> [!IMPORTANT]
> Protonscale is an unofficial project. It is not made, supported or approved by
> Tailscale or Proton. It signs in the way Proton's own Android app does, which Proton
> doesn't officially support for other apps. It can stop working at any time, and you
> use it at your own risk.

## Install the app

You need a **Tailscale account** (there is a free plan for personal use) and a **Proton
account**. Which countries you can use depends on your Proton plan. You don't need the
Tailscale app or the Proton VPN app.

1. On your phone, open the [download page](https://github.com/Ruben-Hav/Protonscale/releases/latest). Under **Assets**, tap
   the file that ends in `.apk`. You don't need the *Source code* files.

   <img src="docs/images/install-download.png" width="380" alt="The files on the download page. The file that ends in .apk is marked, with two source code files below it.">

2. Open the file when it has downloaded. Android may warn you or ask for permission,
   because the app doesn't come from the Play Store. Only allow it if you downloaded
   the file from this page.
3. Open **Protonscale**.

## Log in to Tailscale

<table>
  <tr>
    <td width="33%" valign="top"><b>1.</b> Android asks if Protonscale may set up a VPN connection. Tap <b>OK</b>.</td>
    <td width="33%" valign="top"><b>2.</b> Your browser opens. If it doesn't, tap <b>Get Started</b> and then <b>Log in</b>.</td>
    <td width="33%" valign="top"><b>3.</b> Log in, for example with your Google account. Confirm that you want to add your phone if Tailscale asks.</td>
  </tr>
  <tr>
    <td><img src="docs/images/login-1-allow.png" alt="Android connection request with OK marked"></td>
    <td><img src="docs/images/login-2-log-in.png" alt="Welcome screen with the Log in button marked"></td>
    <td><img src="docs/images/login-3-account.png" alt="Tailscale login page with buttons for Google, Microsoft, GitHub, Apple and passkey"></td>
  </tr>
</table>

## Turn on Proton VPN

<table>
  <tr>
    <td width="33%" valign="top"><b>1.</b> Tap your picture at the top right.</td>
    <td width="33%" valign="top"><b>2.</b> Tap <b>ProtonVPN</b>.</td>
    <td width="33%" valign="top"><b>3.</b> Sign in with your Proton account. The app asks for your two-factor code if you use one.</td>
  </tr>
  <tr>
    <td><img src="docs/images/proton-1-home.png" alt="Home screen with the profile picture marked"></td>
    <td><img src="docs/images/proton-2-settings.png" alt="Settings screen with ProtonVPN marked"></td>
    <td><img src="docs/images/proton-3-sign-in.png" alt="Proton sign-in screen with the email and password fields marked"></td>
  </tr>
  <tr>
    <td width="33%" valign="top"><b>4.</b> Tap <b>Choose country</b>.</td>
    <td width="33%" valign="top"><b>5.</b> Tap the name of a country. The app connects to its fastest server.</td>
    <td width="33%" valign="top"><b>6.</b> Done! The home screen shows which country you're using.</td>
  </tr>
  <tr>
    <td><img src="docs/images/proton-4-choose.png" alt="ProtonVPN screen with the Choose country button marked"></td>
    <td><img src="docs/images/proton-5-country.png" alt="Country list with the Netherlands marked"></td>
    <td><img src="docs/images/proton-6-connected.png" alt="Home screen showing ProtonVPN, Netherlands and a Disconnect button"></td>
  </tr>
</table>

<sub>The email address, names and device addresses in these pictures are made up.</sub>

To turn Proton off, tap **Disconnect** on the home screen. Tailscale stays on.

## What the buttons do

### The country list

<img src="docs/images/explain-country.png" width="700" alt="One country in the list. The star keeps it at the top. The play button connects to it automatically when the VPN turns on. Tapping the name connects now, to the fastest server. The arrow shows more choices. The star and play button are blue when they are turned on.">

Only one country can connect automatically. Tap its play button again to turn that off.

### Direct or Secure Core

You see this screen when you tap the arrow next to a country. Countries without Secure
Core go straight to the list of servers.

<img src="docs/images/explain-routes.png" width="700" alt="Direct is the normal and fastest choice. Via Iceland, Via Sweden and Via Switzerland are Secure Core: your traffic goes through an extra country first, which hides you better but is slower. The arrow lets you pick a server yourself.">

It works the same way here: tap a name to connect, or tap the play button to connect that
way automatically. In the list of servers, the **load** shows how busy a server is. Lower
is better.

### The ProtonVPN screen

<table>
  <tr>
    <td width="45%"><img src="docs/images/explain-settings.png" alt="The ProtonVPN screen with numbers next to the buttons and settings"></td>
    <td valign="top">
      <p><b>1. Ping server</b><br>Tests how quickly the server answers.</p>
      <p><b>2. Fastest in country</b><br>Switches to the fastest server in the same country.</p>
      <p><b>3. Fastest overall</b><br>Switches to the fastest server in any country.</p>
      <p><b>4. Disconnect</b><br>Turns Proton off. Tailscale stays on.</p>
      <p><b>5. Auto-connect on start</b><br>The country you chose with the play button.</p>
      <p><b>6. VPN Accelerator</b><br>Can make faraway or busy servers faster. You can leave it on. A change works from the next time you connect.</p>
      <p><b>7. Custom DNS</b><br>For advanced users. You can leave it empty.</p>
    </td>
  </tr>
</table>

### On/off button in your quick settings

<table>
  <tr>
    <td width="36%"><img src="docs/images/explain-quick-button.png" alt="Android quick settings with the Exit node button and the pencil marked"></td>
    <td valign="top">
      <p>Turn Proton on and off without opening the app.</p>
      <p><b>1.</b> Swipe down twice from the top of your screen.</p>
      <p><b>2.</b> Tap the pencil.</p>
      <p><b>3.</b> Drag <b>Exit node</b> to your buttons.</p>
      <p>It connects to the country with the blue play button, or to the fastest server if you didn't choose one. This screen looks different on some phones.</p>
    </td>
  </tr>
</table>

## Questions

**How can two VPNs work at the same time?**
Android only allows one VPN app at a time. Protonscale is one app that does both, and it
sends your traffic to the right place:

<p align="center">
  <img src="docs/images/how-it-works.svg" width="600" alt="Your phone reaches your own devices through Tailscale, and everything else, like websites and other apps, through Proton VPN.">
</p>

**Can I keep the official Tailscale app?**
Yes, but only one of the two can be on at a time. Protonscale shows up in your Tailscale
account as a separate device.

**What happens if the connection drops?**
Protonscale reconnects by itself, on another server in the same country if it has to.
Until then it blocks your other internet traffic, so nothing leaks out through your
normal connection. Your own devices stay reachable.

**Can I be sure that I'm using Proton?**
Check that the home screen shows **ProtonVPN** and a country. If the very first attempt
to connect fails, or connecting automatically fails, your phone uses its normal internet
connection.

**What happens to my Proton password?**
The app only uses your password to sign in to Proton and doesn't save it. To keep you
signed in, it stores a key from Proton in your phone's encrypted storage. Protonscale has
no servers of its own.

**How do I update?**
Download the newest version from this page and install it over the old one. You stay
signed in. The app doesn't tell you about new versions, so check here now and then. If
you have a GitHub account, you can also choose **Watch > Custom > Releases** at the top
of this page to get a message.

**Something doesn't work. Where can I ask for help?**
Open an [issue](https://github.com/Ruben-Hav/Protonscale/issues) (you need a free GitHub account). Leave out private details
such as email addresses, device names and passwords. Please don't contact Tailscale or
Proton about Protonscale, even though the app's *Bug report* screen still links to
Tailscale's support.

## For technical users

<details>
<summary><b>More details about the app</b></summary>

- Your tailnet and subnet routes go through Tailscale. All other traffic goes through
  Proton, or through a Tailscale exit node if you choose one instead.
- You can also paste a WireGuard `.conf` file from the Proton dashboard. Such a
  connection doesn't switch to another server by itself.
- VPN Accelerator, custom DNS and IPv6 (on Proton servers that support it) work too.
- Tailscale's own features are still there. Each release says which version of Tailscale
  for Android it is based on.

</details>

<details>
<summary><b>Check that your download is real</b></summary>

Every release is signed with the same key, and Android refuses an update that is signed
with another one. The release notes show the checksum of the APK. The SHA-256 fingerprint
of the signing certificate is:

```
e1fe72d15c4bba9b88c49162e718168a7c8c72251d8ce9aedb4401482f90ea73
```

</details>

- [Build it yourself](docs/building.md)
- [How it works](docs/how-it-works.md)

## Licenses

- Protonscale is based on
  [tailscale-android](https://github.com/tailscale/tailscale-android), which is
  available under the [BSD 3-Clause license](LICENSE).
- It uses Proton's [go-vpn-lib](https://github.com/ProtonVPN/go-vpn-lib), which is
  licensed under [GPL-3.0](LICENSES/GPL-3.0.txt). That license therefore also applies to
  the built app, so if you share your own build, you have to make its source code
  available. The source of each release is under **Assets** on the Releases page.

Tailscale is a trademark of Tailscale Inc. Proton and Proton VPN are trademarks of
Proton AG. WireGuard is a registered trademark of Jason A. Donenfeld.
