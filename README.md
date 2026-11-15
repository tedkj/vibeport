# VibePort

Which program is using a port, which ports Windows keeps for itself, and which programs hold a
file open. For Windows.

Three tabs. **Ports:** every TCP and UDP endpoint on this PC with the program behind it, refreshed
every second, with a filter. **Reserved:** the port ranges Windows keeps away from programs
(Hyper-V, WSL and Docker take them), and a straight answer to "can I use port N?". **Locks:** drop
a file or folder and see which programs hold it open, so you know what to close before you can
delete or move it. It is written in Rust with a native Slint interface, with no browser engine
inside.

## What it does and doesn't do

- **It looks, and acts only when you ask.** **End process** and **Restart Explorer** (the usual
  cure when Explorer holds a file) each ask you first.
- **No admin rights needed.** Run as administrator, it shows more: a file held open by a program
  that runs elevated, for one. It never ends a process Windows can't do without.
- **Reads the reserved ranges** through Windows' own `netsh` and the open files through the
  Restart Manager, Windows' API for exactly that question.
- **Keeps** only its settings, in `%APPDATA%\com.tedkj.vibeport`.

## What it connects to

Only your DNS server, to name the addresses it lists, and getvibeware.com when you press About's
"Check this install". No accounts, no ads, no telemetry.

## Download

Get the installer from [Releases](https://github.com/tedkj/vibeport/releases), or from
[getvibeware.com](https://getvibeware.com). It installs for your user only, without admin rights.
The installer, `VibePort.exe` and its uninstaller are code signed by "Open Source Developer Ted
Kenneth Johansen" (the certificate's name; right-click, Properties › Digital Signatures). Compare
the installer's SHA-256 with the one on the release page:

```powershell
Get-FileHash .\VibePort_0.1.0-preview_x64-setup.exe
```

Uninstalling (Settings › Apps) removes the app and leaves your settings where they are, so a
reinstall finds them.

## What is in this repository

| Folder | What it is |
|--------|-----------|
| `src/` | The app: the TCP and UDP tables, the reserved ranges, the file locks, the well-known port names. |
| `ui/` | The Slint interface (the VibeWare design system in `ui/vibeware/`). |
| `assets/` | The icon and the manifest. |
| `installer/` | The NSIS installer and its build script. |
| `vendor/` | Slint's `i-slint-core` 1.18.1 with one small repaint fix; `vendor/README.md` says what changed and why. |

## Building from source

You need a current stable Rust toolchain on Windows (the MSVC target).

```sh
cargo build --release --locked
```

The app is then at `target\release\vibeport.exe`.

### Building the installer

`installer\build.ps1` builds the app and its installer,
`target\release\bundle\VibePort_<version>_x64-setup.exe`. It needs the official NSIS 3.13:
download `nsis-3.13.zip` from SourceForge (SHA-256
`ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8`) and unpack it to
`_tools\nsis-3.13` in the folder that holds this repository (`..\_tools\nsis-3.13`). The script
checks that whole folder against a pinned hash before it runs anything from it.
`installer\notices.ps1` writes `THIRD-PARTY-NOTICES.txt` for each build (every crate the app
links, with its licence text), and the installer puts it and `LICENSE` next to the app.

## License

[AGPL-3.0](LICENSE). Use it, change it, share it. If you hand out a changed version, or run one as
a service for other people, you share your changes under the same license. Slint is used under
its GPLv3 option.

Made in Norway by Ted K. Johansen.
