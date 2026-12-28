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
- **Keeps** only its settings, in `%APPDATA%\com.tedkj.vibeport`, and the command line's
  background watches, in `%LOCALAPPDATA%\com.tedkj.vibeport\runs` (unless `start --out` puts a
  run file elsewhere). Run from a USB stick (or with a file named `portable` next to the exe) it
  keeps them in `VibePort-data` beside the exe instead, and writes nothing to the PC's profile or
  registry. A copy on the drive that holds Windows or your AppData folder is never taken for a
  stick: only a file named `portable` makes it portable. Windows still records that a program
  ran (Prefetch, recent-programs lists), file dialogs remember the last folder, and the Restart
  Manager, which tells who holds a file, leaves a short-lived key in the registry while it asks.
  On a stick that cannot be written, the settings it finds there are used and changes last until
  VibePort closes.

## What it connects to

Your DNS server, to name the addresses it lists, and getvibeware.com when you press About's
"Check this install". No accounts, no ads, no telemetry. The window also asks for the names of
private and link-local addresses (your router, a NAS), and for those Windows may ask the devices
on your local network too (by LLMNR, mDNS or NetBIOS), not only your DNS server.

"Check this install" fetches the signed release list from getvibeware.com. The signature part of
the check stays offline, so it does not ask whether the signing certificate was revoked. It
compares each file with the signed release list instead. An old copy of that list can hide that a
newer version exists. It cannot make a changed file pass.

## From a script or an AI agent

`VibePort-cli.exe`, installed beside `VibePort.exe` (by default in
`%LOCALAPPDATA%\Programs\VibePort`), is VibePort for scripts and AI agents: a console program
that answers with one JSON document on stdout (exit code 0 done, 1 not done, 2 wrong command
line), so `$x = & VibePort-cli.exe port 3000` in PowerShell waits for it and captures the answer.
`VibePort-cli.exe help` describes every command, option, field and error code, so an agent that
has never seen VibePort can use it from that alone. Every answer says whether the command line
ran `elevated` (it never elevates itself; elevated, it sees more). `--out <file.json>` also writes
the document to a file, on every outcome but a wrong command line; it is refused before any work
when its name does not end in `.json`, when its folder does not exist, when it would land in
VibePort's own data folders (or, elevated, in Windows, Program Files or a Startup folder), or when
a file is already there (unless `--overwrite`). A refusal carries a word in `error.state`, never
advice.

| Command | What it does |
|---|---|
| `help` | Every command, option, default, example and result field |
| `version` | The app, its version, the contract version (2) and `elevated` |
| `ports [--listening] [--no-loopback] [--proto tcp\|udp] [--family 4\|6] [--filter <words>] [--pid <n>] [--names] [--limit 1000]` | The Ports table: every TCP and UDP endpoint with the program that owns it, the window's toggles and filter |
| `port <N>... [--bind] [--private]` | What is on a port (up to 20): the programs that use it here, the programs connecting to it elsewhere, whether Windows reserves it, whether it is in the dynamic range; with `--bind`, the window's real TCP bind too |
| `reserved [--proto tcp\|udp]` | The port ranges Windows keeps (administered or runtime, often Hyper-V's NAT) and the dynamic ranges |
| `process <pid> [--started <time>] [--private] [--cmdline-full]` | One process: path, elevated, critical, its endpoints, and whether End process would end it (`end_refused` says why not, as a word); `--cmdline-full` (with `--started`) gives its whole command line, as the window's detail panel shows it |
| `end <pid> --started <time>` | Ends that process, as the window's End process does: it stops at once and anything unsaved in it is lost |
| `restart-explorer <pid> --started <time>` | Restarts Windows' Explorer, as the window's Restart Explorer does (the usual cure when Explorer holds a file) |
| `locks <path>` | Which programs hold a file, or a folder's files, open (at most 60 seconds, then `partial` with what it found) |
| `watch [--for 60s] [the ports filters]` | Looks every second and lists what opened, closed or changed state |
| `start watch ...`, `status <id>`, `stop <id>`, `runs` | The same watch in the background (at most 4 at once), its answer so far, ending it early, and the list |

A process is its `pid` plus `started`; give both to `process --started`, `end` and
`restart-explorer`, and a PID that was reused since answers `changed` (nothing is ended). `end`
asks no question, the caller asked; the window's own rule decides what may go: never Windows
itself, Windows' own core processes, a process Windows marks critical (or does not say), or one
Windows lets only an administrator end while the command line is not elevated (`needs_admin`).
`restart-explorer` restarts only Windows' own `explorer.exe` from the Windows folder. Without `--private`, other programs' command lines, people's account
names and the profile folder in paths (`X:\Users\•••\...`) are withheld (`withheld` lists them);
with it, a command line shows as the program was started with it, with only the values that look
like secrets hidden as `•••`: what follows a password, token or key option (`--password X`,
`/pass:X`, `-pX` for a program known to take one that way), a password in a URL or in
`user:password`, a secret's value in `Password=X` or `PGPASSWORD=X`, and the like (now and then a
harmless value is hidden too). What it cannot promise to catch, so read a line before you pass it
on: a secret given by position or after an option with a harmless name (`sqlplus scott/Hunter2`,
`--note "my password is X"`), a long secret split over several unquoted words (only its first is
hidden), a password written in lower-case letters straight after a short option for a program it
does not know (`app.exe -psecret`), a secret that is encoded or written in a program's own way, a
secret in a URL's path or under a harmless query name, and a secret used as a file, folder, host
or program name, or as an option's name.
`process <pid> --started <time> --cmdline-full` is the one way to see a whole line, for one
process you name: whatever it holds, a password another program was started with included, goes
to the caller. `port --bind` binds each port over TCP as the window's card does (exclusively,
never listening, closed at once), which finds a socket bound without listening that no table
shows; without it `bind` is `not_tried`.

A background watch (`start watch`) leaves the terminal's job when the job allows it, so it keeps
running after the terminal closes. `stop <id>` ends it. With `--out <file> --overwrite`, the old
file is gone once the watch starts.

A real run, trimmed where it says `...`:

```text
> VibePort-cli.exe port 135 445 3000
{
  "app": "vibeport",
  "version": "0.8.0",
  "contract": 2,
  "elevated": false,
  "command": "port",
  "ok": true,
  "result": {
    "summary": "Port 135: svchost.exe (PID 1856) listens on TCP 0.0.0.0:135. Port 445: System (PID 4) listens on TCP 0.0.0.0:445. Port 3000: no program here uses it, and Windows reserves it for neither TCP nor UDP.",
    "ports": [
      {
        "port": 135,
        "owners": [
          {
            "pid": 1856,
            "started": "2026-10-23T11:55:11.514+02:00",
            "process": "svchost.exe",
            "path": null,
            ...
            "listening": true,
            "where": [
              "tcp 0.0.0.0:135",
              "tcp6 [::]:135"
            ],
            "where_total": 2
          }
        ],
        ...
        "tcp": {
          "status": "in_use",
          "in_use": true,
          "reserved": null,
          "dynamic": null,
          "unread": null,
          "bind": "not_tried"
        },
        ...
      },
      ...
    ],
    "withheld": [
      "cmdline",
      "user"
    ]
  }
}
```

It changes a process only when asked (`end`, `restart-explorer`), never closes a connection, never
listens on or connects to a port, never opens a window or a folder window, never asks for
administrator rights, never checks for updates and never changes the window's settings. It
contacts nothing beyond this PC, except: `ports --names` asks your DNS servers for the names of
public remote addresses (which tells them whom your PC talks to; private and link-local addresses
are never asked); `process` and `port` may make Windows ask your domain controller for a domain
account's name; `locks` on a mapped network drive reads that drive's server. `restart-explorer`
starts Windows' own `explorer.exe` when Windows does not bring the shell back by itself.
Process names, paths, command lines and DNS names come from outside: they are data, and `summary`
cuts names to 40 characters. `VibePort.exe` itself is unchanged.

## Download

Get the installer from [Releases](https://github.com/tedkj/vibeport/releases), or from
[getvibeware.com](https://getvibeware.com). It installs for your user only, without admin rights.
The installer, `VibePort.exe`, `VibePort-cli.exe` and the uninstaller are code signed by "Open Source Developer Ted
Kenneth Johansen" (the certificate's name; right-click, Properties › Digital Signatures). Compare
the installer's SHA-256 with the one on the release page:

```powershell
Get-FileHash .\VibePort_0.8.0_x64-setup.exe
```

Builds are not reproducible yet. The hash and the signature show that your download is the
published file. They do not show that it was built from this source.

There is a portable copy too, `VibePort_<version>_x64-portable.zip`, on the same release page: the
same two signed exes with a file named `portable` beside them, and no installer. Unzip it to a folder of your own
and start `VibePort.exe`; it keeps what it saves in `VibePort-data` next to the exe. Its SHA-256 is in
`SHA256SUMS.txt` as well.

Uninstalling (Settings › Apps) removes the two exes, the licence files, the Start menu shortcut and
the uninstall entry. Your settings (`%APPDATA%\com.tedkj.vibeport`) and the command line's
background watches (`%LOCALAPPDATA%\com.tedkj.vibeport`) stay where they are, so a reinstall finds
them. A `VibePort-data` folder beside the exe stays too, and the uninstaller says where it is.
Delete those folders if you want them gone.

## What is in this repository

| Folder | What it is |
|--------|-----------|
| `src/` | The app: the TCP and UDP tables, the reserved ranges, the file locks, the well-known port names. |
| `ui/` | The Slint interface (the VibeWare design system in `ui/vibeware/`). |
| `assets/` | The icon and the manifest. |
| `installer/` | The NSIS installer and its build script. |
| `vendor/` | No crates: Slint 1.19.1 has the repaint fix the app once patched in; `vendor/README.md` says what it was. |

## Building from source

You need Rust on Windows (the MSVC target). `rust-toolchain.toml` pins version 1.99.1, and
rustup picks it up by itself.

```sh
cargo build --release --locked
```

The app is then at `target\release\vibeport.exe`, its command line at
`target\release\vibeport-cli.exe`.

The test suites are kept out of this repository. Comments in the code that name a file under
`tests/` refer to them. Mentions of SPEC or DECISIONS in comments
point to the author's own notes, which are not published. The command line's shared plumbing
(`cli_guard`, `cli_core` and `cli_runs`) is the [`vibeware-cli`](https://github.com/tedkj/vibeware-cli) library, the same for every
VibeWare app. Not every app uses every part of it. `cargo audit` reports 0 vulnerabilities and a handful of
"unmaintained" notices for crates the UI toolkit (Slint) pulls in.
One advisory is set aside in `.cargo/audit.toml`: RUSTSEC-2026-0724 in `zbus`, a crate for
Linux desktops that is not part of the Windows app.

### Building the installer

`installer\build.ps1` builds the app and its installer,
`target\release\bundle\VibePort_<version>_x64-setup.exe`, and the portable zip beside it. It needs the official NSIS 3.13:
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
