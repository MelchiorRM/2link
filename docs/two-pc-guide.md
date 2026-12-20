# Running 2Link on two PCs

A step-by-step guide to pairing two real PCs on the same network (same Wi-Fi or
switch) and chatting between them with the `2link` CLI (Phase 1, spec v0.1.5).

## 1. Get `2link` on each PC

### Download a prebuilt binary (no compiler needed)

Released versions: the
[Releases page](https://github.com/MelchiorRM/2link/releases) has `2link.exe`
(Windows x64) and `2link` (Linux x64) for each version, kept permanently.

Latest `main`:

Every CI run on `main` publishes release builds as artifacts:
`2link-windows-x64` (`2link.exe`, no runtime to install) and `2link-linux-x64`.
Open the repository's **Actions** tab, pick the latest green **CI** run on
`main`, and download the artifact from the bottom of the page. Or, with the
GitHub CLI:

```bash
# Works in bash and PowerShell; use -n 2link-linux-x64 for the Linux build.
gh run download -R MelchiorRM/2link -n 2link-windows-x64 $(gh run list -R MelchiorRM/2link -w CI -b main -s success -L 1 --json databaseId -q '.[0].databaseId')
```

Artifacts are kept for 90 days. On Linux, run `chmod +x 2link` after
downloading (artifacts don't keep file permissions). Then skip to step 2.

To build from source instead:

### Linux (native, not WSL)

```bash
sudo apt-get install -y $(sed 's/#.*//' requirements.txt)
git clone https://github.com/microsoft/vcpkg ~/vcpkg && ~/vcpkg/bootstrap-vcpkg.sh -disableMetrics
export VCPKG_ROOT=~/vcpkg                  # add to ~/.bashrc
git clone git@github.com:MelchiorRM/2link.git && cd 2link
cmake --preset release && cmake --build --preset release -j
./build/release/apps/cli/2link version
```

Run the `apt-get` line from inside the cloned repository, or install the packages
listed in [`requirements.txt`](../requirements.txt) by hand first.

### Windows (native)

Needs Visual Studio 2022, or the smaller Build Tools for Visual Studio 2022 (no
IDE), with the "Desktop development with C++" workload, and
Git. In a **Developer PowerShell for VS 2022**:

```powershell
git clone https://github.com/microsoft/vcpkg $HOME\vcpkg; & $HOME\vcpkg\bootstrap-vcpkg.bat -disableMetrics
$env:VCPKG_ROOT = "$HOME\vcpkg"
git clone git@github.com:MelchiorRM/2link.git; cd 2link
cmake --preset msvc
cmake --build --preset msvc-release
.\build\msvc\apps\cli\Release\2link.exe version
```

### WSL

By default WSL sits behind NAT, so the other PC cannot reach it. Either build
natively on Windows (recommended), or, on Windows 11, enable mirrored networking
in `%USERPROFILE%\.wslconfig` and run `wsl --shutdown`:

```ini
[wsl2]
networkingMode=mirrored
```

Discovery broadcasts may still not reach WSL; connect with `--host` (step 5).

## 2. Open the firewall on both PCs

2Link uses **TCP 47821** (connections) and **UDP 47820** (discovery).

- **Windows:** the first time `2link` listens, Windows asks whether to allow it.
  Allow it on **Private** networks, and make sure your network profile is
  Private, not Public.
- **Linux (ufw):**

  ```bash
  sudo ufw allow 47821/tcp && sudo ufw allow 47820/udp
  ```

## 3. Create an identity on each PC

```bash
2link id --name office-pc    # choose a name (saved; default: the host name)
2link id                     # prints the name, device ID and this PC's addresses
```

`Address:` is what the other PC uses to reach this one (virtual adapters such as
WSL or Hyper-V are left out). `ip -4 addr` (Linux) or `ipconfig` (Windows) show
the same.

Give the two PCs different names before pairing: a paired device keeps the name
it had when you paired, until you pair again.

## 4. Pair (once)

On **PC A**:

```bash
2link pair --listen
```

It prints the commands to run on the other PC, including A's addresses. On
**PC B**:

```bash
2link pair                 # lists devices with an open pairing window; pick A
2link pair 192.168.1.20    # or give A's address directly
```

`2link pair` without an address lists every device on the LAN that is running
`pair --listen` (name, device ID, address). If it finds none, the network blocks
broadcasts: use the address.

Both screens show a code such as `551 146`. **Check that both screens show the
same code**, then type `y` on each. Both print `Paired with "...".` A different
code on the two screens means someone is in the middle: answer `n`.

Check the result:

```bash
2link peers              # each PC lists the other
2link peers --scan       # also lists devices seen on the LAN: [paired], [pairing open]
```

## 5. Chat

On both PCs, name the other device (its name or the start of its device ID):

```bash
2link chat office-pc     # on B
2link chat laptop        # on A
```

Each side finds the other through discovery, and you should see
`Connected to "..."` within about 5 seconds. Type messages and press Enter;
`/quit` leaves. With 2link 0.3 or later on both PCs, transfers that are still
running pause when you leave and continue the next time you connect.

If discovery does not connect (WSL, or a router that blocks broadcast), point
one side at the other directly:

```bash
2link chat laptop --host 192.168.1.20
```

## 6. Things worth trying

- **Reconnection:** quit and run `chat` again; it reconnects without a code.
  Unplug the network cable or turn off Wi-Fi: after about 45 seconds it reports
  the disconnect, and it reconnects when the network returns.
- **Rejecting a pairing:** answer `n` on one side. Both sides abort and nothing
  is stored.
- **Identity-change warning:** on the second PC, create a fresh identity with
  the old name and pair again:

  ```bash
  2link pair --listen                                  # PC A
  2link pair 192.168.1.20 --data-dir /tmp/fake --name <B's old name>   # PC B
  ```

  PC A warns that it already trusts a different device with that name before
  you confirm.
- **Pairing window:** `pair --listen` closes after 5 minutes or after one
  successful pairing; pairing attempts at other times are refused.

## 7. Troubleshooting

| Symptom | Likely cause |
|---------|--------------|
| `Pairing failed: connection lost` or `timed out` right away | Firewall, wrong IP, or `pair --listen` is not running on the other PC |
| `pair` works but `chat` never says Connected | Discovery broadcast is blocked; use `--host` |
| `cannot listen on TCP port 47821` | Another `2link` is already running; add `--port 47900` here and `--host <ip>:47900` on the other PC |
| Mangled characters on Windows | Use Windows Terminal; 2link switches the console to UTF-8 |

## Where the data lives

| OS | Directory |
|----|-----------|
| Linux | `~/.local/share/2link` (or `$XDG_DATA_HOME/2link`) |
| Windows | `%LOCALAPPDATA%\2link` |

It holds the device key (`keys/`), the trust store (`trust-store.bin`) and the
name chosen with `--name` (`device-name`). Use
`--data-dir` to keep a separate identity, for example to run two instances on
one PC (each also needs its own `--port`). Deleting the directory gives the PC
a new identity, and every peer must pair with it again.
