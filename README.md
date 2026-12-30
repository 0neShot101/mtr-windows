<p align="center">
  <img src="assets/logo.png" alt="mtr-windows logo" width="200">
</p>

<h1 align="center">mtr-windows</h1>

<p align="center">
  The network tool mtr (traceroute and ping in one) as a native Windows program that also explains in plain words where a problem is.
</p>

<p align="center">
  <a href="https://github.com/0neShot101/mtr-windows/actions/workflows/ci.yml"><img src="https://github.com/0neShot101/mtr-windows/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <a href="https://github.com/0neShot101/mtr-windows/releases/latest"><img src="https://img.shields.io/github/v/release/0neShot101/mtr-windows" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/licence-GPL--2.0--only-blue" alt="Licence: GPL-2.0-only"></a>
</p>

```console
> mtr -r -n -c 100 -i 0.5 1.1.1.1
HOST: my-pc                         Loss%   Snt   Last   Avg  Best  Wrst StDev
  1.|-- 192.0.2.1                  54.00%   100    0.7   0.7   0.5   1.0   0.1
  2.|-- 192.0.2.2                  46.00%   100    1.4   1.5   1.2   1.8   0.1
  3.|-- 198.51.100.1                0.00%   100   17.0  13.3   7.4  35.0   3.9
  4.|-- 198.51.100.14               0.00%   100    9.0  13.1   7.4  32.7   3.6
  5.|-- 198.51.100.33               3.00%   100   28.0  12.9   7.4  28.0   3.5
  6.|-- 198.51.100.58               0.00%   100   16.0  17.6   9.0 137.4  17.7
  7.|-- 198.51.100.97               0.00%   100   17.5  16.2  11.0  40.7   4.0
  8.|-- 198.51.100.130              0.00%   100   15.7  16.2  11.0  27.8   3.2
  9.|-- ???                       100.00%   100    0.0   0.0   0.0   0.0   0.0
 10.|-- 203.0.113.20                0.00%   100   14.9  15.9   9.9  32.9   3.3
 11.|-- 203.0.113.45                0.00%   100   14.8  18.9  12.0  42.9   5.0
 12.|-- 1.1.1.1                     0.00%   100   13.0  15.4  10.4  28.0   3.3

Diagnosis:
  [~] Hop 1 (192.0.2.1) did not respond to 54% of probes. The destination shows
      no corresponding loss. ICMP rate limiting or deprioritization is likely.
      No end-to-end impact observed. (high confidence)
  [~] Hop 2 (192.0.2.2) did not respond to 46% of probes. Subsequent hops show
      no corresponding loss. ICMP rate limiting or deprioritization is likely.
      No end-to-end impact observed. (high confidence)
  [~] Hop 9 never answers but traffic passes it; this is normal.
  [+] No problems found: 0% loss in 100 probes, 15.4 ms average to the
      destination. (high confidence)
```

These are real measurements. The computer name and the router addresses are replaced, the start time is left out and long lines are wrapped.

Two routers here lose about half of the probes, which looks alarming. The diagnosis says why it is not: every probe to the destination was answered.

## What it adds to mtr

- **A diagnosis.** It names the hop where a problem starts, says whether that is your network, your provider or the destination, and gives a confidence level.
- **Patterns over time.** It recognises loss bursts, outages, congestion, latency spikes, route changes and provider changes.
- **Colour and markers** for values that matter. Slow or silent routers that do no harm are not shown as faults.
- **Percentiles** (P50, P95 and P99) next to average, best and worst.
- **Several targets at once**, with a comparison that shows what the affected ones have in common.
- **An HTML report** in a single file to attach to a support ticket.
- **Background logging** with log rotation, to catch faults that come and go.
- **Monitoring** with one line of output and exit codes in the Nagios plugin format.

It needs neither Cygwin nor administrator rights.

## Install

Requires Windows 10 or later, x64. TCP mode (`-T`) requires Windows 10 version 2004 or later.

Paste this into PowerShell or Command Prompt:

```powershell
powershell -ExecutionPolicy Bypass -Command "irm https://raw.githubusercontent.com/0neShot101/mtr-windows/main/scripts/install.ps1 | iex"
```

Then open a **new** window and run `mtr 1.1.1.1`. To update, run the same command again.

The [script](scripts/install.ps1) downloads the latest release, compares it with its checksum, copies `mtr.exe` to `%LOCALAPPDATA%\Programs\mtr-windows` and adds that folder to your user PATH. `-ExecutionPolicy Bypass` is there because Windows blocks scripts by default; it applies to this one command only.

### From the zip file

1. Download `mtr-windows-<version>-x64.zip` from [Releases](https://github.com/0neShot101/mtr-windows/releases/latest) and extract the whole zip.
2. Open PowerShell in the extracted folder and run:

   ```powershell
   powershell -ExecutionPolicy Bypass -File install.ps1
   ```

3. Open a **new** PowerShell or Command Prompt window and run `mtr 1.1.1.1`.

Windows may warn about `mtr.exe` because it is not signed. Each release has a `.sha256` file to compare with the output of `Get-FileHash` for the zip.

You can also run `mtr.exe` from any folder without installing it.

### From source

You need Rust 1.88 or later and the Visual Studio C++ build tools.

```powershell
git clone https://github.com/0neShot101/mtr-windows
cd mtr-windows
./scripts/build.ps1 -Install
```

If Windows blocks the script, use `powershell -ExecutionPolicy Bypass -File scripts\build.ps1 -Install`. Without `-Install`, the script only builds `target\release\mtr.exe`.

### Uninstall

This removes `mtr.exe` and the PATH entry:

```powershell
powershell -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create((irm https://raw.githubusercontent.com/0neShot101/mtr-windows/main/scripts/install.ps1))) -Uninstall"
```

If you have the zip file or the source, you can run its `install.ps1` with `-Uninstall` instead.

## Usage

Open the live screen, which updates until you press `q`:

```powershell
mtr example.com
```

Print a report after 10 rounds instead:

```powershell
mtr -r -c 10 example.com
```

Print a wide report with host names, addresses and AS numbers (the networks that own the routers):

```powershell
mtr -r -w -b -z example.com
```

Use TCP to port 443, for destinations that do not answer ping:

```powershell
mtr -T -P 443 example.com
```

Use UDP:

```powershell
mtr -u example.com
```

Show percentiles instead of the usual columns:

```powershell
mtr -o "LS BPQTW" example.com
```

Print JSON that includes the diagnosis:

```powershell
mtr -j --diagnosis always example.com
```

`mtr --help` lists all options. Options that you always want can go into the `MTR_OPTIONS` environment variable.

The live screen shows the diagnosis by default. A text report shows it when it is printed to a terminal; add `--diagnosis always` when you save the report to a file.

### Keys on the live screen

| Key | Action |
|---|---|
| `h` | Show all keys |
| `d` | Switch between the table and three kinds of graph |
| `j` | Switch between latency, jitter and percentile columns |
| `a` | Show or hide the diagnosis |
| `n` | Switch between host names and addresses |
| `z` | Show or hide AS numbers |
| `t`, `u` | Switch between ICMP and TCP, or ICMP and UDP |
| `p`, Space | Pause, resume |
| `r` | Restart the statistics |
| `w` | Save an HTML report in the current folder |
| Tab, `1` to `9` | Select another target |
| `+`, `-`, Up, Down | Scroll through the hops |
| Page Up, Page Down | Scroll through the diagnosis |
| `q` | Quit |

### Markers

The live screen marks hops, and the diagnosis marks each line:

| Marker | Meaning |
|---|---|
| `~` | Harmless, or only a note |
| `!` | Warning |
| `X` | Critical |

A hop without a marker is fine. In the diagnosis, `+` marks a good result.

## How to read the diagnosis

**Loss at one router is usually harmless.** Many routers limit how many probes they answer while they forward other traffic normally. If a router really dropped traffic, the hops after it would show the loss too. mtr-windows therefore calls a value a problem only if it continues on every later hop that answers.

**Confidence** says how well the measurements support a statement:

- **High:** at least 30 probes, and the result is clear.
- **Medium:** only one of the two is true.
- **Low:** fewer than 30 probes, and the result is close to the limit. Such a finding is never rated critical.

Loss and latency are not judged before 10 probes. A longer run, such as `-c 100`, gives a more certain answer.

**A burst** is a run of at least 3 lost probes that chance would hardly produce. It points to short dropouts, such as Wi-Fi drops or rerouting, rather than to a link that is always overloaded. If at least the last 5 probes are lost in this way, or are the only losses, the diagnosis says that the destination stopped answering.

**Congestion** means that at least half of the replies, overall or recently, take 30 ms or more longer than the best one. If only a few replies are slow, the diagnosis reports latency spikes instead.

**A route change** means that a different router answers at a hop and keeps answering. Routers that take turns are load balancing and are not reported as a change. If the new route uses another network, the diagnosis names the old and new AS numbers. A route change is a note, not a fault.

## HTML report

```powershell
mtr --html report.html -c 100 example.com
```

This prints the text report and also saves `report.html`. The file starts with the fault, the hop where it begins and the network that owns it. The diagnosis, a latency chart, all hops and the raw data follow. It has no scripts and loads nothing from the network. On the live screen, press `w` to save the current state.

<p align="center">
  <img src="assets/screenshot-html-report.png" alt="HTML report with verdict, diagnosis, latency chart and hop table" width="720">
</p>

The names, addresses and measurements in this picture are made up.

## Several targets

```powershell
mtr 1.1.1.1 8.8.8.8 example.com
```

The live screen shows an overview of all targets and the hops of the selected one. For a report, add `--parallel`:

```powershell
mtr -r --parallel 1.1.1.1 8.8.8.8 example.com
```

The comparison helps to locate a fault. If only one target has problems, your local network is unlikely to be the cause. If all of them have problems that start at the same hop, it names that hop. Without `--parallel`, reports run one after another and are not compared.

## Logging in the background

```powershell
mtr --background --log C:\logs\mtr 1.1.1.1 8.8.8.8
```

mtr then runs without a window until you stop it, sign out or restart the computer. You can close the terminal. Stop it with the same folder:

```powershell
mtr --stop C:\logs\mtr
```

About once a minute, `mtr.log` gets one line per target with the status, the reason and the numbers for that minute. If there is a problem or the route changed, the hops and the diagnosis follow, so you can see later where the fault was. While there is no network, mtr keeps trying.

| Option | Meaning |
|---|---|
| `--log FOLDER` | Folder for the logs; it is created if needed |
| `--background` | Run without a window. Leave it out to log until you press Ctrl+C |
| `--log-size MEGABYTES` | Start a new file at this size (default 10) |
| `--log-files NUMBER` | Old files to keep (default 5). `mtr.1.log` is the newest of them |
| `-c ROUNDS` | Rounds per record (default 60) |
| `-j` | Write one JSON document per line to `mtr.jsonl` instead |

After each record, mtr waits up to 5 seconds for late answers before it goes on; `-G` changes that. Each folder can have only one mtr. A route change is noticed only if it happens within a record, not between two.

## Monitoring

```powershell
mtr --check -c 30 example.com
```

`--check` prints one line per target in the Nagios plugin format and sets the exit code to the worst result. With `--parallel`, a comparison line follows.

| Exit code | Meaning |
|---|---|
| 0 | No fault found |
| 1 | Warning |
| 2 | Critical |
| 3 | Too little data, or mtr itself failed |

Use at least 10 rounds (`-c 10`, the default). With fewer, a destination that answers normally gives exit code 3. For programs that need more detail, use `-j --diagnosis always`.

Without `--check`, the exit code is 0 on success and 1 on an error, whatever the diagnosis says. Ctrl+C during a report prints the results so far and exits with 130.

## Differences from the original mtr

- MPLS labels (`-e`) are not available, because Windows discards that data.
- Windows may ignore the type of service (`-Q`).
- SCTP (`-S`), packet marks (`-M`) and the GTK window (`-g`) are not available.
- TCP probes wait at most 3 seconds for an answer, even if `-Z` is higher.
- `-u` cannot be combined with both `-P` and `-L`.
- The live screen traces all given targets, not only the first.

## Privacy

- **Host names:** mtr asks your DNS server for the names of the routers on the way. `-n` prevents this.
- **AS numbers:** with `-z` or `-y`, for an HTML report, or after a route change, mtr sends router addresses through DNS to `origin.asn.cymru.com` (IPv6: `origin6.asn.cymru.com`). `-n` prevents the lookups for reports and route changes, but not those you request with `-z` or `-y`.
- **The `n` key** only hides host names on the screen. Start mtr with `-n` to prevent the lookups.
- **Reports and logs:** text, JSON, XML and HTML reports contain your computer's name and the addresses of the routers on the way, including those in your own network. HTML reports also contain your computer's local address. Check a report before you publish it.

## Releasing

1. Change `version` in `Cargo.toml`.
2. Run `cargo check`, which updates the version in `Cargo.lock`.
3. Commit both files and push to `main`.

The release workflow runs the checks, builds the zip and creates the release with the tag `v<version>`. If that tag already exists, it does nothing.

## Licence and origin

mtr-windows is free software under the [GNU General Public License, version 2](LICENSE). It comes without any warranty.

It is based on [mtr](https://github.com/traviscross/mtr), copyright (C) 1997, 1998 Matt Kimball, with later work by Roger Wolff and many contributors. The source files that follow the original code name their origin and its copyright holders.

This is an unofficial port. It is not affiliated with or endorsed by the authors of mtr.
