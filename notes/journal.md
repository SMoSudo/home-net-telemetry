# Activity log

Times are given in Brussels time. The server runs on UTC
(one hour behind in winter), including in file names.

## 2026-12-21

### Late morning: getting the capture running

- First start of the capture service. The `ExecStart` line was cut off
  when pasting: tcpdump was running without a filter and writing to a
  stray file. `data/raw` stayed empty.
- Service rewritten in one block with `sudo tee`, `-U` option added.
  First valid capture file: `capture_20261221_101241.pcap`.
- Purge scheduled in root's crontab: every day at 4:00 UTC, captures
  older than two days are deleted.

### Late morning: first activities

- Uploaded photos to Nextcloud.
- Ubuntu updates.
- Music on Navidrome.
- `curl` to websites

### Afternoon

- Installed Glances.
- Installed Jellyfin.
- Music from my phone (Symfonium, a Navidrome client).

### Late afternoon / early evening

- Music.

### Evening and night

- No activity on my part. The server stayed on.

### Observations on the capture files

- The first file (`capture_20261221_101241.pcap`) is by far the largest
  of the day: 642 MB. It covers the period of the photo upload and the
  music.
- Other files from the afternoon and early evening are large
  (43 to 273 MB). Hypothesis: installations and music.
  To be checked with the silver and gold layers.
- At night, background traffic stays low: 0.2 to 0.5 MB per hour.
- One early-morning file stands out (6.8 MB), with no action on my part.
  Cause unknown, possibly an automated task. To be identified.

## 2026-12-22

### Morning: ingest.py and first sql query

- First run of `ingest.py`: refused twice.
  1. The capture files were owned by root (tcpdump started with `-Z root`).
     Fix: `-Z drarom` in the service, `chown` on the older files.
  2. tshark's AppArmor profile blocked reads from the project folder
     (denial visible in `journalctl -k`). Fix: local rule in
     `/etc/apparmor.d/local/tshark` for `data/`.
- Capture restarted under my user
  (`capture_20261222_084719.pcap`).
- First successful ingestion, then first SQL query on the bronze layer.

### What the first query shows

The ten most contacted domains, by number of connections opened (SNI).
The "Likely source" column is inferred from the domain names and still
needs to be confirmed.

| Domain | Connections | Likely source |
|---|---|---|
| mobile.events.data.microsoft.com | 986 | VS Code telemetry |
| github.com | 135 | CasaOS update checks |
| casaos.app | 135 | Same (identical counts) |
| api.crowdsec.net | 58 | CrowdSec |
| default.exp-tas.com | 40 | VS Code experiments |
| exp.individual.githubcopilot.com | 10 | VS Code Copilot extension |
| registry-1.docker.io | 8 | Docker image downloads |
| production.cloudfront.docker.com | 6 | Same |
| api.deezer.com | 5 | Navidrome (cover art, artist info) |
| api.snapcraft.io | 4 | Ubuntu Snap updates |

Finding: the most contacted domain is very likely my own code editor's telemetry. On its own, it opens more connections (986) than the other
eight domains in the top 10 combined (351).

These figures count connections opened, not data volumes.

### Planned action

- Turn off VS Code telemetry and experiments, disable Copilot,
  restart VS Code Server.
- Then check in the data that connections to
  mobile.events.data.microsoft.com disappear.

### Late morning: VS Code telemetry turned off

- Around 10:50 Brussels time (09:50 UTC): VS Code telemetry level set
  to off, feedback and edit stats unchecked, experiments disabled,
  Copilot extensions disabled, VS Code Server restarted on the host.
- To check tomorrow: no more connections to
  mobile.events.data.microsoft.com, default.exp-tas.com or
  githubcopilot.com after this time.

## 2026-12-23

- Morning: final ingestion, then capture service stopped and disabled.
  Ingested pcap files deleted; bronze Parquet files kept for the
  silver and gold layers.
- Telemetry check: - Direct check on the last capture file (not ingested), which covers a
  short VS Code session after the change: 2 connections to
  mobile.events.data.microsoft.com (versus 200 to 580 per hour during
  active sessions before), none to default.exp-tas.com or
  githubcopilot.com. Telemetry strongly reduced, not eliminated.
  Remaining source to identify (possibly an extension).

## 2026-12-28

### Afternoon: ingestion script refactored (away from the server)

- `src/hnt/ingest.py` rewritten into small named functions, edited
  directly on GitHub (no access to the server).
- Checked with py_compile and Ruff only. Not yet run against real
  captures: the capture service is stopped and data/raw is empty.
- Next time on the server: `git pull` first, then test the new script
  on two short captures before considering it validated.
