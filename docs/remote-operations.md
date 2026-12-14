# Remote Server Operations & Upgrade Guide

This guide covers day-to-day management, remote upgrades, backups, TLS renewal, and headless maintenance when running **Flint Sentinel** on a dedicated always-on Linux/Ubuntu server (for example, a repurposed laptop at `192.168.8.100`).

> Replace `<user>` and `<server-ip>` below with your server username and LAN IP (e.g. `192.168.8.100`).

---

## 1. Handy SSH Config Shortcut (Optional)

Add a host alias to `~/.ssh/config` on your main computer so you don't need to type IPs or usernames:

```sshconfig
Host flint-server
  HostName 192.168.8.100
  User <user>
  IdentityFile ~/.ssh/id_rsa

Host flint3
  HostName 192.168.8.1
  User root
  IdentityFile ~/.ssh/flint3_sentinel_ed25519
```

With that in place, `ssh flint-server` connects straight to your Ubuntu host and `ssh flint3` connects to your router.

---

## 2. Daily Service & Log Commands

Flint Sentinel runs as a `systemd --user` service (`flint-sentinel.service`) with `Linger=yes` so it starts automatically on boot even before anyone logs into the desktop.

```bash
# Check service status + recent error/app logs
ssh flint-server "cd ~/flint-sentinel && ./scripts/install_service.sh --status"

# Restart the service (e.g. after editing .env or pulling updates)
ssh flint-server "cd ~/flint-sentinel && ./scripts/install_service.sh --restart"

# Start / stop directly via systemd
ssh flint-server "systemctl --user stop flint-sentinel.service"
ssh flint-server "systemctl --user start flint-sentinel.service"

# Follow live logs in real time (Ctrl+C to exit)
ssh flint-server "tail -f ~/flint-sentinel/data/logs/sentinel.err.log"

# View systemd journal entries for the service
ssh flint-server "journalctl --user -u flint-sentinel.service -n 80 --no-pager"

# Verify listening ports (HTTPS :8080 and Flint 3 Syslog UDP :5514)
ssh flint-server "ss -tulnp | grep -E ':8080 |:5514 '"
```

---

## 3. Upgrading Remotely

### Option A: Upgrade from Git (Recommended)

After pushing your changes from your development machine to GitHub, run this single command from your Mac/PC to pull, update dependencies, run the full unit test suite, and restart the service only if all tests pass:

```bash
ssh flint-server "set -e
  cd ~/flint-sentinel
  git pull --ff-only
  .venv/bin/pip install -r backend/requirements.txt -q
  .venv/bin/python -m unittest discover -s tests -v
  ./scripts/install_service.sh --restart
  ./scripts/install_service.sh --status"
```

> **Note:** If your remote repo uses SSH (`git@github.com:...`), either switch the server's remote to HTTPS (`git remote set-url origin https://github.com/<owner>/flint-sentinel.git`) or add a read-only deploy key on the server.

### Option B: Push Local Changes Directly via `rsync` (No Git Push Needed)

To deploy uncommitted local edits from your Mac straight to the server without touching the server's `.env`, `.venv`, database, TLS certs, or logs:

```bash
rsync -az \
  --exclude '.venv' \
  --exclude '.env' \
  --exclude 'data/sentinel.db*' \
  --exclude 'data/certs' \
  --exclude 'data/logs' \
  --exclude '__pycache__' \
  --exclude '*.pyc' \
  --exclude '.DS_Store' \
  ./ flint-server:~/flint-sentinel/

ssh flint-server "set -e && cd ~/flint-sentinel && .venv/bin/python -m unittest discover -s tests -v && ./scripts/install_service.sh --restart"
```

### Quick Rollback

If an upgrade misbehaves, roll back to the previous commit and restart:

```bash
ssh flint-server "cd ~/flint-sentinel && git log -n 5 --oneline"
ssh flint-server "cd ~/flint-sentinel && git checkout <previous-commit-sha> && ./scripts/install_service.sh --restart"
```

---

## 4. One-Liner Health Check

Run this anytime to verify the service, live DNS polling, live Flint 3 syslog ingestion, disk space, and memory usage in one shot:

```bash
ssh flint-server "
  echo '=== SERVICE & LINGER ==='
  systemctl --user is-active flint-sentinel.service
  loginctl show-user \$USER -p Linger
  echo '=== DB & TELEMETRY FRESHNESS ==='
  cd ~/flint-sentinel && .venv/bin/python -c \"
import sqlite3, os
c = sqlite3.connect('data/sentinel.db').cursor()
print('devices:', c.execute('select count(*) from devices').fetchone()[0])
print('latest_dns:', c.execute('select max(ts) from dns_events').fetchone()[0])
print('latest_syslog:', c.execute('select max(ts) from syslog_events').fetchone()[0])
print('db_mb:', round(os.path.getsize('data/sentinel.db') / (1024*1024), 1))
\"
  echo '=== SYSTEM RESOURCES ==='
  uptime
  df -h / | tail -n 1
  free -h | head -n 2
"
```

Check HTTPS reachability from your Mac/PC:

```bash
curl -sk https://<server-ip>:8080/api/auth/status
```

---

## 5. Backups & Restore

### Safe Online SQLite Backup

Flint Sentinel uses SQLite in **WAL (Write-Ahead Logging)** mode. Never back up `data/sentinel.db` with a plain `cp` while the service is running—use SQLite's online backup API so the snapshot is atomic and consistent:

```bash
# Create a consistent online backup on the server
ssh flint-server "cd ~/flint-sentinel && .venv/bin/python -c \"
import sqlite3
src = sqlite3.connect('data/sentinel.db', timeout=30)
dst = sqlite3.connect('data/sentinel-backup.db')
with dst:
    src.backup(dst)
dst.close(); src.close()
print('Backup complete')
\""

# Copy the backup down to your local machine and remove the remote temp copy
scp flint-server:~/flint-sentinel/data/sentinel-backup.db ./sentinel-backup-$(date +%Y%m%d).db
ssh flint-server "rm -f ~/flint-sentinel/data/sentinel-backup.db"
```

Also keep an offline backup of:
- `~/flint-sentinel/.env` (router credentials, dashboard `AUTH_PASSWORD`, notification tokens)
- `~/.ssh/flint3_sentinel_ed25519` (Flint 3 SSH key)

### Restoring a Database Backup

```bash
ssh flint-server "systemctl --user stop flint-sentinel.service"
scp ./sentinel-backup-YYYYMMDD.db flint-server:~/flint-sentinel/data/sentinel.db
ssh flint-server "rm -f ~/flint-sentinel/data/sentinel.db-wal ~/flint-sentinel/data/sentinel.db-shm && systemctl --user start flint-sentinel.service"
```

---

## 6. TLS Certificate & IP Maintenance

### Inspect or Renew the Self-Signed HTTPS Certificate

Certificates generated by `generate_tls_cert.sh` are valid for **825 days**. To check expiry and Subject Alternative Names (SANs):

```bash
ssh flint-server "openssl x509 -in ~/flint-sentinel/data/certs/sentinel.crt -noout -dates -ext subjectAltName"
```

To regenerate (for example, before expiry or if the server's LAN IP changes):

```bash
ssh flint-server "cd ~/flint-sentinel && ./scripts/generate_tls_cert.sh <server-ip> --force && ./scripts/install_service.sh --restart"
```

### Keep the Server IP Static & Syslog Aligned

1. Ensure the server has a **DHCP Static Lease** on the Flint 3 so its LAN IP never changes.
2. If you ever change the server's IP, update Flint 3 remote syslog forwarding so logs follow it:
   ```bash
   ssh flint3 "uci set system.@system[0].log_ip='<new-server-ip>' && uci commit system && /etc/init.d/log restart"
   ```
   And update `ufw` on the server if needed.

---

## 7. Headless Ubuntu Laptop Maintenance

### Lid-Close & Sleep Prevention

To keep a repurposed laptop awake 24/7 with the lid closed:

```bash
# Verify logind lid-switch override is in place
ssh flint-server "cat /etc/systemd/logind.conf.d/99-ignore-lid.conf"
```

Expected contents:

```ini
[Login]
HandleLidSwitch=ignore
HandleLidSwitchExternalPower=ignore
HandleLidSwitchDocked=ignore
IdleAction=ignore
```

If Ubuntu Desktop (GNOME) is installed, also keep GNOME idle suspend disabled:

```bash
ssh flint-server "gsettings set org.gnome.settings-daemon.plugins.power sleep-inactive-ac-type 'nothing'"
ssh flint-server "gsettings set org.gnome.settings-daemon.plugins.power sleep-inactive-battery-type 'nothing'"
```

### Battery Health (Always-Plugged-In Laptop)

Holding an older laptop battery at 100% 24/7 accelerates swelling/wear. Check whether your laptop supports a hardware charge threshold (common on ThinkPad, Dell, ASUS, HP, and newer kernels):

```bash
ssh flint-server "ls /sys/class/power_supply/BAT*/charge_control_end_threshold 2>/dev/null || echo 'Not exposed via sysfs'"
```

If supported, you can cap charging at 80% (via BIOS/UEFI setting, `tlp`, or writing `80` to `charge_control_end_threshold` via a systemd tmpfiles/udev rule).

### Ubuntu Security Updates & Reboot Checks

```bash
# Check if a kernel/library update requires a reboot
ssh flint-server "[ -f /var/run/reboot-required ] && cat /var/run/reboot-required || echo 'No reboot required'"

# Apply OS security patches (run interactively on the server or with ssh -t)
ssh -t flint-server "sudo apt update && sudo apt upgrade -y && sudo apt autoremove -y"
```

Because `Linger=yes` and `flint-sentinel.service` are enabled, rebooting the Ubuntu server brings Flint Sentinel back up automatically within a few seconds—no desktop login required.

### Database Growth & Disk Hygiene

Flint Sentinel automatically runs daily retention cleanup and SQLite `VACUUM`, and you can also trigger cleanup on demand from the dashboard under **Settings → Database Maintenance**. Check disk usage remotely with:

```bash
ssh flint-server "du -sh ~/flint-sentinel/data/* && df -h /"
```

---

## 8. Firewall (`ufw`) & Safe Off-Network Access

### Host Firewall (`ufw`)

Keep the Ubuntu firewall scoped strictly to your LAN and router:

```bash
ssh -t flint-server "sudo ufw status verbose"
```

Recommended rules (if `ufw` is active):
- `22/tcp` — SSH from `192.168.8.0/24`
- `8080/tcp` — Flint Sentinel HTTPS UI from `192.168.8.0/24`
- `5514/udp` — Flint 3 remote syslog from `192.168.8.1` only

### Accessing Flint Sentinel Away From Home

**Never port-forward TCP `8080` directly to the public internet.** Instead, access `https://<server-ip>:8080` privately via either:
- **Flint 3's built-in WireGuard VPN Server** (connect from your phone/laptop → browse to `https://<server-ip>:8080`), or
- **Tailscale** installed on the Ubuntu server (and optionally on the Flint 3), keeping port `8080` completely unreachable from the public internet.
