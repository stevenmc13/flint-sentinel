# Flint 3 (GL-BE9300) Security Hardening Checklist

Run `./scripts/audit_router.sh` first so we can tailor these exact settings to your router's current configuration.

## 1. Router Admin & SSH Lockdown
- [ ] Use a dedicated SSH key (`~/.ssh/flint3_sentinel_ed25519`) in `/etc/dropbear/authorized_keys`.
- [ ] Once key login is verified, disable SSH password authentication (`PasswordAuth=off`, `RootPasswordAuth=off`) in LuCI (`System -> Administration -> SSH Access`) or UCI.
- [ ] Confirm WAN remote administration (HTTP/HTTPS/SSH on WAN) is disabled.
- [ ] Restrict SSH and Admin UI access to the trusted LAN only (never accessible from Guest/IoT/Kid VLANs).
- [ ] Place the Flint 3 where the physical reset button and Ethernet ports aren't casually accessible.

## 2. Internal Network Segmentation (Highest Impact Against Internal Probing)
- [ ] Put family/trusted devices (work laptops, phones, NAS, this Mac) on the primary Trusted LAN.
- [ ] Put IoT devices and/or untrusted/unmanaged devices on isolated Guest or VLAN subnets with **AP/Client Isolation** enabled.
- [ ] Add firewall rules dropping traffic from isolated VLANs to:
  - Trusted LAN subnet
  - Router management ports (22, 80, 443, 3000) while allowing only DHCP (67/68) and DNS (53).

## 3. Anti-Bypass DNS & Domain Filtering
- [ ] Enable AdGuard Home to handle all client requests (so per-client IPs appear in query logs).
- [ ] Force/redirect all outbound LAN UDP/TCP port 53 traffic to the Flint 3 (prevents hardcoding `8.8.8.8` or `1.1.1.1`).
- [ ] Block outbound DNS-over-TLS (TCP port 853) from untrusted/kid devices.
- [ ] Enable a DoH (DNS-over-HTTPS) blocker list in AdGuard Home + firewall blocklist for major DoH resolver IPs.
- [ ] Optionally block or alert on unapproved VPN ports (WireGuard/OpenVPN) from specific client groups if required.

## 4. Telemetry for Flint Sentinel
- [ ] Configure remote syslog forwarding on the Flint 3 pointing to your Flint Sentinel host (`UDP 5514`).
- [ ] Enable firewall logging for rejected/dropped packets on sensitive zones (especially cross-VLAN probes and router-input drops).
