# Running Radish on a RHEL 9, Ubuntu or Debian host

Radish ships as one container image: Node 24 plus FreeRADIUS 3.2.11, built from source, on a
`scratch` base. Nothing else is installed on the host. The distro packages you need are the
container runtime (`podman` or `docker`) and, if the host is a firewall, the port openings.

Distro FreeRADIUS packages are not used. RHEL 9 ships 3.0.x and Debian 12 ships 3.2.1, while
Radish generates a 3.2.11 configuration with the Blast-RADIUS settings.

| Host | Runtime from the distro | Service manager |
|---|---|---|
| RHEL 9 / Rocky 9 / Alma 9 | `dnf install -y podman` (4.4 or later, which has Quadlet) | systemd Quadlet |
| Ubuntu 24.04, Debian 13 | `apt-get install -y podman` | systemd Quadlet |
| Ubuntu 22.04, Debian 12 | `apt-get install -y docker.io` (Debian 12's podman 4.3 has no Quadlet) | `docker run --restart` |

The ports are UDP 1812 (RADIUS auth), UDP 1813 (accounting), TCP 49 (TACACS+, which is 4949
inside the container) and TCP 8080 (GUI/API; put it behind your HTTPS reverse proxy).

## 1. Common preparation (all distros)

```sh
sudo install -d -m 700 -o 65532 -g 65532 /var/lib/radish        # data: SQLite, certificates
sudo install -d -m 700 /etc/radish
sudo sh -c 'umask 077; cat > /etc/radish/radish.env' <<EOF
RADISH_SECRET_KEY=$(openssl rand -hex 32)
RADISH_SETUP_TOKEN=$(openssl rand -hex 12)
RADISH_SEED=enterprise
RADISH_PUBLIC_URL=https://radish.example.com
EOF
sudo cat /etc/radish/radish.env    # keep RADISH_SECRET_KEY in your password safe: it decrypts every shared secret
```

- `RADISH_SEED` can be `lab` (every vendor), `enterprise` (F5, Palo Alto, Panorama, Check Point,
  RHEL, Proxmox), `f5-waf`, or `none`.
- Leave `RADISH_SECURE_COOKIES` at its default (`true`) behind HTTPS. Set it to `false` only for
  a lab where you browse to `http://host:8080`.

## 2a. RHEL 9 / Rocky / Alma, and Ubuntu 24.04 / Debian 13 (Podman Quadlet)

```sh
sudo dnf install -y podman          # RHEL family
# sudo apt-get update && sudo apt-get install -y podman    # Ubuntu 24.04 / Debian 13

sudo tee /etc/containers/systemd/radish.container >/dev/null <<'EOF'
[Unit]
Description=Radish AAA policy server
After=network-online.target
Wants=network-online.target

[Container]
Image=ghcr.io/roobir/radish:0.1.7
ContainerName=radish
EnvironmentFile=/etc/radish/radish.env
Volume=/var/lib/radish:/data:Z
PublishPort=1812:1812/udp
PublishPort=1813:1813/udp
PublishPort=49:4949/tcp
PublishPort=8080:8080/tcp
HealthCmd=/usr/local/bin/node /app/src/healthcheck.js
HealthInterval=30s

[Service]
Restart=always

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl start radish
sudo journalctl -u radish -f        # look for "GUI on :8080, TACACS+ on :4949, RADIUS on :1812/1813"
```

The `:Z` on the volume relabels the data directory for SELinux, which RHEL needs. On Ubuntu and
Debian it does nothing.

## 2b. Ubuntu 22.04 / Debian 12 (Docker)

```sh
sudo apt-get update && sudo apt-get install -y docker.io
sudo docker run -d --name radish --restart unless-stopped \
  --env-file /etc/radish/radish.env -v /var/lib/radish:/data \
  -p 1812:1812/udp -p 1813:1813/udp -p 49:4949/tcp -p 8080:8080/tcp \
  ghcr.io/roobir/radish:0.1.7
sudo docker logs -f radish
```

## 3. Host firewall

```sh
# RHEL family (firewalld)
sudo firewall-cmd --permanent --add-port=1812-1813/udp --add-port=49/tcp --add-port=8080/tcp && sudo firewall-cmd --reload
# Ubuntu / Debian (ufw, if enabled)
sudo ufw allow 1812:1813/udp && sudo ufw allow 49/tcp && sudo ufw allow 8080/tcp
```

Allow 8080 only from your reverse proxy or admin network, and allow 1812/1813/49 only from the
devices' management addresses.

## 4. First sign-in

Open the GUI and enter the `RADISH_SETUP_TOKEN` from `/etc/radish/radish.env` to create the first
superadmin. Set **Settings › Server address** to the address the devices use to reach Radish.
Every per-device configuration snippet is filled in from that setting.

## Upgrades and backups

- **Upgrade:** change the image tag (Quadlet: edit `Image=`, then `daemon-reload` and `restart`;
  Docker: `docker rm -f radish`, then run again with the new tag). The database migrates itself on
  start.
- **Backup:** `/var/lib/radish` plus `/etc/radish/radish.env`. Without the secret key the stored
  shared secrets and bind passwords cannot be decrypted.
- **Policy as code:** Administration › Export gives a JSON export without secrets, which you can
  review in git and import elsewhere.
