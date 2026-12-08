# ProtonVPN Wireguard Configuration Downloader

A tool to automatically download wireguard configuration files for all available VPN servers from ProtonVPN.

**NOTE**
The generated wireguard configuration files are to be used in Linux environments only.

## Environment Variables

- `USERNAME`: username for connecting to the ProtonVPN account.
- `PASSWORD`: password for the ProtonVPN account.
- `WORKDIR`: location to store configuration files (default: `/data`).
- `WIREGUARD_PORT`: port written into the WireGuard configuration files (default: `51820`). This lets you choose the WireGuard port rather than leaving it to the ProtonVPN library, which often defaults to the first available port in the session object. The run fails if the port is not one Proton offers for the account.
- `WIREGUARD_DNS`: resolver(s) written into the generated `[Interface]` section (default: `10.2.0.1`, Proton's own resolver, the same as in configs downloaded from account.protonvpn.com).
- `WIREGUARD_KEY_DIR`: where the WireGuard key and its certificate are stored between runs (default: `$WORKDIR/.wireguard-key`). Keep this directory on a persistent volume; see [WireGuard key and certificate](#wireguard-key-and-certificate).
- `WIREGUARD_DEVICE_NAME`: name the key is registered under in the Proton account, shown under Downloads → WireGuard configuration on account.protonvpn.com (default: `protonvpn-wireguard-config-downloader`).
- `WIREGUARD_CERT_DURATION_DAYS`: validity of the key's certificate, in days (default: `365`).
- `WIREGUARD_CERT_RENEW_DAYS`: renew the certificate when it has fewer than this many days left (default: `30`).
- `WIREGUARD_NETSHIELD`: NetShield level for the key: `0` off, `1` block malware, `2` block malware, ads and trackers (default: `0`). Only takes effect with `WIREGUARD_DNS=10.2.0.1`.
- `PROTONVPN_APP_VERSION`: ProtonVPN Linux version to report to Proton's API (default: `6.3.0`). Proton rejects outdated clients, so bump this if the API refuses requests.
- `DEBUG`: set to a truthy value to enable debug logging.

## WireGuard key and certificate

Proton only accepts WireGuard keys that it has certified. The downloader creates its own key and requests a *persistent* certificate for it, which is the same kind account.protonvpn.com issues for configs you download there. That certificate is not tied to the login session, so the configs keep working after the downloader logs out.

The key is created on the first run and reused afterwards. The certificate is only requested again when it is close to expiry (see `WIREGUARD_CERT_RENEW_DAYS`). Each new key adds a device entry to the Proton account, so keep `WIREGUARD_KEY_DIR` on a persistent volume. If the directory is lost, the next run creates a new key; configs made with the old key keep working until their certificate expires, and the old entry can be removed from the account page.

The directory holds the private key (`ed25519_sk.pem`) and the certificate (`certificate.json`), both readable only by their owner.

## Usage

The image is published to the GitHub Container Registry by the
[`docker-publish`](.github/workflows/docker-publish.yaml) workflow:

- pushes to `main` publish the `dev` tag;
- `v*.*.*` tags publish the version tags (`1.2.3`, `1.2`, `1`), `latest`, and the
  short commit SHA.

- Pull the image
  ```sh
  docker pull ghcr.io/elfkuzco/protonvpn-wireguard-config-downloader:latest
  ```
- Build the image locally
  ```sh
  docker build -t protonvpn-wireguard-config-downloader .
  ```
- Download the configuration files
    ```sh
    docker run --rm -it -e USERNAME=abcd@efg -e PASSWORD=pa55word -v ./proton:/data protonvpn-wireguard-config-downloader protonvpn-wireguard-configs
    ```
- To see all the supported flags
    ```sh
    docker run --rm -it -e USERNAME=abcd@efg -e PASSWORD=pa55word -v ./proton:/data protonvpn-wireguard-config-downloader
    ```

### Options

- `--features <list>`: only keep servers that have **all** the listed features.
- `--exclude-features <list>`: drop servers that have any of the listed features (default: `secure-core,tor`).
- `--threshold <0-100>`: only keep servers whose load is at or below the score (lower is better, default: `100`).
- `--list`: print the server names instead of writing configuration files.
- `--no-clean`: keep existing `*.conf` files in `WORKDIR` instead of removing them before saving (default: stale files are removed).

Supported features: `secure-core`, `tor`, `p2p`, `streaming`, `ipv6`.

> [!NOTE]
> Existing `*.conf` files in `WORKDIR` are removed before a new set is written so
> that stale files (with an expired certificate or a different keypair) are never
> mixed with the new ones. Use `--no-clean` to disable this.
