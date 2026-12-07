# ProtonVPN Wireguard Configuration Downloader

A tool to automatically download wireguard configuration files for all available VPN servers from ProtonVPN.

**NOTE**
The generated wireguard configuration files are to be used in Linux environments only.

## Environment Variables

- `USERNAME`: username for connnecting to ProtonVPN account.
- `PASSWORD`: password for connnecting to ProtonVPN account.
- `WORKDIR`: location to store configuration files. (default: /data)
- `WIREGUARD_PORT`: Port of the wireguard configuration files (default: 51820).This allows to choose the wireguard port for the configuration files rather than leaving it to the ProtonVPN library which often defaults to the first available port in the session object.
- `PROTONVPN_APP_VERSION`: version reported to Proton's API (default: `6.3.0`, matching the current `proton-vpn-api-core` release). Set this to a newer version if Proton starts rejecting requests with `This version of the app is no longer supported`.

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
