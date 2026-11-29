# Device-owned WireGuard keys and encrypted device pairs

Each device generates its WireGuard key and registers its public key with main. An ordinary client profile still terminates at its home `entry`. For end-to-end IP traffic, authorize a pair and connect the devices using the separate inner keys described below.

## Register the device

On the device, work in a fresh directory owned by the user with mode `0700`. Generate a key pair. The standard `wg genkey` and `wg pubkey` tools or a native WireGuard app can also supply the key pair.

```sh
wgfeel client keygen --out device.key > device.pub
```

For direct registration, give the administrator the public key over a verified channel. The administrator creates the user once, then selects the owner, accepts or edits the suggested device name, and pastes the public key. The command prints the new device ID. Export its public parameters and send them back to the device owner.

```sh
wgfeel user add Alice
wgfeel device add
wgfeel device parameters DEVICE_ID --out laptop.params
```

For registration through a panel, the administrator runs `wgfeel device add --get-token` and selects the owner. The token can also be saved to a new private file with `--out laptop.invite`. Give the invitation to the intended owner. The owner submits the invitation, device name and public key to the panel. The panel's **backend** adds its administrator bearer when it calls wgfeel, and returns the public parameters to the owner. Each invitation covers one successful registration and expires after 15 minutes or a main restart. [Backend POST contract](REST_API.md#device-enrollment-for-a-panel-or-external-service)

For **ordinary entry access**, build the native profile on the device with `wgfeel client profile build --parameters laptop.params --private-key-file device.key --out laptop.conf`. The renderer verifies that the local private key matches the registered public key. The completed profile is secret. For the pair setup below, the foreground bridge takes ownership of the outer session. Stop any ordinary VPN session using that same device identity before starting the bridge.

## Connect a pair

The following example uses two Linux devices, the official kernel WireGuard interface (managed with `wg-quick`), `nft` and the wgfeel Rust bridge on each device. The tunnel carries IPv4 and IPv6. The outer device registrations each need an IPv4 tunnel address. The public entry endpoint may use IPv4 or IPv6. Both bridges initiate an outbound session to their respective entries using the existing server UDP port.

1. Upgrade the entries and relays serving this network. On main, check `wgfeel config distribution` and authorize the devices. Pairing requires external keys, the same user network, one pair per device, and ACL permission in both directions. An outdated or unavailable participating node can leave capability confirmation pending.

   ```sh
   wgfeel device pair add LAPTOP_ID SECOND_DEVICE_ID --user USER_ID
   wgfeel device pair list --user USER_ID
   ```

2. Generate a **separate inner key on each device**. Select unused protected private addresses. In this example the laptop takes `172.30.55.2` and `fd31:55::2`, and the second device takes `172.30.55.3` and `fd31:55::3`. Check for conflicts with physical LANs, other VPNs and services before selecting addresses. Use numeric protected addresses for the pair.

   ```sh
   wgfeel client keygen --out inner.key
   wgfeel client peer export --parameters laptop.params --private-key-file inner.key \
     --ipv4 172.30.55.2 --ipv6 fd31:55::2 --out laptop.public
   ```

   The `peer export` command prints a fingerprint covering its entire public record. Exchange the two **public** records. Compare each fingerprint with the one displayed directly by the other device, in person or over an independently authenticated channel. A key or fingerprint supplied by the same administration server cannot establish trust against that server.

3. Confirm both directions. On the laptop, run the following command. On the other device, use its own record for `--local` and the laptop's record for `--from-file`. For automation, pass the independently obtained value through `--fingerprint`. Confirmation is bound to the local identity, the remote keys and addresses, and the network.

   ```sh
   wgfeel client peer confirm --local laptop.public --from-file second.public --out second.trusted
   ```

4. Create the native interface profile and boot firewall rules on each device. The following commands use `pair0` and two **locally unused** UDP ports. The ports can be the same on different machines. Keep the name of the generated `.conf` equal to the interface name.

   ```sh
   wgfeel client peer profile --local laptop.public --peer second.trusted \
     --private-key-file inner.key --listen 127.0.0.1:51910 --native-peer 127.0.0.1:51911 --out pair0.conf
   wgfeel client peer guard --local laptop.public --peer second.trusted --interface pair0 \
     --listen 127.0.0.1:51910 --native-peer 127.0.0.1:51911 --out pair0.nft
   ```

   Install the generated `pair0.nft` in the host's persistent nftables configuration and apply it **before applications first use the protected addresses**. For example, `sudo nft -f pair0.nft` applies it to the current boot. The boot firewall must also load it before networking applications run, including when the VPN is disabled. The firewall initially blocks the protected addresses on every interface. Linux `wg-quick` installs the guard and then opens it for the exact interface index after checking its keys, allowed prefixes and listen port. It closes the guard again during shutdown. Reusing the same interface name cannot open the guard. Reloading the standalone boot rules closes it until the pair profile is brought up again. The guard also confines the native WireGuard UDP socket to the local bridge. Importing a stripped config or relying on ordinary route precedence does not provide that guarantee.

   Reserve this interface for the confirmed pair. To change its configuration, take it down with `wg-quick down` and bring it up with the newly generated profile. A privileged in-place `wg set` or `wg syncconf` on the active interface skips the activation checks.

5. Run the bridge as the owner of the local files. In a second terminal bring up the Linux native interface. Repeat on the other device with the corresponding files.

   ```sh
   wgfeel client bridge --local laptop.public --peer second.trusted --parameters laptop.params \
     --private-key-file device.key --listen 127.0.0.1:51910 --native-peer 127.0.0.1:51911
   ```

   ```sh
   sudo wg-quick up ./pair0.conf
   ping -c 2 172.30.55.3
   ping -6 -c 2 fd31:55::3
   ```

WireGuard in the native interface authenticates the other device with its confirmed inner key. The bridge has the outer private key. It carries native WireGuard messages inside authenticated UDP traffic between the registered devices' tunnel addresses. The entries terminate only this outer session for pair traffic. Intermediaries can see timing, sizes and routing information, and may block traffic. Ordinary entry, provider, DNS and broadcast traffic retain their existing trust boundaries.

Inside a tenant network, wgfeel reserves UDP messages with both source and destination port `49732`, and UDP payloads beginning with `WGFPAIR`, for this protocol. The entry drops malformed or unauthorized messages in that space. The public UDP port on the host stays the same.

## Revocation, recovery and platforms

- To stop a pair centrally, run `wgfeel device pair remove LAPTOP_ID SECOND_DEVICE_ID --user USER_ID`. The CLI asks for confirmation. An applied removal stops active pair traffic. During a partition a node still enforces its last accepted revision. Check distribution before relying on a central revocation everywhere.
- To revoke trust on a device, stop its inner interface and retire its local `.trusted` file. A running bridge checks the confirmed record and shuts down if it disappears or changes. Keep the guard installed while the protected addresses are retired or reassigned. A malicious infrastructure operator cannot restore a local confirmation.
- After losing a key, revoke the registration/pair, generate fresh keys and confirm both devices again. A device whose old key was generated by main needs a fresh locally generated key to join a pair. Previously exported profiles continue to work for ordinary access. [Upgrade and recovery](SECURITY.md#upgrading-a-main-that-generated-device-keys) If either side has not completed migration, traffic to protected addresses must stay blocked.
- Rebuild a public peer record and confirm it again when its inner key, outer identity, assigned tunnel IPv4 address or protected addresses change. A public NAT address or UDP source-port change does not change this record. An entry endpoint change can be applied by exporting fresh public parameters and restarting the bridge with the same confirmed identities.
- Standard mobile clients can generate and retain their keys and use the ordinary entry tunnel. The Linux pair example also requires a local authenticated bridge and independent fail-closed routing. A stock mobile app with a single imported profile does not supply the bridge or Linux firewall. Android interoperability and platform-specific enforcement require separate manual verification.

## Verification

The [process test](../crates/wgfeel/tests/support/device_pair.rs) runs production main, child entries, a relay and two bridges. It covers a first inner handshake after the entries and relay restart with main offline, HTTP, 1280-byte IP packets, rekey and applied revocation. The [kernel interoperability test](../crates/wgfeel/tests/support/native_pair.rs) uses two native Linux WireGuard interfaces in isolated namespaces, including a change from separate to shared SNAT addresses. The [Linux firewall test](../crates/wgfeel/tests/linux_peer_guard.rs) checks both IP families with the interface up, down and replaced. The kernel tests require explicitly selected host tools and disposable namespaces.

To run the kernel tests on a host with the prerequisites listed in each test, set the paths below to the installed `wg` executable. The interoperability test also needs `bwrap` (bubblewrap) to give the entry's control socket a private, namespace-owned filesystem root.

```sh
WGFEEL_PAIR_TEST_WG=/usr/bin/wg cargo test --offline --locked \
  -p wgfeel --test gateway native_pair::kernel_pair_reference -- --ignored --exact
WGFEEL_NATIVE_WG=/usr/bin/wg cargo test --offline --locked \
  -p wgfeel --test linux_peer_guard native_guard_blocks_default_route_fallback_and_remote_listen_port \
  -- --ignored --exact
```
