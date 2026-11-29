use super::{CommandHelp, OptionHelp};

const INSTALL_DIR: OptionHelp = (
    "--install-dir PATH",
    "Installation base. Defaults to the running installed binary's base, or /opt/wgfeel for a downloaded binary.",
);
const STATE: OptionHelp = (
    "--state-dir PATH",
    "Local state directory. Use the installed instance's state directory or an explicitly provisioned absolute path.",
);
const ROOT: OptionHelp = (
    "--root ABS",
    "Stage filesystem paths below this absolute root. Requires --no-start or --dry-run; defaults to /.",
);
const DRY: OptionHelp = (
    "--dry-run",
    "Preview the operation without writing files or controlling services.",
);
const ENDPOINT: OptionHelp = (
    "--endpoint ADDRESS",
    "Advertised address. Main takes IP:port or [IPv6]:port. Child takes a bare IPv4 or IPv6 address. Repeat in preference order.",
);

pub(super) const CONNECTION: &[OptionHelp] = &[
    (
        "--profile PATH",
        "Use a private administrator profile for remote access over WireGuard. Cannot be combined with --socket or --credential-file.",
    ),
    (
        "--socket PATH",
        "Use a local main Unix socket; requires --credential-file.",
    ),
    (
        "--credential-file PATH",
        "Read the administrator credential from an owned regular file with mode 0600; requires --socket.",
    ),
];

fn command(
    name: &'static str,
    arguments: &'static str,
    description: &'static str,
    options: &[OptionHelp],
    examples: &'static [&'static str],
) -> CommandHelp {
    CommandHelp {
        name,
        arguments,
        description,
        options: options.to_vec(),
        examples,
        administrative: false,
    }
}

pub(super) fn commands() -> Vec<CommandHelp> {
    let mut pages = vec![
        command(
            "install",
            "[--control main|child] [OPTIONS]",
            "Install the wgfeel executable, wgfeel.service, manual page, shell completions and protected state under instance/. Run without arguments for interactive menus. On main, choose the traffic mode, HTTP API port and WireGuard UDP port. A child stays stopped until wgfeel join. Existing state is preserved; use wgfeel update to upgrade.",
            &[
                (
                    "--control main|child",
                    "Control capability; required for noninteractive installation.",
                ),
                (
                    "--traffic entry|relay|off",
                    "Main's user-traffic capability; default entry. Child traffic policy is assigned by main.",
                ),
                (
                    "--port PORT",
                    "WireGuard UDP port on main, also assigned to children at join. Default 51820.",
                ),
                ENDPOINT,
                (
                    "--listen-ip IP",
                    "UDP bind IP. Defaults to the wildcard address matching the endpoint family.",
                ),
                (
                    "--id ID",
                    "Unique persistent node name. Defaults to main or the child’s short hostname. If the hostname is unavailable or invalid, a child gets a generated ID.",
                ),
                (
                    "--api-port PORT",
                    "External REST HTTP/TCP port on main; default 9280. Change it later with wgfeel api port PORT.",
                ),
                (
                    "--api-listen-ip IP",
                    "HTTP bind IP on main; default 127.0.0.1.",
                ),
                INSTALL_DIR,
                ROOT,
                DRY,
                (
                    "--no-start",
                    "Keep the service stopped after installation and after child enrollment.",
                ),
            ],
            &[
                "wgfeel install --control main --traffic entry \\\n  --endpoint 192.0.2.1:51820 --api-port 9280",
                "wgfeel install --control child --endpoint 192.0.2.2",
            ],
        ),
        command(
            "update",
            "[OPTIONS]",
            "Replace the installed executable and refresh its manual and shell completions from the newly copied binary. Preserve configuration, keys and service settings; retain the previous binary and restart the previously active service. No downloads are performed.",
            &[
                INSTALL_DIR,
                ROOT,
                DRY,
                (
                    "--no-start",
                    "Skip service control; the instance must be stopped.",
                ),
            ],
            &["./wgfeel.new update --dry-run", "./wgfeel.new update"],
        ),
        command(
            "uninstall",
            "[OPTIONS]",
            "Remove the receipt-owned service, executable and command resources. Keep state and keys unless purge is explicitly confirmed. Preview first with --dry-run.",
            &[
                INSTALL_DIR,
                DRY,
                (
                    "--purge",
                    "Also delete recorded configuration and state; requires confirmation.",
                ),
                (
                    "--confirm wgfeel",
                    "Noninteractive confirmation for --purge.",
                ),
            ],
            &[
                "wgfeel uninstall --dry-run",
                "wgfeel uninstall",
                "wgfeel uninstall --purge --confirm wgfeel",
            ],
        ),
        command(
            "api port",
            "[PORT] [OPTIONS]",
            "Show or change the external REST HTTP listener port on this main. The running service opens the new listener before saving the setting and closing the old one. A stopped service saves the setting for its next start. Does not change WireGuard, device profiles or keys. Only the local owner can perform this operation.",
            &[
                STATE,
                INSTALL_DIR,
                (
                    "PORT",
                    "Optional TCP port, 1..65535. Omit to show the current HTTP address.",
                ),
            ],
            &["wgfeel api port", "wgfeel api port 8081"],
        ),
        command(
            "state-check",
            "--state-dir PATH",
            "Read committed local child forwarding state and print its public summary. Main authority state uses a different format. Does not print private keys.",
            &[STATE],
            &["wgfeel state-check --state-dir /opt/wgfeel/instance/state"],
        ),
        command(
            "--build-info",
            "",
            "Print the executable name and package version without opening state or contacting a service.",
            &[],
            &["wgfeel --build-info"],
        ),
        command(
            "completions",
            "SHELL",
            "Print shell integration for Bash or Zsh. Source it in the matching shell after enabling its standard completion system. Static commands require no connection. User, device, egress and node IDs are queried using the current administrator connection and permissions; unavailable data produces no dynamic suggestions.",
            &[("SHELL", "bash or zsh.")],
            &[
                "source <(wgfeel completions bash)",
                "source <(wgfeel completions zsh)",
            ],
        ),
    ];
    pages.extend(instance());
    pages.extend(client_commands());
    pages.extend(administration());
    pages
}

fn client_commands() -> Vec<CommandHelp> {
    const OUT: OptionHelp = (
        "--out FILE",
        "Create a new owner-only file. Existing files are preserved.",
    );
    const PARAMS: OptionHelp = (
        "--parameters FILE",
        "Public profile parameters exported for this device by its administrator.",
    );
    const KEY: OptionHelp = (
        "--private-key-file FILE",
        "Read this device's WireGuard private key from an owned 0400 or 0600 file.",
    );
    const LOCAL: OptionHelp = (
        "--local FILE",
        "Local public pair record from client peer export.",
    );
    const PEER: OptionHelp = (
        "--peer FILE",
        "Peer record independently confirmed on this device.",
    );
    const LISTEN: OptionHelp = (
        "--listen IP:PORT",
        "Loopback address on which the client bridge receives inner WireGuard datagrams.",
    );
    const NATIVE: OptionHelp = (
        "--native-peer IP:PORT",
        "Loopback address and listen port of the local native WireGuard peer.",
    );
    vec![
        command(
            "client keygen",
            "--out FILE",
            "Generate a local WireGuard key. Save the private key and print only its public key.",
            &[OUT],
            &["wgfeel client keygen --out device.key > device.pub"],
        ),
        command(
            "client profile build",
            "--parameters FILE --private-key-file FILE --out FILE",
            "Build the ordinary entry tunnel profile locally. The registered public key must match the private key.",
            &[PARAMS, KEY, OUT],
            &[
                "wgfeel client profile build --parameters laptop.params \\\n  --private-key-file device.key --out laptop.conf",
            ],
        ),
        command(
            "client peer export",
            "--parameters FILE --private-key-file FILE [--ipv4 IP] [--ipv6 IP] --out FILE",
            "Create the public pair record from a separate inner key and print its verification fingerprint. Supply at least one protected address.",
            &[
                PARAMS,
                KEY,
                (
                    "--ipv4 IP",
                    "Protected private IPv4 host address outside wgfeel's ordinary subnet.",
                ),
                (
                    "--ipv6 IP",
                    "Protected unique-local IPv6 host address outside wgfeel's ordinary subnet.",
                ),
                OUT,
            ],
            &[
                "wgfeel client peer export --parameters laptop.params \\\n  --private-key-file inner.key --ipv4 172.30.55.2 --out laptop.public",
            ],
        ),
        command(
            "client peer confirm",
            "--local FILE --from-file FILE [--fingerprint VALUE] [--out FILE]",
            "Confirm the remote device's identity for this local identity. Compare the fingerprint on the other device through an independent channel. Defaults to NETWORK.DEVICE.trusted in the current directory.",
            &[
                LOCAL,
                (
                    "--from-file FILE",
                    "Public record exported by the other device.",
                ),
                (
                    "--fingerprint VALUE",
                    "Independently verified SHA-256 fingerprint in base64. Without it, prompt at a terminal.",
                ),
                OUT,
            ],
            &[
                "wgfeel client peer confirm --local laptop.public \\\n  --from-file phone.public --out phone.trusted",
            ],
        ),
        command(
            "client peer profile",
            "--local FILE --peer FILE --private-key-file FILE --listen IP:PORT --native-peer IP:PORT --out INTERFACE.conf",
            "Create the inner native Linux wg-quick profile. It sends only the confirmed peer's host routes through the loopback bridge and installs the pair's nftables guard at activation.",
            &[LOCAL, PEER, KEY, LISTEN, NATIVE, OUT],
            &[
                "wgfeel client peer profile --local laptop.public \\\n  --peer phone.trusted --private-key-file inner.key \\\n  --listen 127.0.0.1:51910 --native-peer 127.0.0.1:51911 \\\n  --out pair0.conf",
            ],
        ),
        command(
            "client peer guard",
            "--local FILE --peer FILE --interface NAME --listen IP:PORT --native-peer IP:PORT --out FILE",
            "Generate the pair's nftables rules for the Linux boot firewall. They block plaintext fallback and direct access to the native WireGuard socket after disconnect.",
            &[
                LOCAL,
                PEER,
                (
                    "--interface NAME",
                    "Native interface name, matching the generated .conf filename.",
                ),
                LISTEN,
                NATIVE,
                OUT,
            ],
            &[
                "wgfeel client peer guard --local laptop.public --peer phone.trusted \\\n  --interface pair0 --listen 127.0.0.1:51910 \\\n  --native-peer 127.0.0.1:51911 --out pair0.nft",
            ],
        ),
        command(
            "client bridge",
            "--local FILE --peer FILE --parameters FILE --private-key-file FILE --listen IP:PORT --native-peer IP:PORT",
            "Run the device-side Rust transport in the foreground using the outer registered device key. Forward inner WireGuard datagrams to the paired device. Removing or replacing the confirmed record stops this process.",
            &[LOCAL, PEER, PARAMS, KEY, LISTEN, NATIVE],
            &[
                "wgfeel client bridge --local laptop.public --peer phone.trusted \\\n  --parameters laptop.params --private-key-file device.key \\\n  --listen 127.0.0.1:51910 --native-peer 127.0.0.1:51911",
            ],
        ),
    ]
}

fn instance() -> Vec<CommandHelp> {
    vec![
        command(
            "init",
            "--control main|child [OPTIONS]",
            "Initialize protected state for the selected control capability. Main owns authoritative configuration and defaults to entry traffic. Child starts unbound. Run the wgfeel join command issued by main to receive its configuration. Existing state is never overwritten.",
            &[
                (
                    "--control main|child",
                    "Required control capability. Only main can write authoritative configuration.",
                ),
                (
                    "--state-dir PATH",
                    "Required absolute local state directory.",
                ),
                (
                    "--id ID",
                    "Node identity; required for child initialization.",
                ),
                (
                    "--traffic entry|relay|off",
                    "Main traffic capability. Default: entry. Child policy is assigned by main.",
                ),
                (
                    "--profile PATH",
                    "Required private administrator profile destination for main.",
                ),
                (
                    "--listen IP:PORT",
                    "Required main WireGuard UDP bind address. An advertised --endpoint is also required, including for a concrete bind address.",
                ),
                (
                    "--endpoint IP:PORT",
                    "Required advertised main unicast IP and UDP port. IPv6 uses [address]:port. Child enrollment discovers its endpoints through join.",
                ),
                (
                    "--api-port PORT",
                    "Enable the independent external HTTP API on main. Omitted means disabled for this low-level command.",
                ),
                (
                    "--api-listen-ip IP",
                    "HTTP bind address on main; default 127.0.0.1. Requires --api-port.",
                ),
            ],
            &[
                "wgfeel init --control main --traffic entry \\\n  --state-dir /srv/wgfeel/state --profile /srv/wgfeel/admin.json \\\n  --listen 0.0.0.0:51820 --endpoint 192.0.2.1:51820 --api-port 9280",
                "wgfeel init --control child --state-dir /srv/wgfeel/state --id child1",
            ],
        ),
        command(
            "serve",
            "--control main|child --state-dir PATH [OPTIONS]",
            "Run main or child in the foreground. Main uses its stored WireGuard and optional HTTP listeners. Installed children use --listen-ip and read the assigned port from their saved configuration. For a manually started child, pass --listen.",
            &[
                (
                    "--control main|child",
                    "Required control capability; it must match the initialized state.",
                ),
                STATE,
                (
                    "--listen IP:PORT",
                    "Explicit WireGuard bind address for a manually started child.",
                ),
                (
                    "--listen-ip IP",
                    "Bind an enrolled child at its assigned port.",
                ),
            ],
            &[
                "wgfeel serve --control main --state-dir /srv/wgfeel/state",
                "wgfeel serve --control child --state-dir /srv/wgfeel/state \\\n  --listen 0.0.0.0:51820",
            ],
        ),
        command(
            "join",
            "INVITATION|--invitation-stdin [OPTIONS]",
            "Enroll the local child using a one-time invitation over service WireGuard on the shared UDP port. The installed child uses the UDP port from the invitation. Join enables and starts its service after saving configuration, unless installed with --no-start. Print main's UDP addresses immediately and progress every five seconds. Wait up to 75 seconds for durable configuration; a failed join preserves the previous binding unless replacement was committed.",
            &[
                (
                    "INVITATION",
                    "One-time URI from wgfeel node add. Prefer --invitation-stdin to keep the URI out of command arguments.",
                ),
                (
                    "--invitation-stdin",
                    "Read a single invitation line from standard input.",
                ),
                INSTALL_DIR,
                STATE,
                (
                    "--endpoint IP:PORT",
                    "Advertised child endpoint. Repeat for IPv4 and IPv6; normally discovered automatically.",
                ),
            ],
            &["wgfeel join --invitation-stdin"],
        ),
    ]
}

fn administration() -> Vec<CommandHelp> {
    let mut pages = vec![
        command(
            "user",
            "",
            "Open the interactive administration menus. Select users and devices by number; names are separate from generated IDs. The menus also provide suspension and resumption of a user's isolated network.",
            &[],
            &["wgfeel user"],
        ),
        command(
            "user list",
            "",
            "List users with their IDs, names, device counts and suspension status, then allow interactive selection. Enter 0 to return.",
            &[],
            &["wgfeel user list"],
        ),
        command(
            "user show",
            "[ID]",
            "Open a user's details and device menu. Omit ID to select a user interactively.",
            &[("ID", "Existing user ID; optional.")],
            &["wgfeel user show"],
        ),
        command(
            "user add",
            "[NAME] [--broadcast on|off]",
            "Create a user with an empty device list and an isolated network. Print the assigned user ID. Use device add to register the first device or any additional device. Names must be nonempty, at most 128 bytes, with no control characters or surrounding whitespace.",
            &[
                ("NAME", "Friendly user name; quote names containing spaces."),
                (
                    "--broadcast on|off",
                    "Default directed broadcast policy. Defaults to on.",
                ),
            ],
            &["wgfeel user add Alice"],
        ),
        command(
            "user broadcast show",
            "[ID]",
            "Show the user's default directed broadcast policy.",
            &[],
            &["wgfeel user broadcast show"],
        ),
        command(
            "user broadcast set",
            "ID on|off",
            "Set the default directed broadcast policy for this user's devices.",
            &[],
            &["wgfeel user broadcast set USER_ID off"],
        ),
        command(
            "device broadcast show",
            "[ID]",
            "Show the device override and its effective directed broadcast policy.",
            &[],
            &["wgfeel device broadcast show"],
        ),
        command(
            "device broadcast set",
            "ID on|off|inherit",
            "Set the device's send and receive policy. Choose inherit to follow the user default.",
            &[],
            &["wgfeel device broadcast set DEVICE_ID inherit"],
        ),
        command(
            "user remove",
            "[--id ID]",
            "Display the selected user and ask for confirmation before deleting the user and its devices. Omit --id to choose interactively. Confirmation defaults to no.",
            &[("--id ID", "Existing user ID; optional.")],
            &["wgfeel user remove"],
        ),
        command(
            "device add",
            "[--user ID] [--name NAME] [--public-key-file FILE | --get-token [--out TOKEN_FILE]] [--broadcast on|off|inherit]",
            "Register a device using its WireGuard public key. Select the owner, accept or edit the suggested device name, and paste the key. With --get-token, select the owner to issue a single-use enrollment token, valid for 15 minutes while main is running.",
            &[
                (
                    "--out TOKEN_FILE",
                    "With --get-token, save the token to a new owner-only file. Defaults to printing it.",
                ),
                (
                    "--get-token",
                    "Issue an invitation for one registration under the selected user.",
                ),
                (
                    "--public-key-file FILE",
                    "Read a WireGuard public key from this file for direct registration.",
                ),
                (
                    "--user ID",
                    "Owner's user ID; otherwise choose interactively.",
                ),
                (
                    "--broadcast on|off|inherit",
                    "Override the user default. Defaults to inherit.",
                ),
                (
                    "--name NAME",
                    "Device name. For direct registration the prompt suggests deviceN. For invitations this optionally fixes the name in advance.",
                ),
            ],
            &[
                "wgfeel device add",
                "wgfeel device add --get-token --user USER_ID",
            ],
        ),
        command(
            "device show",
            "[ID]",
            "Show device details and save the public parameters for a registered device. Build the WireGuard profile on the device with wgfeel client profile build. Omit ID to select interactively.",
            &[("ID", "Existing device ID; optional.")],
            &["wgfeel device show"],
        ),
        command(
            "device parameters",
            "DEVICE_ID --out FILE",
            "Export the public parameters for building an ordinary native profile on its device.",
            &[(
                "--out FILE",
                "Create a new file for the public configuration parameters.",
            )],
            &["wgfeel device parameters DEVICE_ID --out laptop.params"],
        ),
        command(
            "device pair list",
            "--user ID",
            "List authorized pairs of devices in this user's network.",
            &[("--user ID", "Owner of the devices.")],
            &["wgfeel device pair list --user USER_ID"],
        ),
        command(
            "device pair add",
            "FIRST SECOND --user ID",
            "Authorize the pair's protected transport. Both devices must be registered, with mutually allowed traffic and compatible nodes.",
            &[
                ("--user ID", "Owner of both devices."),
                ("--devices", "Optional marker before the two device IDs."),
            ],
            &["wgfeel device pair add PHONE_ID LAPTOP_ID --user USER_ID"],
        ),
        command(
            "device pair remove",
            "FIRST SECOND --user ID",
            "Revoke the pair's protected transport and report its revision. Confirmation defaults to no.",
            &[
                ("--user ID", "Owner of both devices."),
                ("--devices", "Optional marker before the two device IDs."),
            ],
            &["wgfeel device pair remove PHONE_ID LAPTOP_ID --user USER_ID"],
        ),
        command(
            "device delete",
            "[ID]",
            "Display the device and ask for confirmation before deleting it. Omit ID to select interactively. Confirmation defaults to no.",
            &[("ID", "Existing device ID; optional.")],
            &["wgfeel device delete"],
        ),
        command(
            "node list",
            "",
            "List nodes registered on main and their public enrollment information.",
            &[],
            &["wgfeel node list"],
        ),
        command(
            "node show",
            "ID",
            "Show public details of the selected registered node.",
            &[("ID", "Required registered node ID.")],
            &[],
        ),
        command(
            "node add",
            "[OPTIONS]",
            "Create a one-time invitation and print main's endpoints, the child UDP port and the wgfeel join command. Main fixes the traffic mode in the invitation; the child cannot override it. Re-enrolling an existing child requires its current mode. Treat the invitation as a credential.",
            &[
                (
                    "--traffic entry|relay|off",
                    "Child traffic capability. Default: entry. Relay carries ciphertext without tenant keys; off carries control traffic only.",
                ),
                (
                    "--revision NUMBER",
                    "Require this positive configuration revision when issuing the invitation. Otherwise read the current revision first. An invitation does not reserve a revision for later enrollment.",
                ),
            ],
            &["wgfeel node add", "wgfeel node add --traffic relay"],
        ),
        command(
            "node delete",
            "ID [--revision NUMBER]",
            "Display the node and ask for confirmation before removing it from the configuration. Confirmation defaults to no.",
            &[
                ("ID", "Required registered node ID."),
                (
                    "--revision NUMBER",
                    "Expected positive configuration revision; otherwise use the current revision.",
                ),
            ],
            &[],
        ),
        command(
            "config show",
            "",
            "Display the public desired configuration on main.",
            &[],
            &["wgfeel config show"],
        ),
        command(
            "config identity",
            "",
            "Display main's public service identity and enrollment information.",
            &[],
            &["wgfeel config identity"],
        ),
        command(
            "config distribution",
            "",
            "Display configuration delivery status for registered nodes.",
            &[],
            &["wgfeel config distribution"],
        ),
        command(
            "token rotate",
            "[--revision NUMBER]",
            "Revoke the old administrator token and print the new token once. In the CLI this uses installed local administration only, without --profile, --socket or --credential-file (HTTP integrations can rotate tokens via POST /api/v1/token/rotate). Store the new token securely.",
            &[(
                "--revision NUMBER",
                "Expected positive configuration revision; otherwise use the current revision.",
            )],
            &["wgfeel token rotate"],
        ),
    ];
    pages.extend(egress_commands());
    for page in &mut pages {
        page.administrative = true;
    }
    pages
}

fn egress_commands() -> Vec<CommandHelp> {
    const QUIET: OptionHelp = (
        "--non-interactive",
        "Read the supplied arguments without prompting.",
    );
    const FILE: OptionHelp = (
        "--config-file PATH",
        "Read one WireGuard provider profile from this file (16 KiB maximum).",
    );
    const STDIN: OptionHelp = (
        "--config-stdin",
        "Read the provider profile from standard input through EOF. This disables all prompts.",
    );
    const NAME: OptionHelp = (
        "--name NAME",
        "Display name of the egress profile, up to 128 bytes.",
    );
    const NODE: OptionHelp = (
        "--node NODE_ID",
        "Place the profile on this eligible entry node.",
    );
    const INTERNET: OptionHelp = (
        "--internet",
        "Grant the default route for each address family supported by the profile and its provider AllowedIPs.",
    );
    const ROUTES: OptionHelp = (
        "--routes CIDRS",
        "Comma-separated explicit route prefixes for this assignment.",
    );
    const DNS: OptionHelp = (
        "--dns-default",
        "Use eligible provider DNS servers as the user's default DNS.",
    );
    const ZONES: OptionHelp = (
        "--dns-zones ZONES",
        "Use provider DNS for these comma-separated domain suffixes.",
    );
    vec![
        command(
            "egress",
            "",
            "Open the interactive menu to import, inspect, place and delete external WireGuard profiles.",
            &[],
            &["wgfeel egress"],
        ),
        command(
            "egress add",
            "[FILE] [OPTIONS]",
            "Import one provider profile. With a node and users, placement and all initial user assignments are saved together. In scripts, omitted names default to the endpoint host, omitted nodes leave the profile unassigned and omitted users grant no routes.",
            &[
                FILE,
                STDIN,
                NAME,
                NODE,
                (
                    "--users IDS",
                    "Comma-separated user IDs. Requires a node and either --routes or --internet.",
                ),
                INTERNET,
                ROUTES,
                DNS,
                ZONES,
                QUIET,
            ],
            &[
                "wgfeel egress add office.conf",
                "wgfeel egress add --config-stdin < office.conf",
            ],
        ),
        command(
            "egress list",
            "",
            "List saved egress profiles and their placement.",
            &[],
            &["wgfeel egress list"],
        ),
        command(
            "egress show",
            "[EGRESS_ID]",
            "Show public provider parameters, allowed prefixes and placement.",
            &[],
            &["wgfeel egress show eg_office"],
        ),
        command(
            "egress replace",
            "EGRESS_ID [FILE] [OPTIONS]",
            "Replace the provider configuration under the same egress ID. Omit the name to preserve the current display name.",
            &[FILE, STDIN, NAME, QUIET],
            &["wgfeel egress replace eg_office office.conf"],
        ),
        command(
            "egress node",
            "[EGRESS_ID] [--node NODE_ID | --unassign]",
            "Inspect placement or request a global attach, move or detach. A move can remain pending until the former node releases the profile.",
            &[
                NODE,
                (
                    "--unassign",
                    "Detach the profile or cancel a pending destination. Requires confirmation at a terminal, defaulting to no. For unattended changes use the node placement REST endpoint with If-Match.",
                ),
            ],
            &["wgfeel egress node eg_office --node entry_b"],
        ),
        command(
            "egress delete",
            "[EGRESS_ID]",
            "Delete a saved egress after confirmation at a terminal. Remove all user assignments and detach the profile first.",
            &[],
            &["wgfeel egress delete eg_office"],
        ),
        command(
            "user egress list",
            "[USER_ID]",
            "List the user's egress assignments, placement, routes and DNS selection.",
            &[],
            &["wgfeel user egress list alice"],
        ),
        command(
            "user egress set",
            "[USER_ID] [EGRESS_ID] [OPTIONS]",
            "Create or replace one assignment. Supply route intent. DNS defaults to none. An unassigned profile can be attached first using --node. Export fresh public parameters and rebuild the profile on each affected device.",
            &[NODE, INTERNET, ROUTES, DNS, ZONES, QUIET],
            &["wgfeel user egress set alice eg_office --routes 10.40.0.0/16"],
        ),
        command(
            "user egress remove",
            "[USER_ID] [EGRESS_ID]",
            "Remove one assignment after confirmation at a terminal. Export fresh public parameters and rebuild the profile on each affected device.",
            &[],
            &["wgfeel user egress remove alice eg_office"],
        ),
    ]
}
