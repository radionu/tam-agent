//go:build linux

package client

// Fixed bootstrap templates. Changes must match edge/systemd and be reviewed
// independently of signed unprivileged runtime releases.
const freshSupervisorUnit = `[Unit]
Description=TAM edge identity and update supervisor (%i)
After=network.target
StartLimitIntervalSec=120
StartLimitBurst=3

[Service]
Type=simple
User=root
Group=tam-edge-%i
RuntimeDirectory=tam-edge/%i
RuntimeDirectoryMode=0750
ExecStart=/usr/libexec/tam-edge-supervisor run --instance %i
Restart=on-failure
RestartSec=10
TimeoutStopSec=35
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_CHOWN CAP_SYS_PTRACE
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
LockPersonality=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
ReadWritePaths=/var/lib/tam-edge/control/%i /var/lib/tam-edge/staging /opt/tam-edge/releases /opt/tam-edge/instances/%i /run/tam-edge/%i

[Install]
WantedBy=multi-user.target
`
const freshRuntimeUnit = `[Unit]
Description=TAM edge unprivileged runtime (%i)
BindsTo=tam-edge-supervisor@%i.service
After=tam-edge-supervisor@%i.service
StartLimitIntervalSec=120
StartLimitBurst=3

[Service]
Type=simple
User=tam-edge-%i
Group=tam-edge-%i
ExecStart=/opt/tam-edge/instances/%i/current run --instance %i
Restart=on-failure
RestartSec=10
TimeoutStopSec=30
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
LockPersonality=yes
RestrictAddressFamilies=AF_UNIX
ReadWritePaths=/var/lib/tam-edge/runtime/%i
`
