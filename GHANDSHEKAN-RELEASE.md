# GhandShekan Pro v3.10.2-ghandshekan.36

## Optional Linux TCP flow control

Use Settings → General → Xray flow control on each panel or node that runs a core. The switch is local to each runtime and defaults to off. Save during a maintenance window. Changing this flag restarts a running Xray and interrupts active connections. Nodes must also run this version. Settings apply to the generated configuration and to subsequent live inbound additions. Disabling restores generation from the original template and inbound settings, including any previous manual socket settings.

* Set policy level 0 bufferSize to 512 KiB. Preserve user and system counters, other levels and unrelated policy fields.
* For TCP user inbounds, including VLESS, VMess, Trojan and WebSocket, set Linux TCP_NOTSENT_LOWAT (6/25) to 131072 and SO_SNDBUF (1/7) to 262144 bytes.
* For Freedom TCP connections set SO_RCVBUF (1/8) to 65536 bytes. Replace matching Linux TCP options once. Leave other options, routing, Mux, TLS and proxy protocol intact.
* Only the tuned Linux child process receives GODEBUG with multipathtcp=0. Other Go runtime switches are preserved.

Check the generated JSON with the installed Xray using `xray run -test -c config.json`. Check CPU time, memory, throughput, user byte counters and connection stability before wider activation. Larger buffers may increase memory use.

With Xray 26.10.10, both generated configurations passed validation. In an isolated Linux network namespace, four interleaved 64 MiB VLESS downloads per mode produced exactly 67,108,864 bytes per user each time. Median throughput was 858 MiB/s by default and 663 MiB/s with tuning. Median core CPU time was 0.07 seconds in both modes. Loopback measurements vary with host load and do not predict tunnel performance.

## Node monitoring

The list and detail view highlight CPU and memory at 75% and add a critical warning at 90%.
