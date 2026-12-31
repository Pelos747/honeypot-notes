# 72,000 RDP attempts in 26 hours from one cloud server: what the `mstshash` cookie tells you

*Observed 2026-12-30/31 on an internet-facing honeypot that emulates RDP (TCP/3389).*

## Resumen en español

Un solo servidor de Hetzner (78.46.176.17) abrió **72.095 conexiones RDP en 26 horas**, unas 3.400 por hora en el pico,
contra un honeypot que simula un Windows Server 2019. Fue el 95 % de todo el tráfico del honeypot esos días.

En el primer paquete de cada conexión RDP el cliente manda un *cookie* `mstshash=<usuario>`. Leyéndolo se ve qué cuentas
prueba el bot sin necesidad de completar el inicio de sesión: **10.040 nombres distintos**, sobre todo Administrator, Admin,
server, user, support, test y remote (más de 8.100 veces cada uno). Es un ataque de fuerza bruta clásico contra el escritorio
remoto de Windows.

**Qué hacer:** no expongas RDP a internet. Usa una VPN o un Remote Desktop Gateway con MFA, activa NLA, bloquea cuentas tras
varios fallos y vigila los eventos 4625 de Windows. La IP está denunciada en AbuseIPDB y está en la
[lista de bloqueo](https://github.com/Pelos747/honeypot-blocklist).

## English summary

| | |
|---|---|
| Source | `78.46.176.17` (Hetzner, Falkenstein DC10) |
| Target | emulated Windows Server 2019 RDP, TCP/3389 |
| Window | 2026-12-30 04:25:38 UTC → 2026-12-31 05:51:37 UTC (26 active hours) |
| Volume | 72,095 connection requests, peak ~3,410/hour, one every ~1-4 seconds |
| Usernames | 10,040 distinct values in the `mstshash` cookie |

### The `mstshash` cookie

The first packet of an RDP session is an X.224 Connection Request. Most clients put the username in it as a routing cookie:

```
03 00 00 33 2e e0 00 00 00 00 00  Cookie: mstshash=Administrator\r\n  01 00 08 00 03 00 00 00
└ TPKT ┘ └ X.224 CR ┘                 └ cookie, plain text ┘          └ RDP_NEG_REQ: TLS + CredSSP ┘
```

So even a listener that never completes TLS or CredSSP learns which account each attempt targets. In this campaign:

| Username | Attempts |
|---|---|
| Administrator | 8,153 |
| Admin | 8,152 |
| server | 8,149 |
| user | 8,149 |
| support | 8,148 |
| test | 8,148 |
| remote | 8,147 |

Seven names cycled in a fixed order (`Administrator, Admin, remote, server, support, user, test`), roughly 8,150 rounds,
plus a long tail of about 10,000 other names tried a handful of times each (`Microsoft`, `ME`, `Defaultaccount`, `guest`,
`office`...). The near-identical counts show a tool walking a password list once per username.

### Why it matters

RDP brute force remains one of the main ways into Windows servers before ransomware. A single rented server can make
tens of thousands of guesses a day against one target, and cloud IPs rotate, so blocking by IP alone is not enough.

### Defence

- Do not expose 3389 to the internet: put RDP behind a VPN or an RD Gateway with MFA.
- Enforce Network Level Authentication (NLA) and an account lockout policy.
- Rename or disable the built-in `Administrator`; none of the seven names above should exist with a weak password.
- Alert on Windows Security event **4625** (failed logon, logon type 10/3) bursts from one source.
- Network side: many `mstshash=` connection requests from one IP in a short window is a strong signal
  (Suricata/Zeek can match the cookie in the first packet).

### Reported to

AbuseIPDB and [honeypot-blocklist](https://github.com/Pelos747/honeypot-blocklist).
