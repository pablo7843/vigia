**English** · [Español](README.es.md)

# Vigía

Reads your server's nginx and SSH logs and answers one question: **has anyone got in?**

![The Vigía dashboard during an attack: the night is calm, smoke rises when there is something to review, and a fire breaks out when someone gets in over SSH](demo/demo.webp)

Instead of one alert per suspicious line, it gathers what each IP did and gives it a verdict:

| Verdict | What it means |
|---|---|
| **Got in** | It attacked SSH and then logged in |
| **To review** | The server answered a web attack with a 2xx, or there was an SSH login from an IP that had attacked the website |
| **Attempts only** | It attacked, with no sign that it worked |

```
Has anyone got in? Yes: someone attacking SSH managed to get in.
1 got in · 2 to review · 6 attempts only

GOT IN  198.51.100.7
  23 Dec 10:20:12  SSH brute force [T1110]
  23 Dec 10:21:00  GOT IN over SSH as “root” (password)
  6 failed passwords; users: root, admin, test

TO REVIEW  203.0.113.9
  23 Dec 10:00:01  Search for files with secrets [T1552.001]
                  answered 200 to /.env
```

It also lists every other SSH login, so you can check that you recognise them.

*Vigía* is Spanish for “lookout”.

## See it running

With [Docker](https://www.docker.com) and nothing else to install:

```
docker compose -f demo/compose.yml up --build
```

Open `http://localhost:8080` and wait a minute. The first run takes longer, because it compiles Vigía.

The demo starts a Debian server with nginx and SSH, and four visitors that pass through it:

| Who | What they do | What Vigía says |
|---|---|---|
| `marta` | Logs in with her key and browses | Nothing: she only appears under “Other SSH logins” |
| `escaner` | Tries 43 paths that do not exist | Attempts only |
| `curioso` | Attacks a search page that answers 200 to everything | To review: smoke rises |
| `intruso` | Guesses the password for `admin` and gets in | Got in: there is a fire |

The attacks travel over a Docker network with no way out: they reach neither the internet nor your computer. The logs are the ones nginx and sshd really write, not samples. To delete everything: `docker compose -f demo/compose.yml down -v --rmi local`.

## Install

You need [Rust](https://rustup.rs) 1.97.1 or later.

```
cargo install --path .
```

## See what has happened

```
vigia scan /var/log/nginx/access.log /var/log/auth.log
```

It detects the type of each file by itself: the `combined` format of nginx or Apache, and `auth.log`, `secure` or the output of `journalctl -u ssh`. With `--all` it does not trim the lists.

To try it without a server: `vigia scan tests/data/access.log tests/data/auth.log`.

If it cannot read or recognise a file, it ends with an error instead of saying that all is well.

## Keep watch

```
vigia watch --db vigia.db /var/log/nginx/access.log /var/log/auth.log
```

It follows the logs as they grow, stores each incident in SQLite and alerts you when one becomes “to review” or “got in”. Mere attempts do not trigger alerts: on a public server they never stop.

- **Discord:** put the webhook URL in the `VIGIA_DISCORD_WEBHOOK` variable. A successful break-in is reported at once; everything else, grouped and at most once a minute.
- **Restarts:** on start-up it carries on where it was, even if the logs have rotated once in between, and it does not repeat alerts.
- **Data:** it deletes incidents after 90 days without activity. The database holds IPs and user names, and only its owner can read it.

### Dashboard

With `--web 8080`, `watch` also opens a dashboard at `http://127.0.0.1:8080`. It explains what Vigía is, tells each attack step by step in plain English or Spanish, and lights a lantern for every [MITRE ATT&CK](https://attack.mitre.org) technique it has seen. It refreshes every 10 seconds and warns you if Vigía stops answering.

The drawing is a *hinomi-yagura*, the tower used to watch for fires in Edo-period Japan. If the night is calm, there is nothing to review; if there is smoke, there is; if there is a fire, someone has got in.

The dashboard is read-only and **does not ask for a password**, so it only listens on the server itself. To see it from your computer, open an SSH tunnel and go to `http://localhost:8080`:

```
ssh -L 8080:127.0.0.1:8080 user@server
```

Any user with a session on the server can open it.

### Language

The terminal and the Discord alerts use the system language (`LC_ALL`, `LC_MESSAGES` or `LANG`): Spanish if it is Spanish or not set, English for any other. `--lang en` or `--lang es` overrides it. The dashboard follows the browser and has a link to switch.

### As a service

As a systemd service, in `/etc/systemd/system/vigia.service`:

```ini
[Unit]
Description=Vigía
After=network-online.target

[Service]
ExecStart=/usr/local/bin/vigia watch --db /var/lib/vigia/vigia.db --web 8080 /var/log/nginx/access.log /var/log/auth.log
# VIGIA_DISCORD_WEBHOOK=https://discord.com/api/webhooks/...  (with 600 permissions)
EnvironmentFile=/etc/vigia.env
DynamicUser=yes
SupplementaryGroups=adm
StateDirectory=vigia
ProtectSystem=strict
ProtectHome=yes
NoNewPrivileges=yes
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
```

Debian 12 and later do not create `auth.log` by default: install `rsyslog`.

## How it works

1. `src/logs.rs` turns each line into an event with the fields of [Sigma](https://sigmahq.io), the open format for detection rules.
2. `src/detect.rs` runs it through the rules with [RSigma](https://github.com/timescale/rsigma) and groups the results by IP.
3. `src/report.rs` writes the report.
4. `src/watch.rs` repeats all that every second; `src/source.rs` follows the files and `src/store.rs` stores the state.
5. `src/web.rs` serves the dashboard, with the styles and the drawing from `assets/` built into the program.
6. `src/lang.rs` chooses the language.

The files are read at the same time and in time order, without loading them into memory. IPv6 addresses are grouped by /64, because an attacker can change address within their block.

The attacker writes part of the logs, so Vigía does not trust them: a user name such as `root from 1.1.1.1 port 22` cannot be used to blame another IP, and terminal codes never reach the screen. On Discord, the text goes in a code block and cannot mention anyone. On the dashboard it is always shown as text, never as HTML, and the browser is forbidden to run anything that is not Vigía's own.

## What it does not do

- **The rules look for text, and text can be disguised.** An attacker who knows what they are doing can encode their request so that no rule fires.
- **It does not prove that you are safe.** It only sees what is in the logs, and whoever gets in as root can delete them.
- It does not link different IPs: if someone guesses the password from one and logs in from another, you will only see it in the list of logins.
- A 200 does not prove that the attack worked; that is why it says “to review”.
- Behind Cloudflare or another proxy you will see the proxy's IP, unless you set up `real_ip` in nginx.
- When `watch` restarts, half-finished counts start from zero: a brute force in progress takes a few more attempts to show up.
- The dashboard cannot mark an incident as solved: a break-in stays there until it is deleted, after 90 days.
- It does not block anyone. That is what fail2ban and CrowdSec are for.
- It does not open `.gz` files: decompress them first with `gunzip -k`.

## Tests

```
cargo test
```

GitHub also runs the demo on every change and checks, with `demo/comprobar.sh`, that the dashboard tells the whole attack.

## License

The code is [MIT](LICENSE). The rules in `rules/sigmahq/` belong to [SigmaHQ](https://github.com/SigmaHQ/sigma), under the [DRL 1.1](rules/sigmahq/LICENSE.md) license; the report, the alerts and the dashboard credit their authors. The typeface of the headings is [Dela Gothic One](https://github.com/syakuzen/DelaGothic), under the [OFL 1.1](assets/dela-OFL.txt) license.

## Author

Made by **Pablo Climent**, full-stack developer specialised in cybersecurity. More projects in [my portfolio](https://pcliment.is-a.dev/en/) · [LinkedIn](https://www.linkedin.com/in/pabloclimentsanfelix) · [GitHub](https://github.com/pablo7843)
