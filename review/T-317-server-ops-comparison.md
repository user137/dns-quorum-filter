# T-317: як запускаються й керуються Pi-hole, AdGuard Home і серверна редакція

Зібрано 2026-12-28 з офіційної документації (джерела внизу); нічого з колонок Pi-hole й AdGuard Home не
перевірено руками. «н/п» — документація цього не каже; перевірити на Pi під час T-317 (там стоїть Pi-hole 6).
Колонка «ми» — гілка `t305-port53` (серверна редакція ще не в релізі).

## Порівняння

| | Pi-hole 6 | AdGuard Home | DNS Quorum Filter, сервер (ми) |
|---|---|---|---|
| Встановлення | `curl -sSL https://install.pi-hole.net \| bash` (інтерактивний), або `git clone` + `basic-install.sh`; Docker `pihole/pihole` | скрипт `install.sh` (`-c` канал, `-r`, `-u`, `-o` тека), або архів + `./AdGuardHome -s install`; Snap; Docker `adguard/adguardhome`; офіційних apt/dnf немає | `.deb`/`.rpm` з GitHub Release (`apt install ./…deb`), перевірка `SHA256SUMS` + `gh attestation verify`; без скрипта, без репозиторію, без Docker |
| Платформи | Debian, Ubuntu, Raspberry Pi OS, Fedora, CentOS Stream, Alpine, Armbian; x86_64, i686, armv6/7, aarch64, riscv64 | Linux (amd64, 386, arm64, armv5–7, mips*, ppc64le, riscv64), macOS, FreeBSD, OpenBSD, Windows | Linux x86_64 і aarch64 (статичний musl), Windows Server x64; перевірено Ubuntu 26.04, Fedora 45 |
| Процес і служба | `pihole-FTL` (DNS + вбудований вебсервер); назва unit — н/п | один бінарник; служба через `-s install` (systemd/SysV/launchd/Windows); назва unit — н/п | `dnsqb-service.service`: `DynamicUser`, `ProtectSystem=strict`, лише `CAP_NET_BIND_SERVICE`; Windows Server — служба SCM (`install-service.ps1`) |
| Автостарт | н/п (інсталятор, імовірно, вмикає) | `-s install` реєструє службу; увімкнення автостарту — н/п | пакет нічого не вмикає й не запускає: `sudo systemctl enable --now dnsqb-service` вручну |
| Користувач | н/п; група `pihole` дає CLI без пароля | root типово; non-root через `setcap CAP_NET_BIND_SERVICE` або `os.user` | динамічний непривілейований користувач systemd |
| Перший запуск | майстер інсталятора; пароль — н/п (Docker: випадковий) | майстер у браузері на `0.0.0.0:3000` (інтерфейс, користувач, кнопка «виправити systemd-resolved») | `systemctl start` → `consent grant` (без згоди SERVFAIL) → `selftest`; пароль сторінки — `admin setup-link` |
| Керування з CLI | `pihole status`, `enable`/`disable [5m]`, `allow`/`deny` (+ regex/wild), `query`, `tail`, `updateGravity`, `reloadlists`, `reloaddns`, `setpassword`, `repair`, `updatePihole`, `uninstall`, `debug`, `flush`, `logging`; `pihole-FTL --config ключ значення` | лише `-s start\|stop\|restart\|status\|reload\|install\|uninstall`, `--check-config`, `--update`; решта — вебінтерфейс/API | `status [--json]`, `config check`, `consent show\|grant\|withdraw`, `selftest [--json]`, `admin setup-link`, `admin password set --password-stdin`; кожна з `--data-dir`; служба — `systemctl` |
| Налаштування | `/etc/pihole/pihole.toml`; CLI, веб, API, змінні `FTLCONF_*` | `AdGuardHome.yaml` (правити лише зупиненим) або веб | `resolver_config.toml`; більшість — сторінка налаштувань; `[lan]`, `[plain_dns]`, `[admin]`, `[local_forwarder]` — лише файл: зупинити → `sudoedit` → `config check` → запустити |
| Вебінтерфейс | 80/443 (запасні 8080/8443) з мережі | 80 з мережі (адреса — `http.address`) | лише `127.0.0.1:8444`, з мережі — `ssh -L` (свідомо) |
| Автентифікація | пароль, сесії з прив'язкою до IP, TOTP 2FA, пароль застосунку для API, ліміт спроб | користувачі з bcrypt, сесії, блокування після невдач; API — Basic | argon2id-пароль (≥ 15 символів), сесії 15 хв/8 год, затримка після 5 невдач; CLI — за правами ОС (сокет 0600) |
| Оновлення списків | gravity щотижня (cron) + `pihole -g` | `filters_update_interval` (години) + кнопка | вбудований оновлювач, 24 год; ручного «оновити зараз» з CLI немає |
| Оновлення програми | `pihole -up` (git + перезапуск інсталятора) | кнопка у веб або `--update` (бекап старого бінарника в `backup/`); не для Docker/Snap | `apt install ./новий.deb` / `dnf upgrade ./…rpm`; автооновлення немає (репозиторій — T-313) |
| Бекап / відновлення | Teleporter — н/п на прочитаних сторінках (у Pi-hole 6 є `pihole-FTL --teleporter`, перевірити) | скопіювати `AdGuardHome.yaml` і `data/` | немає; вручну — тека `/var/lib/private/dns-quorum-filter` |
| Видалення | `pihole uninstall` (питає про кожну залежність) | `-s uninstall` + видалити теку | `apt remove` (дані лишаються) / `purge`; на rpm — `rm` вручну |
| Журнали | `/var/log/pihole/pihole.log` (запити, ротація), `FTL.log` | syslog/journald (сторінки розходяться: також `/var/log/AdGuardHome.err`) | journald, без доменів |
| Журнал запитів і статистика | SQLite `pihole-FTL.db`, 91 день, з адресою клієнта | `querylog` і `stats.db` на диску, налаштовувані інтервали | у пам'яті; на диску — лише з ключами systemd credentials (systemd ≥ 254); адреси клієнта в записі немає |
| DNS для мережі | `listeningMode LOCAL` — лише локальні підмережі | `allowed_clients`/`disallowed_clients`, rate limit 20/с на /24 і /56 | `[lan] listen` + обов'язковий `allow_from` (лише приватні префікси), ліміт на адресу і /64, ≤ 4 TCP на джерело |
| Шифрований DNS для клієнтів | н/п (документація про DoH — лише через сторонні cloudflared/dnscrypt-proxy) | DoH, DoT, DoQ, DNSCrypt зі своїм сертифікатом | DoH лише на `127.0.0.1`; у LAN — звичайний DNS (DoH/DoT для LAN — T-312) |
| Апстріми | звичайний DNS (DoH — сторонніми засобами) | UDP/TCP/DoT/DoH/DoQ/DNSCrypt, `load_balance`/`parallel`/`fastest_addr` | DoH-кворум: блок, якщо блокує будь-хто з голосувальників |
| DHCP | вбудований | вбудований (не на Windows) | немає |
| Пауза фільтрації | `pihole disable 5m` | у веб («вимкнути захист» на час) — н/п для CLI | на сервері немає (desktop — пункт трея) |
| Діагностика | `pihole debug` (з вивантаженням) | `--check-config`, `--verbose` | `selftest` (кожен збій з порадою, коди 0/1/2, `--json`) |

## Чого нам не вистачає

Для тесту T-317 на Pi (Debian 12):
1. **systemd 252 < 254** — `ImportCredential` не діє: журнал запитів і кеш не пишуться на диск, рестарт = порожній
   журнал. Варіант — `LoadCredential=` (systemd 247+) у drop-in домашньої лабораторії або в unit пакета.
2. **Адреси клієнта в журналі немає** — для мережі не видно, хто питав (Pi-hole і AdGuard це показують). Для
   однієї машини не потрібно було; для резолвера мережі — головний пробіл перегляду.
3. **Немає паузи з CLI** (`disable 5m`) — швидкий обхід, коли «щось не відкривається» у когось у мережі.
4. **Немає `allow`/`deny`/`query` з CLI** — лише сторінка через `ssh -L`; для швидкої правки з телефона чи SSH
   незручно.
5. **Немає бекапу/відновлення** одним кроком (аналог Teleporter).

Загалом, у порядку користі:
6. Встановлення й оновлення: немає apt/rpm-репозиторію й автооновлення (лишок T-313), немає скрипта на один рядок і
   Docker-образу.
7. Мережеві таблиці (`[lan]`, `[plain_dns]`) — лише правка файлу з зупинкою служби; у Pi-hole/AdGuard — з вебу.
8. Шифрований DNS для клієнтів LAN (T-312) — AdGuard уміє DoH/DoT/DoQ.
9. Довга статистика (графіки за дні, топ клієнтів/доменів) — у нас лише живий журнал (T-140 — топ доменів).
10. DHCP — свідомо поза задачею (у домашній мережі його роздає роутер).
11. armv6/7 і інші ОС — лише x86_64/aarch64.

Що в нас є, чого там немає: кворум кількох фільтрувальних провайдерів по DoH (апстріми ніколи не бачать запит
відкритим текстом), обов'язковий ACL для LAN, вебінтерфейс не виставлений у мережу, жорсткий unit systemd без
root, `selftest` з порадами, перевірка походження пакетів (attestation).

## Джерела

- Pi-hole: docs.pi-hole.net — `main/basic-install/`, `main/prerequisites/`, `main/pihole-command/`,
  `ftldns/configfile/`, `docker/`, `main/update/`, `main/uninstall/`, `api/auth/`, `main/post-install/`,
  `database/query-database/`.
- AdGuard Home: adguard-dns.io/kb/adguard-home/ — `getting-started/`, `faq/`, `configuration/`,
  `running-securely/`, `encryption/`; github.com/AdguardTeam/AdGuardHome — README, `openapi/`, wiki `Platforms`,
  `DHCP`, `Docker`.
- Ми: `packaging/linux/README.md`, `SERVICES.md`, `CONFIGURATION.md`.
