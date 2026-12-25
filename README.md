# Lab 8: Vulnerability Assessment & Exploitation — Doomsday: 1

**Individual Lab Report | Boot2Root Vulnerability Assessment (VulnHub)**

| | |
|---|---|
| **Name** | Muhammad Imran Zafri bin Mohd Suhaini |
| **Class / Group** | L01-B03 |
| **Student ID** | 52215226113 |
| **Course** | IKB21403 — Vulnerability Analysis |

> **Target VM:** [Doomsday: 1](https://www.vulnhub.com/entry/doomsday-1,413/) by c0rruptedb1t
> **Scenario:** The Stheno Corporation is running a "Doomsday Device" on a countdown. The task is to assess the machine, gain access, disable the device, and retrieve the flag from `http://192.168.56.105/flag.php`.
> **Status:** This report documents the full assessment from reconnaissance through to the identified foothold vector on the custom development service. The final exploitation steps (binary patching for the shell, privilege escalation, and disabling the device) are listed as *work in progress*.

---

## 1. Objective

The goal of this lab is to perform a structured vulnerability assessment against a deliberately vulnerable target, following a proper methodology rather than random attempts:

1. Set up an isolated lab network.
2. Discover the target and map every open service (scanning).
3. Enumerate each service to find weaknesses.
4. Identify and exploit the vulnerabilities found.
5. Use the access gained to reach the scenario objective (disable the device, get the flag).

This is a **Vulnerability Analysis** exercise: each exploit is used to *prove* a weakness is real, and every step is tied back to the underlying vulnerability that made it possible.

---

## 2. Lab Environment Setup

Both the attacker (Kali Linux) and the two Doomsday VMs run inside VirtualBox on an **isolated host-only network**, so the vulnerable machine cannot reach the internet. The target requires the exact addressing below.

| Setting | Value |
|---|---|
| Host-only adapter | `192.168.56.1` / `255.255.255.0` |
| DHCP server | `192.168.56.100`, range `.101`–`.254` |
| Target (Doomsday Server) | `192.168.56.105` |
| Control Server | `192.168.56.107` |

![Figure 1: Host-only network and DHCP configuration](evidence/fig01-network-config.png)
*Figure 1: The VirtualBox host-only adapter set to `192.168.56.1/24` with DHCP enabled, matching the addressing the target's firewall expects.*

**Explanation:** Both Doomsday VMs must be powered on at the same time for the scenario to work. Keeping everything on a host-only network ensures the vulnerable machine is contained and cannot be reached from outside the lab.

---

## 3. Phase 1 — Host Discovery

Before scanning ports, I confirmed the target was reachable from Kali.

```
ping -c 3 192.168.56.105
```

![Figure 2: Successful ping to the target](evidence/fig02-ping.png)
*Figure 2: The target replies to ICMP with 0% packet loss, confirming connectivity.*

---

## 4. Phase 2 — Port & Service Scanning

I first ran a service/version scan, then a **full** port scan of all 65,535 ports.

```
nmap -sV -sC 192.168.56.105
sudo nmap -p- -Pn -T4 --min-rate 1000 192.168.56.105 -oN nmap-fullports.txt
```

![Figure 3: Service and version detection](evidence/fig03-nmap.png)
*Figure 3: Nmap `-sV -sC` identifying the services behind the common ports.*

![Figure 17: Full port scan revealing the custom service](evidence/fig17-fullscan-30109.png)
*Figure 17: The full `-p-` scan uncovers a fourth, non-standard port — `30109/tcp` — behind the firewall.*

| Port | Service | Version | Notes |
|---|---|---|---|
| 22/tcp | SSH | OpenSSH 7.9p1 (Debian) | Remote login — no credentials yet |
| 80/tcp | HTTP | Apache 2.4.38 | Web server — main attack surface |
| 110/tcp | POP3 | *custom / unrecognised* | Home-made mail service |
| 30109/tcp | *unknown* | *custom binary service* | The "Stheno Dev Tool" server (found only on a full scan) |

**Explanation:** A quick scan only shows the common ports. The target has an aggressive firewall (65,000+ ports show as *filtered*), and a first `-p-` attempt was cut short by its packet-drop rate. Re-running with `--min-rate 1000` pushed the scan through and revealed **port 30109** — a custom service that turns out to be central to the foothold. **Lesson:** always confirm a full port scan actually completes; a missed high port can hide the entire attack path.

---

## 5. Phase 3 — Web Enumeration

### 5.1 The website

```
curl -i http://192.168.56.105/
```

![Figure 4: The Stheno Corporation website](evidence/fig04-homepage.png)
*Figure 4: The homepage — a "Stheno Corporation" page with a countdown to the Doomsday Device activating.*

**Explanation:** The countdown is handled entirely in the browser (client-side JavaScript), so the timer itself is not a vulnerability — it is scenario dressing.

### 5.2 Directory listing (Information Disclosure)

```
curl -s http://192.168.56.105/resources/
```

![Figure 5: Directory listing enabled on /resources/](evidence/fig05-resources-listing.png)
*Figure 5: The `/resources/` folder has **directory listing enabled**, exposing every file inside it.*

**Explanation:** The server is misconfigured to list the full contents of `/resources/`. This is an **Information Disclosure** weakness. (The fonts/images here were checked for hidden data and confirmed clean, so they are not relevant findings.)

### 5.3 Discovering a hidden login page

The firewall blocks automated directory scanners (e.g. Gobuster), but normal `curl` requests are allowed, so I enumerated common paths with `curl`, which bypasses the filter.

```
for p in admin login mail panel webmail backup config index.php; do
  echo -n "$p -> "; curl -s -o /dev/null -w "%{http_code}\n" "http://192.168.56.105/$p"
done
```

![Figure 6: Hidden /login page discovered](evidence/fig06-login-found.png)
*Figure 6: `login` returns HTTP 301, revealing a hidden `/login/` directory the scanner could not reach.*

```
curl -iL http://192.168.56.105/login/
```

![Figure 7: The Stheno Corporation Login Portal](evidence/fig07-login-portal.png)
*Figure 7: The hidden login portal — a PHP form posting a username and password to `index.php`.*

---

## 6. Phase 4 — SQL Injection

### 6.1 Authentication bypass

```
Username: ' OR 1=1-- -
Password: x
```

![Figure 8: SQL injection bypasses the login](evidence/fig08-sqli-bypass.png)
*Figure 8: The injection logs in as **Administrator** without a valid password and reveals a "Query Email" admin feature.*

**Explanation:** The form builds its SQL query directly from user input. `' OR 1=1-- -` closes the username value and adds an always-true condition, so the query returns a valid row and logs us in; `-- -` comments out the rest. This is a textbook **authentication-bypass SQL injection**.

### 6.2 A second injection point

![Figure 9: Query Email returns a user's email](evidence/fig09-query-email.png)
*Figure 9: Querying `admin` returns `admin@stheno.org`, confirming this feature reads from the database.*

```
admin'-- -
```

![Figure 10: Injection confirmed on the Query Email field](evidence/fig10-sqli-confirm.png)
*Figure 10: Adding `'-- -` still returns the correct result, proving the input is placed directly into the query.*

### 6.3 Dumping the database (UNION injection)

```
' UNION SELECT group_concat(table_name) FROM information_schema.tables WHERE table_schema=database()-- -
```

![Figure 11: Database table enumeration](evidence/fig11-table.png)
*Figure 11: The database contains one table: `users`.*

```
' UNION SELECT group_concat(column_name) FROM information_schema.columns WHERE table_name='users'-- -
```

![Figure 12: Column enumeration](evidence/fig12-columns.png)
*Figure 12: The `users` table includes `username`, `password`, `accountType`, and `email`.*

```
' UNION SELECT group_concat(username,0x3a,password) FROM users-- -
```

![Figure 13: Full credential dump](evidence/fig13-cred-dump.png)
*Figure 13: Every username and password hash extracted from the database.*

**Explanation:** A `UNION` injection appends our own `SELECT` so its results render on the page. I queried the database catalogue (`information_schema`) for the table and column names, then dumped every account. The passwords are stored as **unsalted MD5 hashes** — a serious weakness, because unsalted MD5 is trivial to crack.

---

## 7. Phase 5 — Password Cracking

```
john --format=raw-md5 --wordlist=/usr/share/wordlists/rockyou.txt hashes.txt
john --format=raw-md5 --show hashes.txt
```

![Figure 14: John the Ripper cracks a password](evidence/fig14-john-crack.png)
*Figure 14: John cracks robert's hash to the password **`dexter`**.*

**Explanation:** Because the hashes are unsalted MD5, John matches them against common passwords almost instantly. This yields valid credentials: **`robert : dexter`**.

---

## 8. Phase 6 — Accessing the Mail Service (POP3)

The cracked credentials did not work on SSH, which indicated they belong to the mail/web system, not a Linux account. I used them on the custom POP3 service (port 110).

```
nc -nv 192.168.56.105 110
USER robert
PASS dexter
LIST
RETR 1   (repeated for each message)
```

![Figure 15: Reading robert's mailbox over POP3](evidence/fig15-pop3-mail.png)
*Figure 15: Logged into robert's mailbox, revealing internal emails with sensitive information.*

**Explanation:** `robert:dexter` authenticated to the POP3 server, exposing several emails that leaked:

- A **door code**: `7589`
- A **temporary developer login password** (for the "remote development software")
- A **zip password**: `5Ve4QVgqrtmCbBfwWDh6QyTz3baLf6`
- A reference to a **"Main Controller" dev package**

This is a **Sensitive Information Disclosure** issue — credentials and access codes should never be sent in plain-text email.

---

## 9. Phase 7 — Arbitrary File Read (LOAD_FILE)

I escalated the SQL injection into an arbitrary file read using MySQL's `LOAD_FILE()`.

```
' UNION SELECT LOAD_FILE('/etc/passwd')-- -
```

![Figure 16: Reading /etc/passwd through SQL injection](evidence/fig16-loadfile-passwd.png)
*Figure 16: `/etc/passwd` read through the injection, revealing the real Linux accounts.*

**Explanation:** Because the database user has file privileges, the injection can read files directly from disk. `/etc/passwd` revealed the real login accounts (shell `/bin/bash`): **`stheno`** (UID 1000) and **`developer`** (UID 1001, *"Stheno Software Engineer"*). The `developer` account matches the "remote development software" mentioned in the leaked email.

---

## 10. Phase 8 — The Custom Development Service (Port 30109)

The full port scan (Figure 17) exposed a custom binary service on **port 30109**. A raw connection returns no banner, confirming it uses a non-standard protocol that needs its own client.

```
nc -nv 192.168.56.105 30109
```

**Explanation:** Standard tools can't talk to this service — it needs the vendor's "Stheno Dev Tool" client, which is distributed as a downloadable dev package.

### 10.1 Retrieving the dev package

The dev package is hosted on the web server. Downloaded and extracted using the **zip password recovered from robert's mailbox**:

```
wget http://192.168.56.105/login/A4YzJuxf6RxxNQF9/SthenoDev.zip
7z x -p'5Ve4QVgqrtmCbBfwWDh6QyTz3baLf6' SthenoDev.zip
```

![Figure 18: Downloading and extracting the dev package](evidence/fig18-dev-package.png)
*Figure 18: The package extracts to `SthenoDevTool` (the client binary), `Project Atlas.pdf` (documentation), and `STHENODEV.mp4`.*

### 10.2 Inspecting the client and documentation

```
file SthenoDevTool
./SthenoDevTool
```

![Figure 19: The SthenoDevTool client](evidence/fig19-devtool-usage.png)
*Figure 19: `SthenoDevTool` is a 64-bit ELF (not stripped) with two modes — `-s` Server and `-c` Client.*

The bundled `Project Atlas.pdf` documents the control architecture and, crucially, the device's command interface:

![Figure 21: Main Controller interface specification (from Project Atlas.pdf)](evidence/fig21-controller-api.png)
*Figure 21: The Main Controller API — commands such as `RQTHURST` (thrust 0-255), `RQX`/`RQY`/`RQZ` (tilt), `TEMPRQ` (temperature), `CLOCK`, and `FLIGHTPLAN`, each read/written as files. This is the interface used to control — and disable — the doomsday device.*

**Explanation:** The documentation states the development environment reached through this tool is *"a shell provided by the corporation."* In other words, connecting with the client in `-c` mode drops the user into a shell on the target — the intended foothold.

---

## 11. Phase 9 — Foothold Vector Identified

Running the client in connect mode is **deliberately blocked**:

```
./SthenoDevTool -c 192.168.56.105
```

![Figure 20: Client mode disabled](evidence/fig20-client-disabled.png)
*Figure 20: The client refuses to connect — "connecting with the client has been disabled until further notice."*

**Explanation:** The binary contains a check that aborts client mode. Because the binary is **not stripped**, this check can be located and patched out, re-enabling the connection to port 30109. Once connected, the "shell" development environment (whose input is passed to the OS with no filtering) provides **command execution on the target** — the initial foothold. This is the vulnerability chain's final link and is the current work-in-progress step (see below).

---

## 12. Summary of Vulnerabilities Found

| # | Vulnerability | Location | Risk | Recommended Fix |
|---|---|---|---|---|
| 1 | SQL Injection (auth bypass) | `/login/` form | Critical | Use parameterised queries (prepared statements) |
| 2 | SQL Injection (data extraction) | "Query Email" feature | Critical | Parameterise queries; least-privilege DB account |
| 3 | Arbitrary File Read | SQLi + `LOAD_FILE()` | High | Remove `FILE` privilege from the web DB user; set `secure_file_priv` |
| 4 | Weak password storage | `users` table | High | Store passwords as salted hashes (bcrypt/Argon2), not MD5 |
| 5 | Information Disclosure | `/resources/` directory listing | Medium | Disable directory listing (`Options -Indexes`) |
| 6 | Sensitive data in email | POP3 mailbox | Medium | Never send passwords/codes in plain-text email |
| 7 | Sensitive dev package exposed on web | `/login/.../SthenoDev.zip` | Medium | Do not host dev tooling on the public web root |
| 8 | Insecure custom service design | Port 30109 "dev shell" | High | Remove shell-style dev services from production; authenticate properly |

---

## 13. Work Remaining (to be completed)

- **Gain the shell:** patch the `SthenoDevTool` binary to bypass the "client disabled" check, connect to port 30109, and use the unfiltered dev shell for command execution on the target (initial foothold).
- **Privilege escalation:** enumerate for a path to `root` (sudo rules, SUID binaries, cron jobs).
- **Disable the device & get the flag:** use the Main Controller API (Figure 21) to neutralise the doomsday device, then retrieve the flag from `http://192.168.56.105/flag.php`.

---

## 14. Tools Used

Nmap · curl · John the Ripper · Netcat · 7-Zip · pdftotext · MySQL `LOAD_FILE` / `information_schema` · Firefox

---

## 15. References

1. VulnHub — *Doomsday: 1*. https://www.vulnhub.com/entry/doomsday-1,413/
2. Nmap Reference Guide. https://nmap.org/book/man.html
3. OWASP — *SQL Injection*. https://owasp.org/www-community/attacks/SQL_Injection
4. PortSwigger Web Security Academy — *SQL injection*. https://portswigger.net/web-security/sql-injection
5. PortSwigger — *SQL injection UNION attacks*. https://portswigger.net/web-security/sql-injection/union-attacks
6. OWASP — *Web Security Testing Guide (Information Disclosure)*. https://owasp.org/www-project-web-security-testing-guide/
7. MySQL Documentation — *String Functions (`LOAD_FILE`)*. https://dev.mysql.com/doc/refman/8.0/en/string-functions.html#function_load-file
8. Openwall — *John the Ripper*. https://www.openwall.com/john/
9. OWASP — *Password Storage Cheat Sheet*. https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
10. OWASP — *Command Injection*. https://owasp.org/www-community/attacks/Command_Injection
