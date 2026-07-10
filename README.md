# MITRE ATT&CK Mastery Course_ MrEchoFi Lesson
### From Zero to Purple Team — 5 Chapters, Fully Hands-On

> **Who this is for:** Complete beginners who want to walk away thinking like both an attacker *and* a defender, through to intermediate/advanced students who want exam-accurate technique IDs, real detection logic, and lab practice.
>
> **How to read this:** Every chapter follows the same shape — Plain-English story → Technical deep dive → Diagram → Tactic/Technique/Detection table → Detection engineering (real query logic) → Hands-on lab → Knowledge check → Answer key. Do the labs. Reading alone will not build the muscle memory.

---

## Table of Contents

1. [Chapter 1 — Foundations: The Matrix, the Language, the Mental Model](#chapter-1)
2. [Chapter 2 — Credential Access: Kerberoasting Deep Dive](#chapter-2)
3. [Chapter 3 — Lateral Movement: Pass the Hash Deep Dive](#chapter-3)
4. [Chapter 4 — Persistence & Defense Evasion: Golden Tickets and Tool Tampering](#chapter-4)
5. [Chapter 5 — Exfiltration & the Purple Team Capstone: Building a Coverage Map](#chapter-5)
6. [Appendix — Glossary, Cheat Sheet, Further Resources](#appendix)

---

<a name="chapter-1"></a>
# Chapter 1 — Foundations: The Matrix, the Language, the Mental Model

## 1.1 Explain it like I'm five

Imagine a burglar breaking into a house. There isn't just one way to do it — they could:
- Pick the lock (**how**)
- ...to get inside (**why** — their goal is "gain entry")

Or they could:
- Cut the phone line (**how**)
- ...to stop the alarm calling the police (**why** — their goal is "avoid detection")

**MITRE ATT&CK is a giant, shared encyclopedia that separates the WHY from the HOW for computer break-ins.**

- The **WHY** is called a **Tactic** (e.g., "Credential Access" — the attacker's goal is to steal passwords)
- The **HOW** is called a **Technique** (e.g., "Kerberoasting" — the specific method used to steal those passwords)

Both burglars and security guards use the same encyclopedia. That's the whole point: **it's a shared vocabulary** so that when a red teamer says "I did T1558.003," a blue teamer instantly knows exactly what happened, what log to check, and what tactic it served — without any back-and-forth explaining.

## 1.2 The technical deep dive

MITRE ATT&CK (Adversarial Tactics, Techniques, and Common Knowledge) is a publicly maintained knowledge base run by MITRE Corporation, built from real observed intrusions (not theoretical attacks). It's organized as a **matrix**:

```
                    TACTIC 1        TACTIC 2        TACTIC 3        TACTIC 4
                 (Initial Access) (Execution)    (Persistence)  (Credential Access)
                 ───────────────  ───────────    ─────────────  ──────────────────
Technique A      Phishing         PowerShell     Registry Run   Kerberoasting
Technique B      Valid Accounts   WMI            Scheduled Task OS Credential
                                                                  Dumping
Technique C      Supply Chain     Cmd Shell      Startup Folder Brute Force
```

Each **column is a Tactic** (the adversary's objective at that stage). Each **cell is a Technique** the adversary could use to achieve that tactic. Many techniques break down further into **Sub-techniques** (e.g., T1558 "Steal or Forge Kerberos Tickets" splits into T1558.001 Golden Ticket, T1558.002 Silver Ticket, T1558.003 Kerberoasting, T1558.004 AS-REP Roasting).

### The 4-level hierarchy

```mermaid
graph TD
    A[Tactic<br/><i>WHY — the goal</i><br/>Credential Access] --> B[Technique<br/><i>HOW — general method</i><br/>T1558 Steal or Forge Kerberos Tickets]
    B --> C[Sub-technique<br/><i>HOW — specific method</i><br/>T1558.003 Kerberoasting]
    C --> D[Procedure<br/><i>the exact real-world execution</i><br/>APT29 using Rubeus to request<br/>service tickets then crack offline with Hashcat]
```

### The 14 Enterprise Tactics (memorize this order — it roughly follows an attack's lifecycle)

| # | Tactic | Attacker's goal in plain English |
|---|--------|-----------------------------------|
| 1 | **Reconnaissance** | Learn about the target before touching it |
| 2 | **Resource Development** | Build/buy/steal the tools and infrastructure needed |
| 3 | **Initial Access** | Get the first foothold into the network |
| 4 | **Execution** | Run malicious code on a system |
| 5 | **Persistence** | Survive reboots, password changes, logoffs |
| 6 | **Privilege Escalation** | Get higher permissions than they started with |
| 7 | **Defense Evasion** | Avoid being detected or blocked |
| 8 | **Credential Access** | Steal usernames/passwords/tickets/keys |
| 9 | **Discovery** | Map out the environment they're now inside |
| 10 | **Lateral Movement** | Move from one machine to another |
| 11 | **Collection** | Gather the data they actually want |
| 12 | **Command and Control (C2)** | Maintain a communication channel back to themselves |
| 13 | **Exfiltration** | Steal the data out of the network |
| 14 | **Impact** | Disrupt, destroy, or manipulate (ransomware, wipers, etc.) |

> 💡 **Memory trick:** *"Real Robbers Ideally Enjoy Picking Padlocks, Carefully Dodging Cops, Looking Confidently, Cutting In."* — first letters of each tactic in order. Silly, but it works.

### Why this matters — the shared language in action

```mermaid
sequenceDiagram
    participant RT as Red Team
    participant ATT as ATT&CK Matrix (shared reference)
    participant BT as Blue Team

    RT->>ATT: Plans operation: T1558.003 → T1550.002 → T1567.002
    Note over RT: "I will Kerberoast, then Pass-the-Hash,<br/>then exfil to cloud storage"
    BT->>ATT: Maps existing detections to same IDs
    Note over BT: "We have a detection for T1558.003 (4769 + RC4)<br/>but NOTHING for T1567.002!"
    BT->>BT: Gap found BEFORE the real attacker finds it
```

This is the entire value proposition: **instead of the blue team guessing what might be attacked, and the red team guessing what might be detected, both sides plan and defend against the exact same numbered catalog.** Coverage gaps become visible, measurable, and prioritizable — not vibes.

## 1.3 Meet ATT&CK Navigator

ATT&CK Navigator (a free web tool from MITRE) lets you build a "layer" — a colored heat-map over the whole matrix — showing:
- 🟩 Green = "we have strong detection here"
- 🟨 Yellow = "we have partial/weak detection here"
- 🟥 Red = "we have zero detection here — this is a gap"

```
┌─────────────────────────────────────────────────────────────┐
│                   ATT&CK NAVIGATOR LAYER                     │
│                                                                │
│  Credential Access        Lateral Movement      Exfiltration │
│  ┌──────────────┐        ┌──────────────┐      ┌───────────┐│
│  │ T1558.003     │ 🟩     │ T1550.002    │ 🟨    │ T1567.002 ││ 🟥
│  │ Kerberoasting │        │ Pass the Hash│       │ Cloud Exfil││
│  └──────────────┘        └──────────────┘       └───────────┘│
│                                                                │
│   Strong detection         Partial detection      NO detection│
│   (4769 + RC4 rule)        (4624 rule exists,      (nothing   │
│                             but noisy/incomplete)   built yet)│
└─────────────────────────────────────────────────────────────┘
```

We will build exactly this kind of layer by hand in **Chapter 5**.

## 1.4 Hands-on Practice Lab 1.1

**Task A — Tactic or Technique?** For each item below, write whether it is a *Tactic* (a goal/why) or a *Technique* (a method/how).

1. "Steal saved browser passwords"
2. "Lateral Movement"
3. "Use a phishing email with a malicious macro"
4. "Discovery"
5. "Dump LSASS process memory"

**Task B — Build a mini attack chain.** You are a red teamer. Using only the 14 tactic names from the table above, write a 5-step *tactic-level* plan (just the tactic names, in a logical order) for compromising a company and stealing their customer database. Do not use technique names yet — just the tactics.

**Task C — Navigator thinking.** If your SOC (Security Operations Center) has detections for Initial Access and Execution, but nothing for Lateral Movement or Exfiltration, which tactic should you prioritize building a detection for first, and why? (There's no single right answer — justify your reasoning based on the attack lifecycle.)

### Answer Key 1.1

**Task A:**
1. Technique (the *how* of stealing passwords) — maps to T1555.003 Credentials from Web Browsers
2. Tactic (a goal/why)
3. Technique (the *how* of gaining initial access) — maps to T1566.001 Spearphishing Attachment
4. Tactic (a goal/why)
5. Technique (the *how* of credential access) — maps to T1003.001 LSASS Memory

**Task B (one valid answer):**
Initial Access → Execution → Credential Access → Lateral Movement → Exfiltration

**Task C (reasoning, not a single correct answer):**
A strong argument: prioritize **Lateral Movement**, because if you can catch an attacker there, you stop them *before* they ever reach the sensitive data needed for Exfiltration — this is "left of boom" thinking. An equally valid counter-argument: prioritize **Exfiltration** because it's your last line of defense — even if every earlier tactic fails to detect the attacker, catching data leaving the building still prevents the actual damage. Both are defensible; real SOCs usually do both in parallel, but budget/time forces prioritization.

---

<a name="chapter-2"></a>
# Chapter 2 — Credential Access: Kerberoasting Deep Dive (T1558.003)

## 2.1 Explain it like I'm five

Imagine an office where employees don't carry keys around — instead, there's a **ticket booth** (like at a carnival) that hands out tickets proving "this person is allowed into this room." To get a ticket, you show your ID once at the start of the day.

Here's the catch: **the ticket booth will print a ticket for ANY employee who asks for one — even a low-level janitor asking for a ticket to the "Finance Server" room** — as long as that room exists. The ticket itself is sealed in an envelope that only the room's lock can open (encrypted with the *service account's* password hash).

A sneaky attacker with just a low-privilege domain account can walk up and request tickets for **every single room in the building**, take the sealed envelopes home, and try to pick the lock on each envelope at their own pace, offline, with no one watching. If the room's password is weak, they crack it open and now hold the real password for that high-value account.

**That's Kerberoasting.** The "ticket booth" is a Kerberos Key Distribution Center (KDC), and the "envelope" is a Kerberos service ticket encrypted with the service account's NTLM password hash.

## 2.2 Technical deep dive — how Kerberos actually works

Kerberos is the default authentication protocol in Active Directory (AD). Understanding the *legitimate* flow is required before you can understand the *abuse*.

```mermaid
sequenceDiagram
    participant U as User's Computer
    participant KDC as KDC / Domain Controller<br/>(Ticket Booth)
    participant SVC as Target Service<br/>(e.g., SQL Server)

    U->>KDC: 1. AS-REQ: "I am user Alice, here's proof (password hash)"
    KDC-->>U: 2. AS-REP: Ticket Granting Ticket (TGT)<br/>"Alice is legit, valid for 10 hours"

    U->>KDC: 3. TGS-REQ: "Here's my TGT, give me a ticket<br/>for SQL-SVC service account"
    Note over KDC: KDC does NOT check if Alice<br/>is actually allowed on SQL-SVC yet!<br/>It just encrypts a ticket using<br/>SQL-SVC's own password hash.
    KDC-->>U: 4. TGS-REP: Service Ticket (TGS)<br/>encrypted with SQL-SVC's NTLM hash

    U->>SVC: 5. AP-REQ: Present the TGS to SQL-SVC
    SVC->>SVC: 6. SQL-SVC decrypts ticket with its<br/>own password hash — if it opens,<br/>access is granted
```

**The critical insight for Kerberoasting:** In step 4, the KDC will hand out a TGS (service ticket) for *any* Service Principal Name (SPN) that exists in AD, to *any* authenticated user, **without first verifying that user should have access.** Access control happens later, at the service itself (step 6) — not at ticket-issuing time. This is by design, not a bug — but it creates the opportunity.

### The attack itself, step by step

1. Attacker compromises **any** low-privilege domain user account (even a regular employee's account is enough)
2. Attacker queries AD for all accounts with an SPN registered — these are typically **service accounts** (e.g., `MSSQLSvc/sql01.corp.local`), often set up years ago and forgotten
3. For every SPN found, attacker requests a TGS ticket (step 3-4 above) — this is 100% normal-looking Kerberos traffic
4. Attacker takes the tickets **offline** (no more network traffic, no more logs generated)
5. Attacker attempts to crack the encryption offline using tools like Hashcat, trying millions of password guesses per second, completely unmonitored
6. If the service account's password is weak (and service account passwords are *notoriously* weak and never rotated), the attacker now has the **plaintext password of that service account** — which is very often a Domain Admin or has excessive privileges

### Why service accounts specifically?

```mermaid
graph LR
    A[Service Accounts] --> B["Set up once,<br/>years ago"]
    A --> C["Password never<br/>expires (by design,<br/>so the service<br/>doesn't break)"]
    A --> D["Often over-privileged<br/>(easier to grant<br/>Domain Admin than<br/>troubleshoot permissions)"]
    B --> E[💀 Perfect Kerberoasting Target]
    C --> E
    D --> E
```

### Encryption type matters — the key detection insight

Modern, correctly-hardened Kerberos environments use **AES-256** encryption for tickets (strong, slow to crack). But legacy compatibility settings allow the **client to request RC4** encryption instead (weak, old, fast to crack) — and the KDC will happily comply if RC4 is not disabled.

Attacker tools (like Rubeus or Impacket's `GetUserSPNs.py`) will **deliberately request RC4 encryption** even if the environment supports AES, because RC4 tickets crack orders of magnitude faster. This single detail — *"why is this account, which normally uses AES, suddenly requesting an RC4 ticket?"* — is the entire foundation of the detection.

## 2.3 Tactic → Technique → Detection Table

| Tactic | Technique | Detection Logic |
|---|---|---|
| Credential Access | **T1558.003** Steal or Forge Kerberos Tickets: **Kerberoasting** | Windows **Event ID 4769** (A Kerberos service ticket was requested) where **Ticket Encryption Type = 0x17 (RC4-HMAC)** for a service account that historically/normally requests **0x12 (AES256)** |

## 2.4 Detection Engineering — building the actual rule

### Step 1 — Establish the baseline (this is the hard, unglamorous part of real detection engineering)

Before you can say "this is abnormal," you must know what "normal" looks like:

```
1. Pull 30 days of Event ID 4769 logs
2. Group by: Service Account Name + Encryption Type
3. Identify: which service accounts NORMALLY use AES256 (0x12)
4. Build an exception list for accounts that legitimately still use RC4
   (some old legacy apps genuinely can't support AES — document these!)
```

### Step 2 — Sigma rule (vendor-agnostic detection format)

```yaml
title: Kerberoasting via RC4 Downgrade on Service Ticket Request
id: 8ac72d31-9c7e-4b74-91f4-example0001
status: stable
description: >
  Detects Kerberos service ticket requests (TGS-REQ) using weak RC4
  encryption for accounts that normally use AES256, a strong indicator
  of Kerberoasting via tools like Rubeus or Impacket GetUserSPNs.
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4769
    TicketEncryptionType: '0x17'          # RC4-HMAC
  filter_known_legacy_accounts:
    ServiceName|contains:
      - 'LEGACY-APP-SVC'                   # your documented exceptions
  condition: selection and not filter_known_legacy_accounts
falsepositives:
  - Legacy applications that genuinely only support RC4
  - Misconfigured systems with AES disabled organization-wide
level: high
tags:
  - attack.credential_access
  - attack.t1558.003
```

### Step 3 — The same logic in KQL (Microsoft Sentinel / Defender)

```kql
SecurityEvent
| where EventID == 4769
| where TicketEncryptionType == "0x17"
| where ServiceName !in ("krbtgt", "LEGACY-APP-SVC$")   // exclude the domain's own ticket-granting account & known exceptions
| summarize RequestCount = count(), Accounts = make_set(TargetUserName) by ServiceName, bin(TimeGenerated, 1h)
| where RequestCount > 3   // one legit logon rarely requests the same SPN 3+ times in an hour
| order by RequestCount desc
```

### Step 4 — The same logic in Splunk SPL

```spl
index=windows EventCode=4769 Ticket_Encryption_Type="0x17"
| where NOT match(Service_Name, "krbtgt|LEGACY-APP-SVC")
| stats count as request_count, values(Account_Name) as requesting_users by Service_Name
| where request_count > 3
| sort - request_count
```

> ⚠️ **Real-world tuning tip:** A single RC4 ticket request is a *weak* signal (could be legacy compatibility). **One account requesting tickets for MANY different SPNs in a short window** is a *much stronger* signal — that's the actual Kerberoasting behavior pattern (an attacker enumerating every SPN in the domain), not a normal login.

## 2.5 Hands-on Practice Lab 2.1 — Log Analysis Exercise

Below are 5 simplified Event ID 4769 log entries. **You are the analyst. For each one, decide: SUSPICIOUS or NORMAL, and explain why.**

```
LOG 1:
  Time: 09:03:14
  Account: jsmith (regular employee)
  Service: MSSQLSvc/finance-db.corp.local
  Encryption: 0x12 (AES256)
  Note: jsmith logs into the finance app every morning at this time

LOG 2:
  Time: 02:47:01
  Account: jsmith (regular employee)
  Service: MSSQLSvc/finance-db.corp.local
  Encryption: 0x17 (RC4)
  Note: this account has requested 0x12 every day for the past 90 days

LOG 3:
  Time: 02:47:03  (2 seconds after LOG 2)
  Account: jsmith (regular employee)
  Service: HTTP/webapp01.corp.local
  Encryption: 0x17 (RC4)

LOG 4:
  Time: 02:47:04  (1 second after LOG 3)
  Account: jsmith (regular employee)
  Service: LDAP/dc01.corp.local
  Encryption: 0x17 (RC4)

LOG 5:
  Time: 14:15:00
  Account: svc-legacyprint (documented legacy service account)
  Service: SPOOLSV/printsvr01.corp.local
  Encryption: 0x17 (RC4)
  Note: this account has ALWAYS used RC4 — it's a 15-year-old print server that can't support AES
```

### Answer Key 2.1

- **LOG 1: NORMAL.** Correct encryption type (matches baseline), business hours, matches known daily behavior pattern.
- **LOG 2: SUSPICIOUS.** Encryption downgrade from the account's established AES256 baseline to RC4, at 2:47 AM (highly unusual hour for this user), for a high-value target (finance database).
- **LOG 3 & LOG 4: SUSPICIOUS — and together with LOG 2, this is a CONFIRMED Kerberoasting pattern.** Same account requesting tickets for THREE different services within 3 seconds, all downgraded to RC4, all outside business hours. This is the "enumerate every SPN in the domain" signature — a human doesn't manually log into 3 unrelated systems 1-2 seconds apart at 3 AM; a script does.
- **LOG 5: NORMAL (but should be flagged for remediation, not incident response).** This matches the documented, known-legacy exception. The right action isn't "raise an alarm" — it's "this print server should have been decommissioned years ago; put it on the modernization backlog."

**Key takeaway from this lab:** Detection isn't about a single log line — it's about **behavioral clustering over a short time window against a known baseline.** This is the core skill of a detection engineer.

---

<a name="chapter-3"></a>
# Chapter 3 — Lateral Movement: Pass the Hash Deep Dive (T1550.002)

## 3.1 Explain it like I'm five

Imagine a hotel where, instead of a physical key, your room card is actually just **a photocopy of your fingerprint.** The front desk doesn't check if it's really your finger touching the scanner — it just checks if the photocopy *matches* a fingerprint on file.

Now imagine a thief steals the *photocopy* of your fingerprint (not your actual finger, just a copy of the *shape*). They can now walk up to ANY door in the hotel and hold up the photocopy, and the scanner says "yep, matches, come in" — **even though the thief never touched your real finger and doesn't know what it "really" looks like.**

**That's Pass the Hash.** Windows doesn't always need your actual plaintext password to prove who you are over the network — it can authenticate using just the **hashed** (mathematically scrambled) version of your password. If an attacker steals that hash (without ever cracking it back into a real password), they can present the *hash itself* to other computers and get logged in, exactly like a legitimate user — because the receiving computer only checks "does this hash match what's on file," not "do you actually know the plaintext password."

## 3.2 Technical deep dive — NTLM authentication and the abuse

### The legitimate NTLM flow

```mermaid
sequenceDiagram
    participant C as Client (User's PC)
    participant S as Target Server
    participant DC as Domain Controller

    C->>S: 1. I want to authenticate as Alice
    S-->>C: 2. Challenge: here's a random number (nonce)
    C->>C: 3. Client encrypts the nonce using<br/>Alice's NTLM password HASH (not the plaintext!)
    C->>S: 4. Response: here's the encrypted nonce
    S->>DC: 5. Server asks DC: "does this response<br/>match what Alice's hash would produce?"
    DC-->>S: 6. Yes/No
    S-->>C: 7. Access granted/denied
```

**The critical insight:** In step 3, the client never needs Alice's actual plaintext password in that moment — it only needs the **NTLM hash** (which is stored on the local machine after the user's last real login, cached for convenience). This is normal, by-design NTLM behavior.

### Where the attacker gets the hash

The hash typically comes from dumping **LSASS memory** (Local Security Authority Subsystem Service — the process that holds credential material in memory) on a machine the attacker has already compromised. Tools like Mimikatz can extract these hashes directly from memory.

### The attack itself

```mermaid
graph TD
    A["Step 1: Attacker compromises<br/>Workstation-A (e.g., via phishing)"] --> B["Step 2: Attacker dumps LSASS memory<br/>on Workstation-A, extracts NTLM hash<br/>of Alice (who logged in previously)"]
    B --> C["Step 3: Attacker uses tool (Mimikatz,<br/>Impacket psexec.py) to inject the HASH<br/>(not plaintext password) into a new session"]
    C --> D["Step 4: Attacker authenticates to<br/>Server-B, Server-C, Server-D...<br/>using Alice's stolen hash"]
    D --> E["Step 5: Attacker now has Alice's<br/>access level on EVERY machine<br/>where Alice's hash is valid"]

    style B fill:#f96,stroke:#333
    style D fill:#f96,stroke:#333
```

**Why this is so dangerous:** if Alice is a Domain Admin or Helpdesk technician who logs into many machines to do her job, her hash is now **cached on every single machine she's ever logged into.** One compromised workstation can cascade into control of the entire domain, because the attacker never needed to crack anything — they just replayed the hash as-is.

### The tell-tale sign: same hash, many hosts

```
Workstation-A (compromised)  →  Alice's hash extracted
        │
        ├──► Server-B  (logon type 3, NTLM)  ← same hash used here
        ├──► Server-C  (logon type 3, NTLM)  ← same hash used here
        ├──► Server-D  (logon type 3, NTLM)  ← same hash used here
        └──► Server-E  (logon type 3, NTLM)  ← same hash used here

        ⏱ All within an 8-minute window — a human doesn't
           manually RDP/PsExec into 4 servers that fast
```

## 3.3 Tactic → Technique → Detection Table

| Tactic | Technique | Detection Logic |
|---|---|---|
| Lateral Movement | **T1550.002** Use Alternate Authentication Material: **Pass the Hash** | Windows **Event ID 4624** with **Logon Type 3** (network logon) using **NTLM** where the environment is configured/expected to use Kerberos; correlated with the **same NTLM hash value reused across multiple distinct hosts** in a short time window |

## 3.4 Detection Engineering

### Why "NTLM where Kerberos is expected" matters

In a healthy, modern AD environment, machine-to-machine authentication *should* almost always use Kerberos (it's the default when both machines can reach a Domain Controller and use hostnames, not IPs). **NTLM authentication between domain-joined machines is comparatively rare and worth extra scrutiny** — it often shows up when:
- An attacker tool explicitly forces NTLM (because Pass-the-Hash tools work with hashes, not Kerberos tickets)
- Someone is connecting via raw IP address instead of hostname (which can't use Kerberos)

### Sigma rule

```yaml
title: Potential Pass the Hash via Anomalous NTLM Logon
id: 3fbc9e21-1234-4a5c-88ee-example0002
status: stable
description: >
  Detects network logons (Type 3) using NTLM authentication package
  in environments where Kerberos is expected, a strong indicator of
  Pass the Hash lateral movement.
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4624
    LogonType: 3
    AuthenticationPackageName: 'NTLM'
  filter_ip_based_legacy:
    WorkstationName: ''      # legitimate edge cases you've documented
  condition: selection and not filter_ip_based_legacy
falsepositives:
  - Legacy applications not Kerberos-compatible
  - Cross-forest trust scenarios without proper Kerberos delegation
level: medium
tags:
  - attack.lateral_movement
  - attack.t1550.002
```

### The correlation query that actually catches it (this is the important part)

A single NTLM logon is a *weak* signal. **The same hash/account authenticating to multiple distinct hosts in a short window is the strong signal.** Here's that correlation in KQL:

```kql
SecurityEvent
| where EventID == 4624 and LogonType == 3 and AuthenticationPackageName == "NTLM"
| summarize DistinctHosts = dcount(Computer), HostList = make_set(Computer) by TargetUserName, bin(TimeGenerated, 15m)
| where DistinctHosts >= 3     // same account, 3+ different machines, 15-minute window
| order by DistinctHosts desc
```

```spl
index=windows EventCode=4624 Logon_Type=3 Authentication_Package=NTLM
| bucket _time span=15m
| stats dc(ComputerName) as distinct_hosts, values(ComputerName) as hosts by Account_Name, _time
| where distinct_hosts >= 3
| sort - distinct_hosts
```

## 3.5 Hands-on Practice Lab 3.1 — Spot the Pass the Hash

You're given a 20-minute window of logon events for the account `svc-helpdesk`. **Circle/list which entries are part of a Pass-the-Hash pattern, and explain the reasoning.**

```
09:00:00  svc-helpdesk  →  WKSTN-104     LogonType=2 (interactive)   Kerberos
09:04:12  svc-helpdesk  →  SRV-FILE01    LogonType=3 (network)       Kerberos
09:11:45  svc-helpdesk  →  SRV-SQL02     LogonType=3 (network)       NTLM
09:11:47  svc-helpdesk  →  SRV-WEB03     LogonType=3 (network)       NTLM
09:11:51  svc-helpdesk  →  SRV-DC01      LogonType=3 (network)       NTLM
09:11:53  svc-helpdesk  →  SRV-BACKUP04  LogonType=3 (network)       NTLM
09:30:00  svc-helpdesk  →  WKSTN-217     LogonType=2 (interactive)   Kerberos
```

### Answer Key 3.1

**The suspicious cluster is the 4 events between 09:11:45 and 09:11:53.**

Reasoning:
- All 4 use **NTLM** in an environment where the rest of the account's activity uses **Kerberos** — an anomaly against the baseline
- All 4 are **LogonType 3** (network logons, consistent with lateral movement, not someone sitting at a keyboard)
- All 4 happen within **8 seconds of each other**, across **4 completely different servers** — no human manually authenticates to 4 separate servers 2 seconds apart
- One of the targets is **SRV-DC01** — a Domain Controller — which dramatically raises the severity, since compromising a DC is close to full domain compromise

The 09:00:00 and 09:30:00 events are normal — regular interactive logons (LogonType 2, someone physically/RDP logging into their own workstation), using expected Kerberos, 30 minutes apart — completely consistent with a helpdesk technician's actual workday.

---

<a name="chapter-4"></a>
# Chapter 4 — Persistence & Defense Evasion: Golden Tickets and Tool Tampering

> 📌 **Correction/clarification before we begin:** In current MITRE ATT&CK, **Golden Ticket is T1558.001** (a sub-technique of *Steal or Forge Kerberos Tickets*, under **Credential Access**, with secondary use in Persistence and Privilege Escalation). **T1098.001** is actually **"Additional Cloud Credentials"** — a different technique under **Account Manipulation (Persistence)**, referring to attackers adding their own credential (like an API key or service principal secret) to a cloud identity to keep access even if the original password is rotated. We'll cover the real Golden Ticket (T1558.001) in depth below because it's one of the most important persistence techniques against Active Directory, and we'll also cover Additional Cloud Credentials (T1098.001) briefly so your IDs are fully exam-accurate.

## 4.1 Part A — Golden Ticket (T1558.001)

### Explain it like I'm five

Remember the "ticket booth" from Chapter 2? There's one very special employee at that ticket booth: the **master key maker** — a single account called **krbtgt** — whose password is used to sign *every single ticket* the booth ever prints, forever, for all employees, for all rooms.

If an attacker ever steals the master key maker's password (the krbtgt account's password hash), they can go home and **forge their own tickets from scratch** — no need to even ask the real ticket booth. They can print a ticket that says "this person is the CEO, allowed in every room, ticket valid for the next 10 years" — and because it's signed with the real master key, the booth (and every room) will accept it as 100% genuine, **even for a user account that doesn't even exist anymore.**

This is called a **Golden Ticket** because, like Willy Wonka's golden ticket, it grants access to *everything*, forged entirely outside the normal system.

### Technical deep dive

```mermaid
graph TD
    A["Attacker achieves Domain Admin<br/>(via ANY method — Kerberoasting,<br/>Pass the Hash, phishing, etc.)"] --> B["Attacker extracts the krbtgt<br/>account's NTLM hash from the<br/>Domain Controller (via DCSync or<br/>direct NTDS.dit extraction)"]
    B --> C["Attacker now holds the domain's<br/>master ticket-signing key"]
    C --> D["Attacker forges a TGT (Ticket<br/>Granting Ticket) completely offline —<br/>no interaction with the real DC needed"]
    D --> E["Forged ticket can claim ANY<br/>username, ANY group membership<br/>(e.g. Domain Admins), and ANY<br/>lifetime (default tools set 10 years)"]
    E --> F["💀 Attacker has persistent,<br/>near-undetectable domain-wide<br/>access — even surviving a full<br/>password reset of the compromised<br/>user account, because the forged<br/>ticket never touches that account"]

    style F fill:#f00,stroke:#333,color:#fff
```

**Why it's so dangerous for persistence specifically:** a Golden Ticket doesn't depend on any single user account staying valid. Even if the security team finds and resets the password of the account that was originally compromised, the Golden Ticket still works, because it was forged using the krbtgt key — the only real fix is **resetting the krbtgt password itself (twice, due to a two-hash retention quirk), which very few organizations do proactively.**

### Detection Logic

| Tactic | Technique | Detection Logic |
|---|---|---|
| Persistence / Defense Evasion / Credential Access | **T1558.001** Steal or Forge Kerberos Tickets: **Golden Ticket** | TGT lifetime anomalies (default max is 10 hours; forged tickets are often set to 10 years); **krbtgt password age** (should be rotated regularly — an old krbtgt password is a standing risk); **Event ID 4768** (TGT requested) for accounts that **don't exist in AD** or for tickets with implausible lifetimes |

### Detection engineering

```yaml
title: Potential Golden Ticket Use - Abnormal TGT Lifetime
id: 7d21ab98-abcd-4321-9911-example0003
status: stable
description: >
  Detects Kerberos TGT requests with implausibly long lifetimes,
  indicating a forged Golden Ticket rather than a normal AS-REQ.
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4768
  condition_lifetime:
    TicketLifetime|gt: '36000'    # far beyond the default 10-hour (36000s) max
  condition: selection and condition_lifetime
falsepositives:
  - Custom Group Policy explicitly extending max ticket lifetime (rare, should be documented)
level: critical
tags:
  - attack.persistence
  - attack.credential_access
  - attack.t1558.001
```

```kql
SecurityEvent
| where EventID == 4768
| where TicketOptions has "0x40810010"     // renewable + forwardable flags commonly seen in forged tickets
| where TicketEncryptionType == "0x17"     // RC4 is also common in older forging tools
| project TimeGenerated, TargetUserName, IpAddress, TicketEncryptionType
```

```spl
index=windows EventCode=4768
| eval lifetime_hours = Ticket_Lifetime/3600
| where lifetime_hours > 10
| table _time, Account_Name, Client_Address, lifetime_hours
```

> 🛡️ **The single best structural defense:** rotate the krbtgt password **twice**, 24 hours apart, on a recurring schedule (e.g., every 6 months, and always immediately after any suspected domain compromise). This invalidates every previously forged Golden Ticket, no detection rule required.

## 4.2 Part A2 — the ACTUAL T1098.001: Additional Cloud Credentials

### Explain it like I'm five

Imagine you have a work badge that lets you into the building. Now imagine that, on top of your badge, you secretly make a **second badge** for yourself under a fake name and register it in the building's system too. Even if security cancels your *original* badge, your secret second badge still works.

That's exactly what T1098.001 is, but in the cloud: an attacker who compromises a cloud application identity (like an Azure AD Service Principal or AWS IAM Role) **adds an extra credential (client secret, certificate, or API key) to that identity.** Even if the original owner rotates their password, the attacker's added credential keeps working.

### Detection Logic

| Tactic | Technique | Detection Logic |
|---|---|---|
| Persistence | **T1098.001** Account Manipulation: **Additional Cloud Credentials** | Cloud audit logs (Azure AD Audit Log "Add service principal credentials", AWS CloudTrail `CreateAccessKey`/`UpdateAccessKey`) for credentials added **outside of normal change-management windows**, especially on high-privilege service principals |

## 4.3 Part B — Defense Evasion: Disable or Modify Tools (T1562.001)

### Explain it like I'm five

Imagine a security guard whose job is to watch the security cameras. A clever burglar's first move, before doing anything else, is to **sneak into the guard booth and simply switch off the monitors** — not steal anything yet, just make sure nobody's watching.

**T1562.001 is exactly that**: before (or during) an attack, adversaries try to disable, uninstall, or reconfigure the security tools (EDR, antivirus, logging agents) that would otherwise catch them.

### Technical deep dive

```mermaid
graph LR
    A[Attacker gains local admin] --> B{Choose evasion method}
    B --> C["Stop/disable the<br/>EDR service directly<br/>(e.g., sc stop, taskkill)"]
    B --> D["Modify Sysmon config<br/>to stop logging specific<br/>event types"]
    B --> E["Add exclusions to<br/>antivirus for the<br/>attacker's own tools/folders"]
    B --> F["Uninstall the logging<br/>agent entirely"]
    C --> G[🎯 Attacker now operates<br/>with reduced/zero visibility]
    D --> G
    E --> G
    F --> G
```

### Detection Logic

| Tactic | Technique | Detection Logic |
|---|---|---|
| Defense Evasion | **T1562.001** Impair Defenses: **Disable or Modify Tools** | **EDR tamper-protection alerts** (most modern EDR agents self-report when someone tries to stop/uninstall them — this is a near-zero-false-positive signal); **Sysmon configuration change events** (comparing live config hash against a known-good baseline, since Sysmon Event ID 1 process creation logs going silent is itself suspicious) |

### Detection engineering

```yaml
title: Security Tool Tampering Attempt
id: 55acbf10-9988-4a12-b001-example0004
status: stable
description: >
  Detects attempts to stop, disable, or uninstall EDR/AV/logging
  services, a common precursor step to further malicious activity.
logsource:
  product: windows
  service: security
detection:
  selection_service_stop:
    EventID: 7036          # Service Control Manager: service entered stopped state
    ServiceName|contains:
      - 'Sense'             # Microsoft Defender for Endpoint
      - 'WinDefend'
      - 'Sysmon'
      - 'CrowdStrike'
      - 'CarbonBlack'
  selection_process:
    EventID: 1              # Sysmon process creation
    CommandLine|contains:
      - 'sc stop'
      - 'sc.exe config'
      - 'Set-MpPreference -DisableRealtimeMonitoring'
      - 'net stop'
  condition: selection_service_stop or selection_process
falsepositives:
  - Legitimate patching/maintenance windows (should be tightly scheduled and whitelisted)
level: critical
tags:
  - attack.defense_evasion
  - attack.t1562.001
```

```kql
SecurityEvent
| where EventID == 7036
| where ServiceName has_any ("Sense", "WinDefend", "Sysmon", "CrowdStrike", "CarbonBlack")
| where NewState == "Stopped"
| project TimeGenerated, Computer, ServiceName, NewState
```

```spl
index=windows (EventCode=7036 (ServiceName="*Sense*" OR ServiceName="*WinDefend*" OR ServiceName="*Sysmon*"))
| search NewState=Stopped
| table _time, ComputerName, ServiceName, NewState
```

> 🚨 **Golden rule of this technique:** any alert of this category, no matter how "quiet," should be treated as **high severity by default.** There is almost no legitimate business reason for a Sysmon config to silently change or an EDR agent to be stopped outside a documented maintenance window — the false-positive rate on a well-tuned rule here is extremely low, which makes it one of the highest-value, lowest-noise detections you can build.

## 4.4 Hands-on Practice Lab 4.1 — Building a Mini Detection Playbook

You're a new SOC analyst. Your manager hands you these three raw alerts and asks: **"Rank these by severity and tell me your first three response actions for the #1 alert."**

```
ALERT A: Sysmon Event ID 1 (process creation) stopped appearing on
         DC01 for the last 47 minutes. No corresponding maintenance
         ticket exists.

ALERT B: Event 4768 (TGT request) for account "svc-backup" with a
         ticket lifetime of 87,600 hours (10 years). Encryption
         type RC4. No corresponding change ticket for extended
         Kerberos policy.

ALERT C: A new client secret was added to the "Finance-Reporting-App"
         service principal in Azure AD, outside the documented monthly
         credential rotation window.
```

### Answer Key 4.1

**Ranking (highest to lowest severity): B > A > C**

- **Alert B (highest):** A 10-year TGT lifetime on a Domain Controller-adjacent service account is close to a textbook Golden Ticket indicator (T1558.001). This suggests **domain-wide, near-permanent compromise** is already in progress — the single most severe category of the three, because it implies attacker access to the krbtgt hash itself.
- **Alert A (second):** Sysmon logging going silent on a Domain Controller (T1562.001) is extremely serious on its own — DCs are the highest-value logging target in the whole environment — but by itself it's "evidence of evasion," not yet confirmed proof of a completed compromise the way Alert B is.
- **Alert C (third, but still real):** Suspicious cloud credential addition (T1098.001) is a genuine persistence indicator and should absolutely be investigated, but it's scoped to a single application, not domain-wide — smaller blast radius than A or B.

**First 3 response actions for Alert B:**
1. **Immediately isolate** any system currently using the `svc-backup` account's sessions, and disable the account pending investigation
2. **Begin krbtgt password rotation procedure (twice, 24 hours apart)** to invalidate any forged tickets domain-wide — this is the actual fix, not just detection
3. **Pull DCSync-related events (Event ID 4662 with specific GUIDs for replication rights)** on the Domain Controllers to determine *how* the krbtgt hash may have been extracted, so the root-cause entry point can be closed, not just the symptom

---

<a name="chapter-5"></a>
# Chapter 5 — Exfiltration & the Purple Team Capstone: Building a Coverage Map (T1567.002)

## 5.1 Explain it like I'm five

Imagine a company where every employee's laptop is allowed to talk to a small, known list of approved websites for work — the company email, the shared drive, maybe one approved cloud backup service. Now imagine a laptop suddenly starts sending huge files, at 3 AM, to a random personal cloud storage account nobody at the company has ever used before.

Nobody broke a lock. Nobody stole a badge. **The data just quietly walked out the front door, dressed up as "normal-looking web traffic to a cloud storage provider."**

**That's Exfiltration to Cloud Storage.** Attackers love this method because cloud storage traffic (Google Drive, Dropbox, personal OneDrive, Mega, etc.) looks almost identical to completely legitimate business traffic on the wire — same HTTPS, same well-known IP ranges, same big tech company certificates. It hides in plain sight.

## 5.2 Technical deep dive

```mermaid
graph TD
    A["Attacker has already achieved:<br/>Initial Access → Execution →<br/>Credential Access → Lateral Movement →<br/>Collection (gathered the target data)"] --> B["Attacker needs to get the<br/>collected data OUT of the network"]
    B --> C{Choose exfil channel}
    C --> D["T1041: Exfil over existing<br/>C2 channel"]
    C --> E["T1567.002: Exfil to<br/>Cloud Storage — upload via<br/>a legitimate cloud storage API"]
    C --> F["T1048: Exfil over alternate<br/>protocol (DNS tunneling, etc.)"]
    E --> G["Data uploaded to attacker's<br/>personal Dropbox/Mega/Google Drive<br/>account, disguised as normal HTTPS<br/>traffic to a trusted domain"]
    G --> H["💀 Data is now outside the<br/>organization's control, and the<br/>traffic never triggered a firewall<br/>block because the destination<br/>domain wasn't 'blacklisted'"]

    style H fill:#f00,stroke:#333,color:#fff
```

**Why this specific method is hard to catch with traditional tools:** legacy security tools rely heavily on **blocklists of known-bad domains/IPs.** But `dropbox.com`, `drive.google.com`, and similar are *not* bad domains — millions of legitimate business users hit them every day. The detection challenge shifts from **"is this destination bad?"** to **"is this destination normal FOR THIS SPECIFIC APPLICATION / USER / DEVICE?"** — a fundamentally harder, baseline-driven question.

## 5.3 Tactic → Technique → Detection Table

| Tactic | Technique | Detection Logic |
|---|---|---|
| Exfiltration | **T1567.002** Exfiltration Over Web Service: **Exfiltration to Cloud Storage** | Network egress to storage-API endpoints (e.g., `*.dropboxapi.com`, `storage.googleapis.com`, `*.blob.core.windows.net`) that are **not part of the specific application's documented, normal baseline** — i.e., an accounting application server suddenly talking to consumer Dropbox is anomalous, even though Dropbox itself isn't "malicious" |

## 5.4 Detection Engineering

### Step 1 — Build the application-specific baseline (the unglamorous but essential foundation, same principle as Chapter 2)

```
1. For each server/application, catalog its NORMAL outbound destinations
   over a 30-day period (this is called "network egress baselining")
2. Flag: any destination NOT in that baseline, especially large data
   transfers, especially to consumer-facing cloud storage domains
3. Pay special attention to servers that SHOULD have no reason to talk
   to consumer cloud storage at all (e.g., a SQL database server has
   zero legitimate reason to upload to personal Dropbox)
```

### Step 2 — Sigma rule (network-based)

```yaml
title: Potential Exfiltration to Unauthorized Cloud Storage
id: 91cf44aa-2233-4b55-9010-example0005
status: stable
description: >
  Detects outbound connections to cloud storage API endpoints from
  hosts/applications where this destination is not part of the
  documented normal baseline, especially with large data volume.
logsource:
  category: network_connection
detection:
  selection_cloud_storage:
    DestinationHostname|contains:
      - 'dropboxapi.com'
      - 'storage.googleapis.com'
      - 'blob.core.windows.net'
      - 'mega.nz'
      - 'wetransfer.com'
  filter_known_approved_apps:
    SourceHost|contains:
      - 'BACKUP-SVR-01'          # your documented, APPROVED cloud backup server
  filter_large_transfer:
    BytesSent|gt: 104857600      # 100 MB threshold — tune to your environment
  condition: selection_cloud_storage and filter_large_transfer and not filter_known_approved_apps
falsepositives:
  - Newly approved SaaS integrations not yet added to the baseline exception list
  - Legitimate large file transfers by users with a valid business reason (should still be reviewed, not auto-dismissed)
level: high
tags:
  - attack.exfiltration
  - attack.t1567.002
```

### Step 3 — KQL and SPL versions

```kql
CommonSecurityLog
| where DestinationHostName has_any ("dropboxapi.com", "storage.googleapis.com", "blob.core.windows.net", "mega.nz")
| where SentBytes > 104857600     // 100 MB
| where SourceHostName !in ("BACKUP-SVR-01")   // documented approved exception
| project TimeGenerated, SourceHostName, DestinationHostName, SentBytes
| order by SentBytes desc
```

```spl
index=network dest_host="*dropboxapi.com*" OR dest_host="*storage.googleapis.com*" OR dest_host="*blob.core.windows.net*"
| where bytes_out > 104857600
| where src_host!="BACKUP-SVR-01"
| table _time, src_host, dest_host, bytes_out
| sort - bytes_out
```

## 5.5 CAPSTONE PRACTICE LAB — Build Your Own Coverage Map

This final lab ties **every chapter together.** You are the lead detection engineer for a mid-sized company. Below is your organization's current detection inventory. **Your task: build an ATT&CK Navigator-style coverage table, identify the gaps, and write a 1-paragraph justification for what you'd build next and why.**

### Your current detection inventory

```
✅ EXISTS  — T1566.001 Spearphishing Attachment (email gateway sandboxing)
✅ EXISTS  — T1059.001 PowerShell (Sysmon + AMSI logging)
❌ MISSING — T1558.003 Kerberoasting
✅ EXISTS  — T1003.001 LSASS Memory (EDR credential-guard alerting)
❌ MISSING — T1550.002 Pass the Hash
❌ MISSING — T1558.001 Golden Ticket
🟨 PARTIAL — T1562.001 Disable or Modify Tools (EDR tamper alerts exist, but Sysmon config drift is NOT monitored)
❌ MISSING — T1567.002 Exfiltration to Cloud Storage
```

### Task

1. Draw (in text/table form) a coverage map with 🟩 (full), 🟨 (partial), 🟥 (missing) for each technique above
2. Rank the 🟥 items in priority order for what to build first
3. Write a short justification paragraph

### Answer Key — Capstone

**Coverage map:**

| Tactic | Technique | Coverage |
|---|---|---|
| Initial Access | T1566.001 Spearphishing Attachment | 🟩 |
| Execution | T1059.001 PowerShell | 🟩 |
| Credential Access | T1558.003 Kerberoasting | 🟥 |
| Credential Access | T1003.001 LSASS Memory | 🟩 |
| Lateral Movement | T1550.002 Pass the Hash | 🟥 |
| Persistence / Credential Access | T1558.001 Golden Ticket | 🟥 |
| Defense Evasion | T1562.001 Disable or Modify Tools | 🟨 |
| Exfiltration | T1567.002 Exfiltration to Cloud Storage | 🟥 |

**Suggested priority order for the 🟥 gaps:**

1. **T1558.001 Golden Ticket** — highest priority. If this succeeds, the attacker achieves near-total, persistent domain compromise that survives password resets. The blast radius is catastrophic and the fix (krbtgt rotation + detection) is well-understood and high-value.
2. **T1550.002 Pass the Hash** — second priority. This is the technique that *connects* an initial single-machine compromise into domain-wide lateral spread — closing this gap breaks the attack chain early, before it reaches Golden Ticket territory.
3. **T1558.003 Kerberoasting** — third priority. Dangerous, but requires the attacker to then crack a password offline (extra step, extra time, gives defenders a window) — comparatively slower path to full compromise than the two above.
4. **T1567.002 Exfiltration to Cloud Storage** — fourth priority. Still important (it's the actual "damage done" step), but if detections 1-3 work, you often catch and stop the attacker *before* they ever reach the exfiltration stage — this is "defense in depth" reasoning: earlier-stage detections are usually higher-leverage than later-stage ones, though a mature program builds all of them.

**Justification paragraph (sample answer):** Given a limited detection engineering budget, the priority should follow the attack lifecycle in reverse order of "how much has already gone wrong by this point." Golden Ticket and Pass the Hash represent the mid-to-late stage of a domain compromise where the attacker has already escalated significantly and detection here is a last real chance to intervene before near-total, persistent control is achieved — closing these gaps first prevents the worst-case outcome. Kerberoasting, while serious, still requires an offline cracking step that buys defenders time, making it slightly lower urgency. Exfiltration detection remains essential as a final safety net, but a program that only detects data leaving while missing the identity-compromise techniques that got the attacker there in the first place is treating the symptom, not the disease — hence it's last, not because it's unimportant, but because the earlier gaps address root cause.

---

<a name="appendix"></a>
# Appendix

## A.1 Glossary

| Term | Plain-English Definition |
|---|---|
| **Tactic** | The attacker's goal/objective (the "why") |
| **Technique** | A specific method to achieve a tactic (the "how") |
| **Sub-technique** | A more granular variant of a technique |
| **Procedure** | The exact real-world implementation used by a specific threat actor |
| **KDC** | Key Distribution Center — the Kerberos "ticket booth," usually the Domain Controller |
| **TGT** | Ticket Granting Ticket — proof you authenticated, used to request further tickets |
| **TGS** | Ticket Granting Service ticket — a ticket for a *specific* service, requested using your TGT |
| **SPN** | Service Principal Name — the identifier registered in AD for a service (e.g., a SQL server) |
| **NTLM hash** | A mathematically scrambled version of a password, used for authentication without needing the plaintext |
| **LSASS** | Local Security Authority Subsystem Service — the Windows process that holds credential material in memory |
| **krbtgt** | The special AD account whose password secretly signs every Kerberos ticket in the domain |
| **Sigma rule** | A vendor-agnostic, shareable detection rule format (translatable to Splunk, Sentinel, Elastic, etc.) |
| **Baseline** | What "normal" looks like for a given user/system/application — required before you can flag "abnormal" |
| **SOC** | Security Operations Center — the team that monitors alerts and responds to incidents |
| **Purple Team** | A collaborative exercise where red team (attack) and blue team (defense) work together, using the same ATT&CK IDs, to close coverage gaps in real time |

## A.2 The 5-Chapter Cheat Sheet (print this page)

| Chapter | Tactic | Technique ID | One-line detection |
|---|---|---|---|
| 2 | Credential Access | T1558.003 Kerberoasting | 4769 + RC4 encryption for an account that normally uses AES |
| 3 | Lateral Movement | T1550.002 Pass the Hash | 4624 Type 3 + NTLM where Kerberos expected; same hash across hosts |
| 4 | Persistence/Cred. Access | T1558.001 Golden Ticket | TGT lifetime anomalies; krbtgt password age; 4768 for implausible tickets |
| 4 | Persistence | T1098.001 Additional Cloud Credentials | Cloud audit log: credential added outside change window |
| 4 | Defense Evasion | T1562.001 Disable/Modify Tools | EDR tamper alerts; Sysmon config drift vs baseline |
| 5 | Exfiltration | T1567.002 Exfil to Cloud Storage | Egress to storage API not in the app's normal baseline |

## A.3 Where to go next (further resources)

- **attack.mitre.org** — the official, authoritative ATT&CK matrix (always check here for the current version, as technique numbering occasionally gets revised)
- **ATT&CK Navigator** (mitre-attack.github.io/attack-navigator) — build your own coverage layers like the Chapter 5 capstone, for real
- **Atomic Red Team** (github.com/redcanaryco/atomic-red-team) — small, safe test scripts mapped directly to ATT&CK technique IDs, for practicing detection in a lab environment
- **Sigma rule repository** (github.com/SigmaHQ/sigma) — thousands of community-maintained, ready-to-use detection rules mapped to ATT&CK
- **CTID Center for Threat-Informed Defense** — advanced mapping tools and research for building mature detection programs

## A.4 Course Completion Checklist

- [ ] I can explain the difference between a Tactic and a Technique without looking it up
- [ ] I can recite the general order of the 14 Enterprise tactics
- [ ] I can explain, in my own words, why Kerberoasting works (the RC4 downgrade insight)
- [ ] I can explain, in my own words, why Pass the Hash works (hash = valid credential over the network)
- [ ] I can explain why a Golden Ticket survives a password reset
- [ ] I correctly know T1558.001 = Golden Ticket, and T1098.001 = Additional Cloud Credentials (not the same thing!)
- [ ] I completed all 5 hands-on labs and checked my answers
- [ ] I built the Capstone coverage map and can justify my prioritization

---

*End of course. If you completed every lab and checklist item above, you now have an intermediate-to-advanced, hands-on, exam-accurate foundation in MITRE ATT&CK — able to speak the same language as both red teams and blue teams, and to actually build (not just describe) detection logic.*
