# Local DNS filtering: supported syntax

Local filtering runs only in the DNS proxy engine, on DNS queries. It never sees page content, URLs or HTTPS traffic.

## Rule sources
- Built-in lists, chosen by protection level (Light, Balanced, Strict) or one by one (Custom). Downloaded over HTTPS by the app,
  validated, compiled, then sent to the extension.
- Lists you add: `https://` URLs or local files. Hosts files, one-domain-per-line lists and AdGuard DNS syntax.
- "Your rules": same syntax, one rule per line. Always applies.
- Rule groups (up to 32): named sets of your own rules, same syntax. Each is off, on, on until a time, or on during a weekly
  schedule.
- Any list can also follow a weekly schedule instead of applying all the time.

## Supported
| Syntax | Meaning |
|---|---|
| `0.0.0.0 host [host2 …]`, `127.0.0.1 host` | Block exactly those names (hosts lines never cover subdomains). |
| `host` | Block exactly that name. |
| `\|\|example.org^` | Block the name and all subdomains. |
| `\|example.org^` | Block exactly that name. |
| `*.example.org`, `\|\|*.example.org^` | Block every name below the domain, not the domain itself. |
| `ad*.example.org`, `\|\|ads*^`, `*tracker*` | Wildcard (AdGuard semantics): `*` any characters, `\|\|` start of a label, `\|` start or end of the name, `^` end of the name. A bare word with `*` matches anywhere in the name. |
| `/^ads[0-9]+\./` | Regular expression, matched against the lower-case name, case-insensitively. A bounded subset only (see Limits). |
| `192.0.2.1`, `198.51.100.0/24`, `2001:db8::/32` | Block an answer that contains a matching address (A, AAAA, SVCB/HTTPS hints). `@@` exempts an address; only `$important` may follow. |
| `@@…` | Allow. An allow rule beats a normal block rule. |
| `$important` | Wins over an allow rule (and `@@…$important` over that). |
| `$badfilter` | Disables the identical rule (same pattern and modifiers) from any list. A `$badfilter` in your rules or in a list that is not scheduled applies everywhere, including rule groups and scheduled lists. One inside a rule group or a scheduled list applies only within that group or list: it cannot switch off a rule elsewhere only while its group applies, so such a rule is counted with the lines that are not supported. |
| `$dnstype=A\|AAAA\|HTTPS…`, `$dnstype=~A` | Rule applies only to those record types, or to all except them. |
| `$denyallow=a.com\|b.org` | The rule does not apply to these domains or their subdomains (1 to 64). |
| `$dnsrewrite=1.2.3.4`, `…=2001:db8::1`, `…=alias.example`, `…=NXDOMAIN`, `…=REFUSED`, `…=NOERROR` | Answer locally: an address, an alias (CNAME), or a response code. |
| `$dnsrewrite=NOERROR;TYPE;VALUE` with A, AAAA, CNAME, PTR, MX (`10 mx.example`), TXT (≤1,024 bytes), SRV (`5 60 5060 sip.example`) | Answer locally with that record. Several rules for one name give several records. |
| `@@\|\|example.org^$dnsrewrite`, `…$dnsrewrite=VALUE` | Cancel every rewrite (or one rewrite) for these names. |
| `DOMAIN,x`, `DOMAIN-SUFFIX,x`, `DOMAIN-KEYWORD,x`, `DOMAIN-WILDCARD,x`, `IP-CIDR,x`, `IP-CIDR6,x` | Surge / Shadowrocket rule-set lines, with no policy or a `REJECT` policy only. |
| `host = 1.2.3.4, ::1`, `host = alias.example`, `*.lan = 192.168.1.5`, `dev-?.test = 127.0.0.1` | Surge-style local mapping (a rewrite). The left side is exact, `*.domain` (below it) or a whole-name wildcard. |
| `! …`, `# …`, `[Adblock Plus]` | Comments / headers (ignored). |

Rewrites and mappings are taken from "Your rules" only; a subscribed list never answers on your behalf (its hosts lines with a
real address are treated as blocks). Every locally made answer carries Extended DNS Error 4 (Forged Answer) and is never marked
DNSSEC-validated (AD is clear). An alias rewrite is resolved: further alias rewrites are followed locally (at most 8 steps;
a loop answers SERVFAIL), then the last name is looked up like any other query through its own route and the cache, its answer
is filtered, and the client gets the CNAME chain in front of it. Signatures of the target are left out, since the alias is not
signed. HTTP redirects, URL rewriting, scripts and fake-IP answers are not DNS filtering and are not offered.

## Order of decisions (one model, first match wins)
1. Protocol guards: `_dns.resolver.arpa`, the Firefox canary, Private Relay names (unchanged).
2. Rewrite (your rules only): the most specific name wins; at one level a response code beats an alias, an alias beats records.
3. Temporary exception (active, the name or a parent): allowed, overriding every block including `$important`.
4. `@@…$important`: allowed.
5. `$important` block: blocked.
6. `@@` allow: allowed.
7. Block: blocked.
8. Answer stage, only if nothing above decided: an alias target (CNAME, DNAME, SVCB/HTTPS TargetName) that tiers 4–7 block,
   or an answer address that an IP rule blocks, blocks the whole answer. An allowed or rewritten name is never blocked by its answer.
9. Rebinding protection (off by default, below).

How a rule matches (exact, suffix, wildcard, keyword, regular expression) never changes its tier. Neither does where it comes
from: the rules of every rule group and scheduled list that applies now meet the other rules in the same order, as if they were
one list (an allow rule in a group beats a block rule in a list; a `$important` block in a group beats an allow rule anywhere). Cached answers go through
the answer stage and rebinding protection again, so a rule or setting change applies to them at once. A malformed record that
must be read (an alias target, or an SVCB/HTTPS record that may carry address hints) blocks the answer; when no rule or setting
needs to read it, the answer is passed on unchanged.

## Rebinding protection (opt-in)
When on, an answer from the public resolver that contains a non-public address is replaced by NOERROR, no data, with Extended
DNS Error 15 (Blocked). Non-public: 0.0.0.0/8, 10/8, 127/8, 169.254/16, 172.16/12, 192.168/16, `::`, `::1`, fc00::/7, fe80::/10,
and IPv4-mapped or NAT64 (64:ff9b::/96) forms of those. 100.64.0.0/10 is not included (Tailscale and carrier networks use it).
It applies even to names a rule allows. Never checked: the names in its own exception list (and their subdomains),
special-use and local names (`.local`, `.home.arpa`, `localhost`, reverse zones, …), and answers from private encrypted
forwarders. (A private domain without a forwarder is never sent to the public resolver in the first place.) Add a name to the exception list for a service that intentionally returns a LAN address
(for example `plex.direct`).

## Rule groups and schedules
A schedule is a set of weekly windows in local time: days, a start and an end (an end earlier than the start runs past midnight
into the next day; 00:00 to 24:00 is the whole day). Up to 16 schedules of up to 14 windows each. Overlapping windows apply as one.

Each rule group and each scheduled list is compiled once, into its own part of the policy. Switching a group, or editing a
schedule, sends only the settings; nothing is recompiled or downloaded. The extension works out which parts apply from the
local clock: the answer is kept until the next window start or end (at most a day), and worked out again when that time is
reached, when the clock is set back, or when the time zone changes (checked at most once a minute, while queries arrive). It
uses no timers, so a Mac that sends no DNS does no work for schedules, and waking from sleep needs nothing special. Daylight-
saving changes follow wall-clock time: a window that starts at a skipped time starts at the next time that exists, and a
repeated hour can match twice. The policy and its settings are saved by the extension, so schedules keep working while the app
is closed and after a restart.

A scheduled allowance is an allow rule in a scheduled group. Exceptions that send a name to another resolver are not part of
local filtering.

## Rule tester and temporary exceptions
The **Test** tab of the Lists & rules screen asks the running extension to evaluate a name (and optionally answer addresses) against
the compiled policy it is using, and shows the decision, the deciding rule, its source, the stage (query or answer), every other
matching rule, and the policy version. Rule groups and scheduled lists count only while they apply. Without the DNS proxy, it
previews your own rules and rule groups only and says so. Nothing is recorded.

A temporary exception allows a name and its subdomains for 15 minutes to 24 hours (at most 32 at once). Expiry is checked
when a query is answered; there are no timers. Expired entries are removed when the app starts or when the list of exceptions changes.

## Limits (a rule over a limit is skipped and counted, never half-applied)
- Regular expressions: up to 512 characters; groups, alternation, classes, `.`, `?`, `*`, `+`, `{m,n}` (n ≤ 32), `^`, `$`,
  `\d \w \s` and their negations; a lazy quantifier is accepted (a yes/no match is the same). Not supported: back-references, look-around, `\b`, possessive quantifiers. Each pattern is compiled into
  a deterministic automaton of at most 256 states (127 positions), so matching time is linear in the name length and cannot
  backtrack. At most 20,000 patterns and 65,536 automaton states in total; patterns are indexed by a three-letter piece of
  their required text, so a query only runs the patterns that could match it.
- Address rules: up to 1,000,000. Rebinding exceptions: 200. `$denyallow`: 64 domains.
- Rewrite records for one name: 255 (the first 255 in rule order; any more are listed under "Your rules" and counted as
  unsupported). Records from `$dnstype` rules are separate rules and not part of this count; a reply carries every record that
  fits in a DNS message (65,535 bytes), and one that would not fit is SERVFAIL with an explanation.
- Your rules and every rule group together: 2 MiB of text. Policy parts (rule groups plus scheduled lists): 64.

## Not supported (the line is skipped with a reason, shown under "Your rules")
URL paths, `$client`, `$ctag` (other devices: this filter serves only this Mac), `$respgeo`, rewrites to SVCB/HTTPS, policies other
than `REJECT` in rule sets, per-domain servers in mappings (`server:` belongs to split DNS), and any browser-level rule
(cosmetic, scriptlets, `$removeparam`, …). "Your rules" also lists duplicates and conflicting rules (two aliases for one name,
an alias next to records, a rewrite next to a block, …) with their line numbers.

## Behavior
- Blocked A/AAAA queries answer `0.0.0.0` / `::` (default), or NXDOMAIN, or REFUSED (Filtering → Lists & rules → Options → Blocked answer). Other record types answer NODATA.
- Matching is on canonical names: lower-case, no trailing dot, internationalized names converted to punycode (`münchen.de` → `xn--mnchen-3ya.de`), matched on whole-label boundaries (`badexample.org` is not `example.org`).
- Rules are stored as canonical domain names. A 64-bit SipHash index with a random per-process key is built when a filter loads and never saved; every index hit is verified byte for byte, so a hash collision cannot produce a wrong block or allow (tested with every hash forced equal). Index memory is about 12 bytes per rule plus the names themselves.
- Categories: the "CNAME trackers" list blocks tracker domains hidden behind first-party CNAMEs. It is not browser-fingerprinting protection, which DNS cannot provide.
- Encrypted-DNS discovery: while the proxy runs, `_dns.resolver.arpa` (RFC 9462 DDR) is answered "no data" so macOS does not upgrade to a network-provided encrypted resolver. Encrypted-resolver details delivered by DHCP/router advertisements (RFC 9463) are applied by the OS outside the proxy and cannot be intercepted. `use-application-dns.net` is answered NXDOMAIN only for Firefox's automatic DoH; a secure-DNS setting turned on by hand is unaffected. Apps with built-in DoH/DoT bypass any DNS proxy. Private Relay names are only answered when you opt in.
- Updates: while the app runs (its window may be closed; the menu bar item keeps it running), lists are checked on the chosen interval (daily by default; every 12 hours, 3 days, a week, or never), and after the Mac wakes if a check was missed. Nothing is checked while the app is quit; there is no background service. A check sends the list's saved ETag or Last-Modified date, so an unchanged list is not downloaded again. A list whose rules are the same and only its header or comments changed is kept as saved, and the policy is not rebuilt. Two lists download at a time. A temporary failure (timeout, busy server, 5xx) is retried at most three times, honouring Retry-After up to 30 seconds. A refused address, a bad certificate or content that is not a list is not retried. A download that fails, is not HTTPS, is HTML, exceeds 64 MB, or contains no rules never replaces the last good copy. A previously healthy list that arrives with less than a tenth of its entries is held back for you to accept or discard. This is a safeguard, not a guarantee that a list is intact. The extension also keeps the previous compiled filter and rejects a damaged one.
- Adding a list: the list is downloaded through the encrypted resolver (or read from the file) and checked before it is added. The check shows:
  - how many rules the filter can use and how many lines it cannot;
  - which syntaxes it uses;
  - how much of it the lists already in use cover;
  - a few of the lines it cannot use.

  Nothing is added until you confirm. If the list cannot be checked now, the screen says why, and you can still add it; it is checked when it is downloaded.
- List status: each list shows its rule count, when it was last checked and changed, and whether the copy in use is the saved one ("in use" or "not in use yet", shown while the proxy filters). It also shows a failed last try (the saved copy is still used), an update held back, a saved copy that cannot be read, a list not downloaded yet, or a list that is off.
- Overlapping rules: an exact-name rule (a hosts line or `|name^`) or a `||*.name^` rule is left out of the compiled policy when a broader rule of the same kind already covers every name it matches. For example, `0.0.0.0 ads.example.com` from a hosts list is left out when another list has `||example.com^`. Only rules without modifiers are affected, and only within one kind: block, allow, `$important` block, `$important` allow. `||name^` rules are always kept. Decisions do not change. The rule tester still lists the narrower rule and its list, found again in the saved lists.
- Statistics are counters in memory. No domain names are stored or logged, and the tester keeps no history.
