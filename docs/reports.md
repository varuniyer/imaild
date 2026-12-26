# DMARC and TLS reports

Other mail servers send aggregate DMARC reports (RFC 9990) and SMTP TLS reports (RFC 8460) to the addresses that a domain's `_dmarc` and `_smtp._tls` TXT records name. `report-server`, a program of its own beside SoloMail, keeps those reports and shows them on a web page. It runs apart from SoloMail, so a flaw in reading a stranger's compressed file can reach the reports alone. That separation takes a user, a data directory, and limits of its own from whatever starts it.

1. Build and start it:

```
go build ./report-server
./report-server -data-directory reports -delivery-listen /run/reports/deliveries -page-listen 127.0.0.1:8025
```

2. Start SoloMail with `-delivery-socket /run/reports/deliveries -report-addresses reports@example.org`.

3. Name the address in the records, and open `http://127.0.0.1:8025/`:

```
_dmarc.example.org.      TXT "v=DMARC1; p=reject; rua=mailto:reports@example.org"
_smtp._tls.example.org.  TXT "v=TLSRPTv1; rua=mailto:reports@example.org"
```

A DMARC report about one domain reaches an address at another domain only where that other domain publishes `v=DMARC1` as a TXT record at `<reported domain>._report._dmarc.<address's domain>` (RFC 9990).

## Delivery

SoloMail checks SPF, DKIM, and DMARC on a report's message as on every other, and leaves the spam filter out. It posts the message over the Unix socket with the domains whose DKIM signatures passed, and keeps the message out of every mailbox. A message whose content is something other than a report gets a 550 reply. While `report-server` is down, the reply is 451, so the sender tries again. A message that also names another recipient reaches that recipient's mailbox.

## Storage and page

`report-server` takes messages of at most 10 MiB and reads reports of at most 10 MiB after decompression. It keeps each message as a file, and `-report-capacity` sets how many of the newest it keeps, 1000 at the start. The kept reports also total at most 32 MiB after decompression, which bounds the memory that they take.

The page summarizes the last 30 days, or the last 7 or 90 through its links, by the day in UTC on which each report's period starts. It is HTML and SVG alone.

- For DMARC, it shows the messages and the share that passed, a chart of each day, and each domain's published policy.
- It lists each source address with its From domain, what it passed, the domains it authenticated as, and what those results mean. Sources with failures come first.
- For SMTP TLS, it shows the sessions, a chart of each day, and each type of failure with its meaning.
- The tables of every DMARC record and TLS policy are folded at the end.

Anyone can send a report, so the column "DKIM verified for" in those tables names the domains that signed its message. A report whose column is empty or names a domain other than its reporter's may be forged, and the summaries count it too. The page is open to anyone who can reach it, so serve it to yourself alone.

## What to do about a result

Under `p=reject`, receivers refuse mail that fails DMARC, so a failing source matters when you recognize it.

| Result | What to do |
|---|---|
| Nothing authenticates an unknown source | Leave it, because it is forged mail that the policy handles. |
| Your own server or relay fails | Check the DKIM records and the SPF record of the domain, and the signing setup of the relay. |
| A service that you use authenticates only as its own domain | Set up DKIM for your domain in that service, or stop it from sending as you. |
| The reporter judged the mail forwarded | Leave it, because the forwarder controls how it forwards. |
| A source sends from a domain of yours that sends no mail | Leave it, because it is forged. |

TLS failures concern mail on its way to you. An expired or mismatched certificate, an invalid TLSA record, or an MTA-STS error points at your server, so check its log when several reporters show one or when it lasts more than a day. A missing STARTTLS from a single source points at that sender's network path.

Before acting on a surprising result, check "DKIM verified for" in the folded tables. `dig -x <address> +short` names the owner of a source address.
