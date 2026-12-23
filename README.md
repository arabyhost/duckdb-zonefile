# zonefile: DNS zone files in DuckDB

Every DNS provider can export a domain as a zone file, and cPanel, BIND, NSD, Knot and PowerDNS keep them on disk. This
extension reads them as tables, however many there are, and tells what is wrong in them.

```sql
INSTALL zonefile FROM community;
LOAD zonefile;

-- Every record of every domain
SELECT filename, r.*
FROM read_text('zones/*.db'), unnest(zone_records(content)) t(r)
ORDER BY filename, r.line;

-- What will not work
SELECT filename, p.*
FROM read_text('zones/*.db'), unnest(zone_problems(content)) t(p)
ORDER BY filename, p.line;
```

| line | level | message |
|---|---|---|
| 8 | error | The dot at the end is missing, so DNS reads mail.example.com.example.com. |
| 14 | error | Receivers stop after 10 DNS lookups and reject the record. This one needs at least 12. |
| 15 | warning | A key of 1024 bits is weak today. Make a new one with 2048. |

The text is all it looks at. It asks no DNS server, and nothing leaves your computer.

## Functions

| Function | Gives |
|---|---|
| `zone_records(text [, origin])` | a list of `STRUCT(name VARCHAR, ttl BIGINT, type VARCHAR, data VARCHAR, line INTEGER)` |
| `zone_problems(text [, origin])` | a list of `STRUCT(line INTEGER, level VARCHAR, message VARCHAR)`, with the levels `error`, `warning` and `note` |

`origin` is the name of the domain, for files that do not say it with `$ORIGIN`. It is often the name of the file:

```sql
SELECT p.* FROM read_text('/var/named/*.db'), unnest(zone_problems(content, parse_filename(filename, true))) t(p);
```

In `zone_records`, names are complete and end with a dot, in `name` and in `data`, so that they can be joined. The pieces of a
TXT record are put together, as DNS does it. A `ttl` that the file does not say is `NULL`. The parser knows `$ORIGIN`, `$TTL`,
brackets over several lines, comments, `1h30m`, lines that go on with the name above them, and `\065`. `$INCLUDE` and
`$GENERATE` are skipped.

## Questions it answers

Which domains still point to the old server?

```sql
SELECT filename, r.name
FROM read_text('zones/*.db'), unnest(zone_records(content)) t(r)
WHERE r.type = 'A' AND r.data = '203.0.113.10';
```

What changed between two exports?

```sql
CREATE MACRO records(file) AS TABLE
    SELECT r.name, r.type, r.data FROM read_text(file), unnest(zone_records(content)) t(r) WHERE r.type <> 'SOA';

SELECT 'gone' AS change, * FROM (FROM records('before.zone') EXCEPT FROM records('after.zone'))
UNION ALL
SELECT 'new', * FROM (FROM records('after.zone') EXCEPT FROM records('before.zone'));
```

Which domains have no DMARC record?

```sql
SELECT filename
FROM read_text('zones/*.db')
WHERE len(list_filter(zone_records(content), lambda r: starts_with(r.name, '_dmarc.') AND r.data ILIKE 'v=DMARC1%')) = 0;
```

## What `zone_problems` finds

- **Names**: the missing dot at the end, names that are not in the zone, a CNAME beside other records, MX and NS records that
  point to a CNAME or to an address, records that are there twice, different lifetimes in one set.
- **Values**: wrong IPv4 and IPv6 addresses, private addresses, MX, SRV, CAA and SOA records with missing parts.
- **Text**: missing quotation marks, a semicolon that cuts a DMARC record, pieces of more than 255 bytes.
- **SPF**: two records, more than 10 lookups as far as the zone tells, `+all`, unknown words, wrong addresses.
- **DKIM**: damaged, cut and short keys.
- **DMARC**: unknown and misspelled tags, wrong values, what the standard of 2026 (RFC 9989) removed, reports to another domain.
- **The file**: brackets and quotation marks that are never closed, a zone without name servers.

The same checks run in the browser, on the [zone file checker](https://arabyhost.com/en/tools/zone-file-checker/) of ArabyHost,
and while you type in Sublime Text, with [DNS Zone Check](https://github.com/arabyhost/dns-zone-check). Random zone files are
given to all three, and all have to say the same.

## Building

```shell
git clone --recurse-submodules https://github.com/arabyhost/duckdb-zonefile
cd duckdb-zonefile
make configure
make release
make test_release
```

The code of the checks knows nothing of DuckDB and has its own tests, which run with memory checks:
`test/core/test_core.py`. The extension uses the stable part of DuckDB's C API.

## Who makes this

[ArabyHost](https://arabyhost.com/en/), a web host and domain seller from Cairo. The extension is written and tested with the
help of an AI assistant. Questions and faults: open an issue here. MIT License.
