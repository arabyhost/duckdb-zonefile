"""python3 test/core/test_core.py ./core

Known answers first, then random files, which must not break anything."""
import random
import subprocess
import sys

HEAD = """$ORIGIN example.com.
$TTL 3600
@ IN SOA ns1.example.net. admin 1 7200 3600 1209600 3600
@ IN NS ns1.example.net.
@ IN NS ns2.example.net.
"""
# Lines after HEAD, and what comes out: nothing, or the beginning of each message
PROBLEMS = [
    ("www 300 IN A 203.0.113.1\n@ A 203.0.113.1", []),
    ("@ MX 10 mail.example.com", ["error The dot at the end is missing, so DNS reads mail.example.com.example.com."]),
    ("@ MX 10 mail", ["warning mail.example.com is not in this zone."]),
    ("www CNAME web\nweb A 203.0.113.1\nwww TXT \"x\"", ["error A name with a CNAME can have no other record, and this one also has TXT."]),
    ("@ TXT \"v=spf1 a -all\"\n@ TXT \"v=spf1 mx -all\"", ["error There may be only one SPF record for a name."]),
    ("@ TXT \"v=spf1 +all\"", ["error “+all” lets every server in the world send mail as example.com."]),
    ("@ TXT \"v=spf1 %s -all\"" % " ".join("include:%s.example.org" % c for c in "abcdefghijk"), ["error Receivers stop after 10 DNS lookups and reject the record. This one needs at least 11."]),
    ("_dmarc TXT v=DMARC1; p=none", ["error Without quotation marks a semicolon starts a comment. DNS sees nothing after “v=DMARC1”."]),
    ("_dmarc TXT \"v=DMARC1; p=block\"", ["error “p=block” is not allowed. It can be none or quarantine or reject."]),
    ("_dmarc TXT \"v=DMARC1; p=none; pct=50\"", ["warning The 2026 standard removed “pct”"]),
    ("s1._domainkey TXT \"v=DKIM1; p=MIGf\"", ["error The key in “p” is not complete."]),
    ("www A 10.0.0.1", ["note This address works only inside your own network."]),
    ("www A 203.0.113.256", ["error “203.0.113.256” is not an IPv4 address."]),
    ("www AAAA 2001:db8::1::2", ["error “2001:db8::1::2” is not an IPv6 address."]),
    ("www 60 A 203.0.113.1\nwww 90 A 203.0.113.2", ["warning The A records of www.example.com have different lifetimes (TTL)."]),
    ("$ORIGIN shop.example.com.\nwww CNAME web\nweb A 203.0.113.1", []),
    ("www A 203.0.113.1\n$ORIGIN shop.example.com.\n  TXT \"x\"", []),
    ("@ TXT \"%s\"" % ("x" * 256), ["error One quoted text can hold 255 bytes and this has 256."]),
    ("www A 203.0.113.1 )", ["error This bracket closes nothing."]),
]
RECORDS = [
    ("www 1h IN CNAME web", "", "www.example.com\t3600\tCNAME\tweb.example.com."),
    ("@ MX 10 mail", "", "example.com\t3600\tMX\t10 mail.example.com."),
    ("@ TXT \"v=spf1 \" \"-all\"", "", "example.com\t3600\tTXT\tv=spf1 -all"),
    ("a TXT ( \"one\" ; first\n \"two\" )", "", "a.example.com\t3600\tTXT\tonetwo"),
]


def ask(program, zones):
    data = b"".join(b"%d %s\n%s" % (len(text), origin, text) for text, origin in zones)
    out = subprocess.run([program], input=data, stdout=subprocess.PIPE, check=True).stdout
    answers = [[]]
    for line in out.split(b"\n")[:-1]:
        if line == b"=":
            answers.append([])
        else:
            answers[-1].append(line.split(b"\t"))
    assert len(answers) == len(zones) + 1
    return answers[:-1]


def main(program):
    wrong = 0
    for (lines, expected), rows in zip(PROBLEMS, ask(program, [((HEAD + one[0]).encode(), b"") for one in PROBLEMS])):
        got = [b" ".join(row[2:]).decode() for row in rows if row[0] == b"P"]
        if len(got) != len(expected) or not all(g.startswith(e) for g, e in zip(got, expected)):
            wrong += 1
            print("%s\n  gives    %s\n  expected %s" % (lines, got, expected))
    for (lines, origin, expected), rows in zip(RECORDS, ask(program, [((HEAD + one[0]).encode(), one[1].encode()) for one in RECORDS])):
        got = b"\t".join([row for row in rows if row[0] == b"R"][-1][2:]).decode()
        if got != expected:
            wrong += 1
            print("%s\n  gives    %r\n  expected %r" % (lines, got, expected))

    random.seed(1)
    words = b"@ www mail.example.com. example.com A AAAA MX TXT CNAME SRV SOA NS CAA SPF IN CH 10 3600 1h2m \" \\ ( ) ; ;a=b $ORIGIN $TTL . .. * _dmarc \xd8\xb9 \xff \x00 1.2.3.4 ::1 1:2:3:4:5:6:7:: \"v=spf1\" \"v=spf1 include:example.com a:b/24//64 ip4:1.2.3.4/33 +all\" \"v=DMARC1;p=none;rua=mailto:a@b!10m,x;fo=1:d;;=\" \"v=DKIM1;k=rsa;p=MIGfMA0GCSqGSIb3DQEBAQUAA4GN\" \"p=MIIB\" s._domainkey".split(b" ")
    zones = []
    for _ in range(20000):
        text = (HEAD.encode() if random.random() < 0.5 else b"") + b"".join(
            random.choice(words) + random.choice([b" ", b" ", b" ", b"\n", b"\t", b""]) for _ in range(random.randrange(40))
        )
        cut = random.randrange(len(text) + 1) if random.random() < 0.2 else len(text)
        zones.append((text[:cut], random.choice([b"", b"example.com", b".", b"\xff"])))
    ask(program, zones)
    print("%d known answers, %d wrong; %d random files" % (len(PROBLEMS) + len(RECORDS), wrong, len(zones)))
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
