"""Synthetic, randomly generated look-alike secrets for measuring recall.
None is a real credential: values are random and never issued by any vendor."""
import random, string, base64, json
random.seed(7021)
A62 = string.ascii_letters + string.digits
def rnd(n, alpha=A62): return ''.join(random.choice(alpha) for _ in range(n))
def luhn_complete(prefix, length):
    body = prefix + ''.join(random.choice(string.digits) for _ in range(length - len(prefix) - 1))
    for c in string.digits:
        s = body + c; tot = 0
        for i, d in enumerate(reversed(s)):
            d = int(d)
            if i % 2: d = d*2 - 9 if d*2 > 9 else d*2
            tot += d
        if tot % 10 == 0: return s
def group(s, sep): return sep.join(s[i:i+4] for i in range(0, len(s), 4))
def iban(cc, bban):
    num = ''.join(str(int(c, 36)) for c in bban + cc + '00')
    return f"{cc}{98 - int(num) % 97:02d}{bban}"
NI1 = "ABCEGHJKLMNOPRSTWXYZ"; NI2 = "ABCEGHJKLMNPRSTWXYZ"
rows = []
for _ in range(500):
    rows.append(("aws_access_key", "AKIA" + rnd(16, string.ascii_uppercase + string.digits)))
    rows.append(("github_token", "ghp_" + rnd(36)))
    rows.append(("slack_token", f"xoxb-{rnd(12, string.digits)}-{rnd(13, string.digits)}-{rnd(24)}"))
    rows.append(("stripe_secret_key", "sk_live_" + rnd(24)))
    rows.append(("google_api_key", "AIza" + rnd(35, A62 + "_-")))
    rows.append(("openai_key", "sk-proj-" + rnd(48, A62 + "_-")))
    hdr = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).decode().rstrip("=")
    pl = base64.urlsafe_b64encode(json.dumps({"sub": rnd(10, string.digits), "iat": random.randint(10**9, 2*10**9)}).encode()).decode().rstrip("=")
    rows.append(("jwt", f"{hdr}.{pl}.{rnd(43, A62 + '_-')}"))
    card = luhn_complete(random.choice(["4", "51", "52", "53", "54", "55", "2221", "6011"]), 16)
    rows.append(("payment_card", random.choice([card, group(card, " "), group(card, "-")])))
    ib = iban(random.choice(["GB", "DE", "FR", "NL"]), rnd(4, string.ascii_uppercase) + rnd(14, string.digits))
    rows.append(("iban", random.choice([ib, group(ib, " ")])))
    ni = random.choice(NI1) + random.choice(NI2) + rnd(6, string.digits) + random.choice("ABCD")
    if ni[:2] in {"BG","GB","KN","NK","NT","TN","ZZ"}: ni = "AB" + ni[2:]
    rows.append(("uk_ni_number", random.choice([ni, f"{ni[:2]} {ni[2:4]} {ni[4:6]} {ni[6:8]} {ni[8]}"])))
    rows.append(("high_entropy_token", rnd(40)))
with open("positives.tsv", "w") as f:
    for k, v in rows: f.write(f"{k}\t{v}\n")
print(len(rows), "rows")
