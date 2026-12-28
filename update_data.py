"""Runs in GitHub Actions. Two steps:

  python update_data.py apply   checks a portfolio sent from the website and saves it to portfolio.json
  python update_data.py build   gets prices and news, then writes the site to _site/

Repository secrets:
  TWELVE_DATA_KEY  prices (required)
  TRADE_PASSWORD   what you type on the site to enter trades; at least 14 characters (required)
  TRADE_TOKEN      a GitHub token that can only run this workflow; needed to enter trades on the site
  ALPHA_VANTAGE_KEY  earnings dates, company names, and backup news (optional; the main news source needs no key)
Repository variables (optional):
  ALPHA_VANTAGE_DAILY  requests a day your Alpha Vantage key allows, if more than the free 25
  MARKET_DATA_PUBLIC  set to yes once your price and news providers allow public display.
                      Until then visitors see trades, shares, cost and cash, and you see everything after unlocking.

What is public:  _site/data.json. What needs the password:  _site/data.enc (encrypted).
"""
import base64, csv, datetime as dt, email.utils, hashlib, io, json, os, re, shutil, sys, time, urllib.error, urllib.parse, urllib.request
import xml.etree.ElementTree as ET
from zoneinfo import ZoneInfo
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# The market funds the dashboard compares you with.
FUNDS = ["SPY", "IWF", "XLY", "XLP", "XLE", "XLB", "XLI", "XLF", "XLV", "XLK", "XLU", "XLRE", "XLC"]
ROUNDS = 600_000
TODAY = dt.datetime.now(dt.timezone.utc).date()
NOW = int(time.time() * 1000)


def last_close(now):
    """The latest weekday 4:15 pm in New York that has passed, when closing prices are settled."""
    t = now.replace(hour=16, minute=15, second=0, microsecond=0)
    while t > now or t.weekday() > 4:
        t -= dt.timedelta(days=1)
    return t


CLOSE = last_close(dt.datetime.now(ZoneInfo("America/New_York")))
# Only end-of-day prices are used, so prices are fetched again only when there has been a new close.
EVENING = os.environ.get("GITHUB_EVENT_NAME") == "schedule"


def stop(message):
    print(f"::error::{message}")
    sys.exit(1)


def secret(name, required=True):
    value = os.environ.get(name, "").strip()
    if required and not value:
        stop(f"The secret {name} is missing. Add it under Settings > Secrets and variables > Actions.")
    return value


def get_json(url, headers=None):
    """Returns (status, parsed body or None). Status 0 means the service could not be reached."""
    request = urllib.request.Request(url, headers={"User-Agent": "portfolio-dashboard", **(headers or {})})
    try:
        with urllib.request.urlopen(request, timeout=30) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.load(e)
        except ValueError:
            return e.code, None
    except (OSError, ValueError):
        return 0, None


# ---------- encryption ----------
def derive(password, salt, rounds):
    return PBKDF2HMAC(hashes.SHA256(), 32, salt, rounds).derive(password.encode())


def encrypt(obj, password):
    salt, iv = os.urandom(16), os.urandom(12)
    data = AESGCM(derive(password, salt, ROUNDS)).encrypt(iv, json.dumps(obj, separators=(",", ":")).encode(), None)
    b64 = lambda b: base64.b64encode(b).decode()
    return {"v": 1, "rounds": ROUNDS, "salt": b64(salt), "iv": b64(iv), "data": b64(data)}


def decrypt(box, password):
    raw = {k: base64.b64decode(box[k]) for k in ("salt", "iv", "data")}
    return json.loads(AESGCM(derive(password, raw["salt"], int(box["rounds"]))).decrypt(raw["iv"], raw["data"], None))


def last_published(password):
    """Data already on the site, reused when a service is down or the prices are still fresh."""
    owner, _, repo = os.environ.get("GITHUB_REPOSITORY", "").partition("/")
    base = f"https://{owner}.github.io/" + ("" if repo.lower() == f"{owner}.github.io".lower() else f"{repo}/")
    status, public = get_json(f"{base}data.json?t={NOW}")
    if status == 200 and isinstance(public, dict) and public.get("hist"):
        return public
    status, box = get_json(f"{base}data.enc?t={NOW}")
    try:
        return decrypt(box, password) if status == 200 else {}
    except (InvalidTag, KeyError, TypeError, ValueError):
        return {}  # first run, or the password changed


# ---------- portfolio ----------
def check(text):
    """Applies the same rules as the website. Returns the portfolio, or stops with a message."""
    try:
        p = json.loads(text)
        trades, account = p["trades"], p.get("account")
        for t in trades:
            assert t["type"] in ("buy", "sell", "split") and re.fullmatch(r"[A-Z0-9][A-Z0-9.\-:/]{0,19}", t["sym"])
            assert dt.date.fromisoformat(t["date"]) <= TODAY + dt.timedelta(days=1)
            assert float(t["shares"]) > 0 and (t["type"] == "split" or (float(t["shares"]).is_integer() and float(t["price"]) > 0))
        if account:
            dt.date.fromisoformat(account["date"])
            assert float(account["amount"]) > 0
    except (ValueError, KeyError, TypeError, AssertionError, AttributeError):
        stop("The portfolio could not be read. Nothing was changed.")
    order = sorted(trades, key=lambda t: (t["date"], ("split", "buy", "sell").index(t["type"])))
    held, cash = {}, {}
    for t in order:
        n, s = held.get(t["sym"], 0), float(t["shares"])
        held[t["sym"]] = n * s if t["type"] == "split" else n + s if t["type"] == "buy" else n - s
        if held[t["sym"]] < -1e-6:
            stop(f"The {t['sym']} sale on {t['date']} is for more shares than were held. Nothing was changed.")
        if t["type"] != "split":
            cash[t["date"]] = cash.get(t["date"], 0) + (s if t["type"] == "sell" else -s) * float(t["price"])
    if account:
        balance = float(account["amount"])
        for day in sorted(cash):
            balance += cash[day]
            if day < account["date"] or balance < -0.005:
                stop(f"The trades on {day} are before the start date or cost more than the cash available. Nothing was changed.")
    return p


def rev():
    with open("portfolio.json", "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()[:16]


def write_portfolio(p):
    """One trade per line, so changes are easy to read on GitHub."""
    rows = ",\n".join("  " + json.dumps(t) for t in p["trades"])
    rest = {k: v for k, v in p.items() if k != "trades"}
    with open("portfolio.json", "w", newline="\n") as f:
        f.write(json.dumps(rest, indent=1)[:-2] + ',\n "trades": [' + (f"\n{rows}\n ]" if rows else "]") + "\n}\n")


def apply():
    text = os.environ.get("NEW_PORTFOLIO", "").strip()
    if not text:
        return print("No new trades were sent.")
    new = check(text)
    with open("portfolio.json") as f:
        current = json.load(f)
    if new.get("editId") and new["editId"] == current.get("editId"):
        return print("These trades are already saved.")  # the run was started again after a problem
    # Refuse a change made on top of an older version, so one device cannot undo another's trades.
    known = [x for x in os.environ.get("BASED_ON", "").split(",") if x]
    if rev() not in known and (current.get("editId") or "-") not in known:
        stop("The portfolio changed after this page was opened. Reload the site and enter the trade again.")
    write_portfolio(new)
    print(f"Saved a portfolio with {len(new['trades'])} trades.")


def shares_held(trades):
    held = {}
    for t in sorted(trades, key=lambda t: (t["date"], ("split", "buy", "sell").index(t["type"]))):
        n, s = held.get(t["sym"], 0), float(t["shares"])
        held[t["sym"]] = n * s if t["type"] == "split" else n + s if t["type"] == "buy" else n - s
    return [s for s, n in held.items() if n > 1e-7]


# ---------- prices (free plan: 8 requests a minute) ----------
def price_history(symbol, start, key):
    q = urllib.parse.urlencode({"symbol": symbol, "interval": "1day", "start_date": start, "outputsize": 5000, "order": "asc", "adjust": "splits"})
    for _ in range(3):
        status, j = get_json("https://api.twelvedata.com/time_series?" + q, {"Authorization": f"apikey {key}"})
        time.sleep(8)
        j = j if isinstance(j, dict) else {}
        code = j.get("code") or status
        if j.get("values"):
            rows = sorted((r["datetime"][:10], float(r["close"])) for r in j["values"])
            rows = [r for r in rows if r[0] <= CLOSE.date().isoformat()]  # never today's unfinished price
            return {"start": start, "at": NOW, "d": [r[0] for r in rows], "c": [r[1] for r in rows]}
        if code == 401:
            stop("Twelve Data did not accept TWELVE_DATA_KEY. Check the secret.")
        if code not in (0, 429) and code < 500:
            return None  # unknown ticker
        time.sleep(55)
    return None


def all_prices(portfolio, old, key):
    trades, account = portfolio["trades"], portfolio.get("account") or {}
    first = min([t["date"] for t in trades] + ([account["date"]] if account.get("date") else []), default=TODAY.isoformat())
    need = {s: first for s in FUNDS}
    for t in trades:
        need[t["sym"]] = min(need.get(t["sym"], t["date"]), t["date"])
    year = (TODAY - dt.timedelta(days=400)).isoformat()
    out, missing = {}, []
    for i, (symbol, date) in enumerate(need.items(), 1):
        start = min((dt.date.fromisoformat(date) - dt.timedelta(days=7)).isoformat(), year)
        have = old.get(symbol)
        if have and have["start"] <= start and have["at"] >= CLOSE.timestamp() * 1000 and not EVENING:
            out[symbol] = have
            continue
        print(f"Prices {i} of {len(need)}", flush=True)
        got = price_history(symbol, start, key) or have
        if got:
            out[symbol] = got
        else:
            missing.append(symbol)
    if "SPY" not in out:
        stop("Prices could not be loaded, so the site was left as it was. Try running this again later.")
    return out, missing


# ---------- news from Nasdaq's RSS feeds (no key, no daily limit) ----------
def nasdaq_news(symbol):
    """Recent articles about one ticker, or None if the feed did not answer."""
    text = get_text("https://www.nasdaq.com/feed/rssoutbound?" + urllib.parse.urlencode({"symbol": symbol}), 20)
    time.sleep(1)
    try:
        items = ET.fromstring((text or "").strip()).iter("item")
    except ET.ParseError:
        return None
    found = []
    for item in items:
        # Tags such as {http://...}creator become plain names.
        x = {e.tag.split("}")[-1]: (e.text or "").strip() for e in item}
        try:
            t = int(email.utils.parsedate_to_datetime(x["pubDate"]).timestamp())
        except (KeyError, TypeError, ValueError):
            continue
        if x.get("title") and re.match(r"https?://", x.get("link", ""), re.I):
            broad = len(set(re.findall(r"[A-Z.]+", x.get("tickers", "")))) > 8  # market round-ups name dozens of tickers
            found.append((broad, {"h": x["title"][:220], "u": x["link"], "src": (x.get("creator") or "Nasdaq")[:40], "t": t}))
    recent = [f for f in found if f[1]["t"] > NOW / 1000 - 14 * 86400]
    own = [a for broad, a in recent if not broad]
    return sorted(own if len(own) > 2 else [a for _, a in recent], key=lambda a: -a["t"])[:8]


# ---------- earnings dates, names and backup news from Alpha Vantage (free plan: 25 requests a day) ----------
class Alpha:
    """Counts requests so the daily limit is never passed, waits when asked to slow down, and stops when told to."""

    def __init__(self, key, used):
        day = TODAY.isoformat()
        self.key, self.day = key, day
        self.used = used.get("used", 0) if used.get("day") == day else 0
        try:
            self.limit = max(1, int(os.environ.get("ALPHA_VANTAGE_DAILY") or 25)) - 1
        except ValueError:
            self.limit = 24
        self.open, self.note = bool(key), "ok" if key else "no key"

    def close(self, note, message):
        self.open, self.note = False, note
        print(message)

    def ask(self, function, **params):
        """Returns the reply as text, or None. Replies can repeat the key, so they are never printed."""
        url = "https://www.alphavantage.co/query?" + urllib.parse.urlencode({"function": function, **params, "apikey": self.key})
        for wait in (15, 30, 0):
            if not self.open or self.used >= self.limit:
                return None
            self.used += 1
            text = get_text(url)
            time.sleep(3)
            reply = parse(text) if text and text.lstrip().startswith("{") else {}
            said = " ".join(str(reply.get(k) or "") for k in ("Information", "Note", "Error Message")).lower().strip()
            if not said:
                return text
            if "apikey" in said and "invalid" in said:
                self.close("key not accepted", "::warning::Alpha Vantage did not accept ALPHA_VANTAGE_KEY, so earnings dates and names were not updated.")
            elif "per second" in said or "sparingly" in said:  # too fast, which is not the same as out of requests
                if wait:
                    time.sleep(wait)
                else:
                    self.close("too fast", "Alpha Vantage kept asking for a slower pace. The rest will follow on the next run.")
            elif "error message" in {k.lower() for k in reply}:
                return None  # this one request was not valid, such as an unknown ticker
            else:
                self.close("refused", "Alpha Vantage's limit is reached for now. The rest will follow on the next run.")
        return None


def get_text(url, timeout=40):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (compatible; portfolio-dashboard)"}), timeout=timeout) as r:
            return r.read().decode("utf-8", "replace")
    except (OSError, ValueError):
        return None


def parse(text):
    try:
        reply = json.loads(text or "")
        return reply if isinstance(reply, dict) else {}
    except ValueError:
        return {}


def number(x):
    try:
        n = float(x)
        return n if n == n and abs(n) != float("inf") else None
    except (TypeError, ValueError):
        return None


def overview(f, o):
    """Name, sector and industry of one company."""
    tidy = lambda x: "" if str(x) in ("None", "-") else re.sub(r"\bReit\b", "REIT", str(x or "").title())[:60]
    f["name"], f["industry"], f["sector"] = str(o.get("Name") or "")[:80], tidy(o.get("Industry")), tidy(o.get("Sector"))


def company_facts(symbols, old, key):
    facts = {s: {k: v for k, v in ((old.get("facts") or {}).get(s) or {}).items() if k != "m"} for s in symbols}
    was = old.get("alpha") or {}
    api = Alpha(key, was)
    plain = {s.replace(".", "-"): s for s in symbols}  # Alpha Vantage writes BRK.B as BRK-B
    hours = lambda f, k: (NOW - (f.get(k) or 0)) / 36e5

    # One request covers every company's next earnings date.
    asked = was.get("calendar", 0)
    if NOW - asked > 20 * 36e5 or any("earn" not in f for f in facts.values()):
        text = api.ask("EARNINGS_CALENDAR", horizon="3month")
        if text and text.startswith("symbol"):
            asked, dates = NOW, {}
            for row in csv.DictReader(io.StringIO(text)):
                s, day = plain.get(row.get("symbol")), row.get("reportDate") or ""
                if s and row.get("name") and not facts[s].get("name"):
                    facts[s]["name"] = row["name"][:80]
                if s and re.fullmatch(r"\d{4}-\d\d-\d\d", day) and day >= TODAY.isoformat() and day < dates.get(s, ("9",))[0]:
                    dates[s] = (day, str(row.get("timeOfTheDay") or "").lower())
            for s, f in facts.items():
                when = {"pre-market": "before the market opens", "post-market": "after the market closes"}
                f["earn"] = {"date": dates[s][0], "hour": when.get(dates[s][1], "")} if s in dates else None

    # News for every holding, unless it was fetched a few hours ago.
    quiet = heard = 0
    for s, f in facts.items():
        if hours(f, "gotNews") < 10 and not EVENING:
            continue
        got = nasdaq_news(s)
        if got is None:
            quiet += 1
            if quiet == 4 and not heard:
                break  # the feed is not answering at all
            continue
        heard += 1
        if got:
            f["news"], f["gotNews"] = got + [y for y in f.get("news") or [] if y["u"] not in {a["u"] for a in got}], NOW
    print(f"News: {heard} feeds read" + (f", {quiet} did not answer." if quiet else "."))

    # Then Alpha Vantage: names and sectors once a month, and news only where the feed above gave none for two days.
    jobs = [(f.get(k) or 0, i, k, s) for i, (s, f) in enumerate(facts.items()) if s not in FUNDS
            for k, age in (("gotFigures", 720), ("gotNews", 40)) if hours(f, k) > age]
    done = 0
    for _, _, kind, s in sorted(jobs):
        f, code = facts[s], s.replace(".", "-")
        if kind == "gotFigures":
            text = api.ask("OVERVIEW", symbol=code)
            if text is None:
                continue
            o = parse(text)
            if o.get("Symbol"):
                overview(f, o)
        else:
            text = api.ask("NEWS_SENTIMENT", tickers=code, sort="LATEST", limit=50)
            if text is None:
                continue
            for a in parse(text).get("feed") or []:
                stamp = re.fullmatch(r"(\d{8}T\d{4})\d*", str(a.get("time_published")))
                if not stamp or not a.get("title") or not re.match(r"https?://", str(a.get("url")), re.I):
                    continue
                t = int(dt.datetime.strptime(stamp[1], "%Y%m%dT%H%M").replace(tzinfo=dt.timezone.utc).timestamp())
                item = {"h": str(a["title"])[:220], "u": a["url"], "src": str(a.get("source") or "")[:40], "t": t}
                # One article often covers several holdings, so file it under each one it is really about.
                for x in a.get("ticker_sentiment") or []:
                    h = plain.get(x.get("ticker"))
                    if h and (number(x.get("relevance_score")) or 0) >= 0.3:
                        seen = facts[h].setdefault("news", [])
                        if all(y["u"] != item["u"] for y in seen):
                            seen.append(item)
        f[kind] = NOW
        done += 1
    for f in facts.values():
        f["news"] = sorted((y for y in f.get("news") or [] if y["t"] > NOW / 1000 - 14 * 86400), key=lambda y: -y["t"])[:12]
    print(f"Company data: {done} lookups done, {len(jobs) - done} left for later runs.")
    return facts, {"day": api.day, "used": api.used, "calendar": asked, "note": api.note, "feeds": [heard, quiet]}


def build():
    price_key, password = secret("TWELVE_DATA_KEY"), secret("TRADE_PASSWORD")
    if len(password) < 14:
        stop("TRADE_PASSWORD is too short. Use at least 14 characters; four or five random words work well.")
    token, news_key = secret("TRADE_TOKEN", False), secret("ALPHA_VANTAGE_KEY", False)
    if not token:
        print("::warning::The secret TRADE_TOKEN is missing, so trades cannot be entered on the site yet.")
    with open("portfolio.json") as f:
        portfolio = check(f.read())
    old = last_published(password)
    hist, missing = all_prices(portfolio, old.get("hist") or {}, price_key)
    facts, alpha = company_facts(shares_held(portfolio["trades"]), old, news_key)
    market = {"hist": hist, "facts": facts, "missing": missing, "alpha": alpha}
    public = os.environ.get("MARKET_DATA_PUBLIC", "").strip().lower() == "yes"
    os.makedirs("_site", exist_ok=True)
    shutil.copy("index.html", "_site/index.html")
    with open("_site/data.json", "w") as f:
        json.dump({"at": NOW, "rev": rev(), "portfolio": portfolio, "market": public, **(market if public else {})}, f, separators=(",", ":"))
    owner = {"token": token, "repo": os.environ.get("GITHUB_REPOSITORY", ""), "branch": os.environ.get("GITHUB_REF_NAME", "main")}
    with open("_site/data.enc", "w") as f:
        json.dump(encrypt({**owner, **({} if public else market)}, password), f)
    print(f"Done. Market data is {'public' if public else 'only visible after unlocking'}.")


if __name__ == "__main__":
    {"apply": apply, "build": build}[sys.argv[1]]()
