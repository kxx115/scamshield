"""ScamShield: transparent multi-agent phishing/scam triage (stdlib only).
Four specialist agents inspect independent signals; a verifier combines them
with capped weights and explains every point. No network calls, no ML claims:
this is an explainable heuristic assistant, not a guarantee of safety.
"""
import re, unicodedata
from urllib.parse import urlparse

URL_RE=re.compile(r"https?://[^\s<>'\"]+|(?:www\.)[^\s<>'\"]+|\b[a-z0-9-]+\.(?:com|net|org|io|xyz|top|click|shop|vip|online|site|live|info|cc|cn|ly|me|co|gl|gy)\b(?:/[^\s<>'\"]*)?",re.I)
SHORTENERS={"bit.ly","tinyurl.com","t.co","goo.gl","rb.gy","cutt.ly","is.gd"}
RISKY_TLD={"xyz","top","click","vip","online","site","live","shop","cc"}
BRANDS={"paypal","apple","microsoft","google","amazon","bank","alipay","wechat","taobao","jd","binance","coinbase","netflix","dhl","fedex","usps"}
URGENCY=["urgent","immediately","act now","within 24 hours","account suspended","verify now","final notice","limited time","马上","立即","紧急","24小时内","账号冻结","账户异常","逾期","最后通知","限时"]
MONEY=["gift card","wire transfer","crypto","bitcoin","usdt","password","verification code","otp","bank account","refund","prize","won","验证码","转账","汇款","礼品卡","中奖","退款","银行卡","密码","安全账户","刷单","返利"]
IMPERSONATE=["dear customer","support team","security department","official notice","客服","官方通知","安全中心","尊敬的用户","公安局","法院","税务局"]

def _urls(text): return URL_RE.findall(text)

def url_agent(text):
    score,ev=0,[]
    for raw in _urls(text):
        u=raw if "://" in raw else "https://"+raw
        p=urlparse(u); host=(p.hostname or "").lower()
        if host in SHORTENERS: score+=18; ev.append(f"shortened link hides destination: {host}")
        tld=host.rsplit(".",1)[-1] if "." in host else ""
        if tld in RISKY_TLD: score+=10; ev.append(f"high-abuse TLD: .{tld}")
        if re.fullmatch(r"\d+\.\d+\.\d+\.\d+",host): score+=20; ev.append("raw IP address used as host")
        if "xn--" in host: score+=18; ev.append("punycode host (possible look-alike domain)")
        labels=host.split(".")
        for b in BRANDS:
            if b in host.replace("-","") and not (labels and labels[-2:-1]==[b]):
                score+=16; ev.append(f"brand name embedded in non-brand domain: {host}"); break
        if p.username or "@" in u.split("/")[2]: score+=14; ev.append("URL contains @ userinfo trick")
        if len(host.split("."))>=4: score+=6; ev.append(f"many subdomains: {host}")
        if re.search(r"login|verify|secure|account|update|confirm",u,re.I): score+=6; ev.append("credential-action words in URL path")
    return min(score,45),ev

def language_agent(text):
    low=text.lower(); score,ev=0,[]
    for words,pts,label in [(URGENCY,8,"urgency/pressure phrase"),(MONEY,7,"money/credential request"),(IMPERSONATE,6,"impersonation-style greeting")]:
        hits=[w for w in words if w in low]
        if hits: score+=min(pts*len(hits),pts*3); ev.append(f"{label}: {', '.join(hits[:4])}")
    if text.count("!")>=3: score+=5; ev.append("excessive exclamation marks")
    caps=[w for w in re.findall(r"[A-Z]{4,}",text)]
    if len(caps)>=3: score+=5; ev.append("shouting in ALL CAPS")
    return min(score,40),ev

def structure_agent(text):
    score,ev=0,[]
    if _urls(text) and len(text)<180: score+=8; ev.append("short message whose main content is a link")
    if re.search(r"\b\d{6}\b",text) and any(w in text.lower() for w in ["code","otp","验证码"]): score+=10; ev.append("asks around a 6-digit code")
    if re.search(r"(do not|don't|不要|切勿).{0,20}(tell|share|告诉|透露)",text,re.I): score+=10; ev.append("secrecy instruction (classic scam pattern)")
    mixed=sum(1 for c in text if unicodedata.name(c,"").startswith(("CYRILLIC","GREEK")))
    if mixed: score+=12; ev.append("look-alike Cyrillic/Greek characters present")
    return min(score,30),ev

def verifier(agents):
    total=min(100,sum(s for s,_ in agents))
    level="HIGH RISK" if total>=60 else "SUSPICIOUS" if total>=35 else "LOW SIGNALS" if total>=15 else "NO STRONG SIGNALS"
    advice=("Do not click, reply, or send money/codes. Contact the organisation via its official app/number."
            if total>=35 else "Still verify through official channels before entering credentials or paying.")
    return total,level,advice

def analyze(text):
    agents=[("URL Agent",)+url_agent(text),("Language Agent",)+language_agent(text),("Structure Agent",)+structure_agent(text)]
    total,level,advice=verifier([(s,e) for _,s,e in agents])
    return {"score":total,"level":level,"advice":advice,
            "agents":[{"name":n,"score":s,"evidence":e} for n,s,e in agents]}

def render(r):
    lines=[f"ScamShield verdict: {r['level']}  (risk score {r['score']}/100)"]
    for a in r["agents"]:
        lines.append(f"\n[{a['name']}] +{a['score']}")
        lines += [f"  - {e}" for e in a["evidence"]] or ["  - no signals found"]
    lines.append(f"\nAdvice: {r['advice']}")
    lines.append("Note: explainable heuristic triage only — absence of signals is not proof a message is safe.")
    return "\n".join(lines)
