# ScamShield — multi-agent scam triage

Paste a suspicious SMS/email/chat message; three specialist agents (URL, Language,
Structure) inspect independent signals in English **and Chinese**, and a verifier
combines capped scores into a 0–100 risk verdict where **every point is explained**.
Runs fully offline, Python standard library only — private messages never leave the device.

Built during ForgeHacks December 2026 (AI + Cybersecurity track). AI coding tools
were used and are disclosed per event rules.

## Run
```bash
python3 -m scamshield "URGENT! account suspended, verify now at https://paypal-secure-login.xyz/verify"
echo "【官方通知】账户异常，24小时内立即转账到安全账户" | python3 -m scamshield
python3 -m unittest discover -s tests -v
```

## How it works
- **URL Agent** — shorteners, raw-IP hosts, punycode, brand-in-wrong-domain, @ trick, risky TLDs, credential words in path.
- **Language Agent** — urgency, money/credential requests, impersonation greetings (EN + 中文词表).
- **Structure Agent** — link-only short messages, 6-digit code asks, secrecy instructions, look-alike scripts.
- **Verifier** — capped sum, risk band, concrete next-step advice.

## Honest limits
Explainable heuristic triage, **not** an ML classifier and not a safety guarantee.
No strong signals ≠ safe. Always verify via official channels before paying or
entering credentials. No network calls, no data collection.
