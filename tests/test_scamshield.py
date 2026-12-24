import unittest
from scamshield import analyze
class T(unittest.TestCase):
 def test_phishing_high(self):
  r=analyze("URGENT! Dear customer, account suspended. Verify now at https://paypal-secure-login.xyz/verify and send your password and verification code immediately!!!")
  self.assertGreaterEqual(r["score"],60); self.assertEqual(r["level"],"HIGH RISK")
 def test_chinese_scam(self):
  r=analyze("【官方通知】尊敬的用户，账户异常，24小时内立即转账到安全账户，不要告诉任何人，验证码也发给我")
  self.assertGreaterEqual(r["score"],35)
 def test_benign_low(self):
  r=analyze("Hi, the study group meets at 3pm in the library tomorrow. Bring your notes.")
  self.assertLess(r["score"],15)
 def test_shortener(self):
  r=analyze("You won a prize! Claim here bit.ly/free-prize-now")
  self.assertTrue(any("shortened" in e for a in r["agents"] for e in a["evidence"]))
 def test_ip_host(self):
  r=analyze("login http://192.168.1.5/account/verify")
  self.assertTrue(any("raw IP" in e for a in r["agents"] for e in a["evidence"]))
 def test_evidence_explains_score(self):
  r=analyze("URGENT verify now https://apple-id-verify.top/login password")
  self.assertEqual(r["score"],min(100,sum(a["score"] for a in r["agents"])))
if __name__=="__main__": unittest.main()
