# خطوات التشغيل الكاملة

## كل مرة تفتح الجهاز:

---

### الخطوة 1 — شغّل VMs في VirtualBox (بالترتيب)
1. افتح Oracle VirtualBox
2. شغّل **Gateway** أول (double-click)
3. شغّل **Server**
4. شغّل **PC**

---

### الخطوة 2 — شغّل sec-platform على Windows
افتح Terminal واكتب:
```
cd C:\Users\S.RM\OneDrive\Desktop\sec-platform
npm run dev
```
انتظر حتى يقول: `Ready on http://localhost:3000`

---

### الخطوة 3 — شغّل الـ agents في الـ VMs
في **Server VM** افتح Terminal واكتب:
```
sudo systemctl start sec-agent
```
في **PC VM** نفس الأمر:
```
sudo systemctl start sec-agent
```

---

### الخطوة 4 — تحقق من الـ dashboard
افتح في المتصفح: http://localhost:3000

يجب تشوف الأجهزة Online ✓

---

## أوامر مفيدة:
| الأمر | الاستخدام |
|-------|-----------|
| `sudo systemctl start sec-agent` | تشغيل الـ agent |
| `sudo systemctl restart sec-agent` | إعادة تشغيله |
| `sudo systemctl stop sec-agent` | إيقافه |
| `systemctl status sec-agent` | شوف حالته |
| `journalctl -u sec-agent -f` | متابعة الـ logs |

---

## شبكة الـ Lab:
| الجهاز  | IP LabNet    | الدور         |
|---------|--------------|---------------|
| Gateway | 10.10.10.1   | Router + NAT  |
| Server  | 10.10.10.10  | sec-agent     |
| PC      | 10.10.10.20  | sec-agent     |
| Windows | 192.168.56.1 | sec-platform  |

---

## ملاحظة:
الـ Firewall rules لـ port 3000 و 8000 محفوظة تلقائياً — لا تحتاج تشغلها مرة ثانية.
