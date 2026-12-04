# Ready-to-Publish Launch Post (LinkedIn / Bluesky / X: Review Before Posting)

## English Version (LinkedIn / Bluesky)

At 2 a.m. during an emergency relief appeal, a six-person charity doesn't have a security operations center.

It has WordPress, WooCommerce or GiveWP, Stripe webhooks, shared email inboxes, and lately an n8n or Zapier AI workflow bolted on over a weekend to triage donor questions. When something breaks or leaks, security consultancies quote $25,000 to $50,000 for an annual compliance PDF the charity can't afford and usually can't apply.

Over the past few years of emergency hardening work across eight humanitarian and education organizations, I kept fixing the same five failures at midnight: exposed `.env`/SQL backups, missing DMARC records during live appeals, unsigned payment webhooks, marketing pixels left on donation checkouts (violating PCI-DSS v4.0 Req 6.4.3), and now inbox-connected AI workflows holding raw write or refund permissions with zero human approval.

Today I am publishing **Donor-Shield Commons v0.1.0-alpha** under the Apache-2.0 license with zero runtime dependencies (plain Python 3.9+):

- One-command passive checks for TLS, HSTS/CSP, SPF/DMARC/CAA, exposed backups, and PCI-DSS v4.0 checkout script integrity
- An afternoon AI-inbox audit kit detecting prompt-injection sinks, unbounded write/refund tools, hardcoded tokens, IBAN / Turkish TC Kimlik / card PII leaks, and SHA-256 silent drift (`donor-shield.lock.json`)
- A remediation bridge (`donor-shield euqda`) designed to complement Mozilla Fellow Ammara Yasin's Euqda dependency mapping by turning passive infrastructure maps into active defense queues
- OASIS SARIF 2.1.0 attestations plus plain-language Arabic, Turkish, and English clinic playbooks

Code (Apache-2.0): https://github.com/mlubbad/donor-shield-commons
Zero-login browser demo: https://donor-shield-commons.pages.dev
Full essay ("Why Grassroots Charities Shouldn't Pay $30,000 for a Security PDF"): https://github.com/mlubbad/donor-shield-commons/blob/main/essays/why-small-charities-shouldnt-pay-30k-for-a-security-pdf.md

If you run IT for a small nonprofit, volunteer at a digital-rights clinic, or want to stress-test the rules on anonymized fixtures, pull requests and brutal feedback are welcome.

---

## النسخة العربية (LinkedIn)

الساعة الثانية فجراً أثناء حملة إغاثة طارئة، لا تملك جمعية خيرية صغيرة فريقاً للأمن السيبراني.

ما تملكه فعلياً هو موقع WordPress، وبوابة تبرعات WooCommerce أو Stripe، وبريد مشترك مزدحم بإيصالات التحويل، ومؤخراً مساعد ذكاء اصطناعي موصول بالبريد للرد على استفسارات المتبرعين. وعندما تطلب الجمعية تدقيقاً أمنياً، تصدمها الشركات التجارية بفاتورة تتراوح بين 25 و50 ألف دولار مقابل ملف PDF جامد لا تستطيع دفعه ولا تطبيقه.

بعد سنوات من العمل الميداني في تحصين بوابات التبرع وقواعد البيانات لثماني منظمات إنسانية وتعليمية، قررتُ تحويل هذه الخبرة إلى منفعة عامة مفتوحة المصدر تماماً تحت رخصة Apache-2.0.

أطلق اليوم الإصدار الأولي **Donor-Shield Commons v0.1.0-alpha** مجاناً وبلا أي اعتماديات خارجية:
- أداة سطر أوامر تفحص في دقائق: شهادات TLS، وترويسات الحماية، وسجلات SPF/DMARC، والنسخ الاحتياطية المكشوفة، ونصوص صفحة الدفع وفق متطلب PCI-DSS v4.0.
- حزمة فحص لمساعدي الذكاء الاصطناعي وصناديق البريد المشتركة لاكتشاف حقن الأوامر (Prompt Injection)، والصلاحيات المالية غير المقيدة، وتسرب أرقام IBAN والهويات الوطنية، ورصد التغيير الصامت ببصمة SHA-256.
- تقارير قياسية بصيغة OASIS SARIF 2.1.0 مع أدلة معالجة مبسّطة بالعربية والتركية والإنجليزية.

المستودع المفتوح: https://github.com/mlubbad/donor-shield-commons
العرض التفاعلي الحي (دون تسجيل دخول): https://donor-shield-commons.pages.dev

يسعدني استقبال ملاحظات مسؤولي التقنية في المنظمات الخيرية والمتطوعين لإضافة فحوصات جديدة وترجمة الأدلة.
