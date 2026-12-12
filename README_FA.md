# AI Security Agent

ابزار عمومی ارزیابی امنیت برنامه‌های وب و API با استفاده از Playwright، OWASP ZAP و تحلیل هوشمند یافته‌ها.

## قابلیت‌ها

- ورود به برنامه‌های وب با CAPTCHA و/یا OTP بر اساس تنظیمات هدف
- نگهداری نشست احراز هویت‌شده در Browser Context شامل Cookie و Web Storage
- پیمایش صفحات و مسیرهای تعریف‌شده در `applications.json`
- پایش درخواست‌های Document، XHR و Fetch
- اجرای Passive Scan و جمع‌آوری هشدارهای امنیتی
- تحلیل یافته‌ها بر اساس شواهد واقعی، OWASP و CWE
- تولید گزارش فارسی در قالب JSON و HTML
- پوشاندن مقادیر حساس مانند Cookie، Token، شناسه نشست و پارامترهای محرمانه

## راه‌اندازی

1. وابستگی‌ها را نصب کنید:

   ```powershell
   py -m pip install -r requirements.txt
   ```

2. فایل `.env` را از روی `.env.example` بسازید و تنظیمات هدف، مرورگر، ZAP و سرویس AI را تکمیل کنید. کلیدهای API و اطلاعات ورود را هرگز در Git قرار ندهید.

3. OWASP ZAP را اجرا کنید و نشانی آن را در `.env` تنظیم کنید.

4. برنامه‌ها و صفحات مجاز را در `applications.json` تعریف کنید. اگر API روی دامنه دیگری قرار دارد، Origin دقیق آن را در `TARGET_ALLOWED_ORIGINS` به‌صورت فهرست جداشده با کاما وارد کنید. فقط سامانه‌هایی را ارزیابی کنید که مجوز صریح برای آزمون آن‌ها دارید.

## اجرای ارزیابی

```powershell
py run_assessment.py
```

مرورگر Playwright باز می‌شود. مراحل ورود و CAPTCHA/OTP را تکمیل کنید. پس از پیمایش، جمع‌آوری یافته‌ها، تحلیل AI و تولید گزارش ادامه می‌یابد.

## خروجی‌ها

- گزارش JSON و HTML در `app/reports/`
- نتایج پیمایش در `data/crawl_results/`
- سوابق ارزیابی در `data/assessments.json`

پوشش گزارش‌شده فقط رفتار مشاهده‌شده در مسیرهای پیمایش‌شده را نشان می‌دهد و به‌تنهایی اثبات‌کننده آزمون امنیتی کامل یا نبود آسیب‌پذیری نیست.

## اجرای آزمون‌ها

```powershell
py -m unittest discover -s tests -v
```

## ادامه تحلیل ذخیره‌شده

اگر مرحله تحلیل AI با خطا یا Timeout متوقف شد، می‌توانید با شناسه ارزیابی ذخیره‌شده، بدون اجرای مجدد مرورگر و ZAP، تحلیل را ادامه دهید:

```powershell
py run_assessment.py --resume-assessment YOUR_ASSESSMENT_ID
```

## تنظیمات تحلیل AI

```dotenv
AVALAI_TIMEOUT=180
AVALAI_MAX_RETRIES=1
AI_ANALYSIS_BATCH_SIZE=3
AI_ANALYSIS_CONTEXT_MAX_CHARS=12000
```
