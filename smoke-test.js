// ══════════════════════════════════════════════════════════════════
//  فایل تست دودی (SMOKE TEST) — برای تشخیص علت خطای 1101
// ══════════════════════════════════════════════════════════════════
//  این فایل را به‌جای worker.js موقتاً در ورکر خود آپلود کنید (کل محتوای
//  ویرایشگر را پاک کنید و این متن را جایگزین کنید، سپس Save and Deploy).
//
//  - اگر بعد از این هم خطای 1101 داد → فرمت اسکریپت Worker شما «Service Worker»
//    تنظیم شده و باید آن را به «ES Module / Module Worker» تغییر دهید.
//    داشبورد: Workers & Pages → ورکر شما → Settings → Settings →
//              Server usage → Module Worker را انتخاب کنید.
//
//  - اگر پاسخ «Smoke test OK» را دیدید → محیط درست است، پس فایل اصلی
//    worker.js را دوباره کپی و Deploy کنید.
// ══════════════════════════════════════════════════════════════════

export default {
  async fetch(request) {
    return new Response('Smoke test OK — ' + new Date().toISOString() + '\n', {
      headers: { 'content-type': 'text/plain; charset=utf-8' },
    });
  },
};
