// パスワード欄の補助 (ランダムなパスワードの生成)。
// CSP で inline script を禁じているため、外部ファイルにしている
"use strict";

const ALPHABET =
  "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_.!@#%+=";

function randomPassword(length) {
  const out = [];
  const buf = new Uint32Array(1);
  // 剰余の偏りが出ないよう、ALPHABET の倍数に収まらない値は捨てる
  const limit = Math.floor(0x100000000 / ALPHABET.length) * ALPHABET.length;
  while (out.length < length) {
    crypto.getRandomValues(buf);
    if (buf[0] < limit) {
      out.push(ALPHABET[buf[0] % ALPHABET.length]);
    }
  }
  return out.join("");
}

for (const button of document.querySelectorAll("[data-generate-password]")) {
  button.addEventListener("click", () => {
    const form = button.closest("form");
    // Windows の決まり (4 種の文字のうち 3 種) に通るよう、4 種とも含むまで作り直す
    let password;
    do {
      password = randomPassword(20);
    } while (![/[A-Z]/, /[a-z]/, /[0-9]/, /[^A-Za-z0-9]/].every((re) => re.test(password)));
    for (const input of form.querySelectorAll("input[type=password]")) {
      input.value = password;
    }
    form.querySelector("[data-generated-password]").textContent =
      `生成したパスワード: ${password} (控えてから送信してください)`;
  });
}

// 二重送信を防ぐ。GET のフォーム (.rdp のダウンロード) は画面が変わらないので除く
for (const form of document.querySelectorAll("form[method=post]")) {
  form.addEventListener("submit", () => {
    for (const button of form.querySelectorAll("button[type=submit]")) {
      button.disabled = true;
    }
  });
}
