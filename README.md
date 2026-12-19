# AES-Lab — ЛР №4–5 (Симетричне шифрування AES)

Програмне рішення на Python (`cryptography`) із підтримкою режимів **AES-GCM**, **AES-CBC+HMAC** (`PKCS7`/`ANSIX923`) та розширюваного **AES-CTR+HMAC**, похідної ключів **PBKDF2-HMAC-SHA256** (310 000 ітерацій), керування життєвим циклом ключів (`keystore.json`, `key revoke`, `key rotate`), JSON-журналювання (`logs/aes.jsonl`), бенчмарків (`1MB`/`10MB`/`100MB`) та перевірки підміни даних.

## Встановлення
```bash
python -m pip install -r requirements.txt
```

## Швидкий старт
```bash
# 1. Тести коректності (roundtrip, підміна, ротація)
python tests/test_roundtrip.py

# 2. Створення ключа та перегляд реєстру
python aes_cli.py key new --label default
python aes_cli.py key list

# 3. Шифрування та дешифрування (GCM і CBC+HMAC)
python aes_cli.py enc --in data/sample.txt --out outputs/sample.gcm.enc --mode gcm --label default
python aes_cli.py dec --in outputs/sample.gcm.enc --out outputs/sample.gcm.dec --mode gcm --label default

python aes_cli.py enc --in data/sample.txt --out outputs/sample.cbc.enc --mode cbc --label default --padding PKCS7
python aes_cli.py dec --in outputs/sample.cbc.enc --out outputs/sample.cbc.dec --mode cbc --label default

# 4. Перевірка підміни шифртексту / тегу / заголовка
python tamper_demo.py --file outputs/sample.gcm.enc --target tag --verify --mode gcm --label default
python tamper_demo.py --file outputs/sample.cbc.enc --target ciphertext --verify --mode cbc --label default

# 5. Заміри швидкодії (1MB, 10MB, 100MB)
python benchmark.py --modes cbc gcm ctr --sizes 1MB 10MB 100MB --repeat 3

# 6. Відкликання ключа та інтерактивна оболонка REPL («гаряча» зміна режиму)
python aes_cli.py key revoke --label default
python aes_cli.py shell
```

## Архітектура та формат контейнера
Бінарний формат файлу:
```text
MAGIC(4: "ALAB") | HDRLEN(2, uint16 BE) | JSON_HEADER | CIPHERTEXT | TAG(16 GCM) або HMAC(32 CBC/CTR)
```
- `IV` (16 байт, CBC) / `nonce` (12 байт, GCM; 16 байт, CTR) генеруються випадково (`os.urandom`) і зберігаються один раз у `JSON_HEADER`.
- Для **CBC/CTR** застосовано схему **Encrypt-then-MAC**: `HMAC-SHA256(header || iv/nonce || ciphertext)`.
- Для **GCM** `JSON_HEADER` (та опціональний `--aad`) завжди передається в `authenticate_additional_data`.

## Політика ключів та логування
- Симетричні ключі виводяться через `PBKDF2-HMAC-SHA256` (310 000 ітерацій, випадковий 16-байтовий `salt`); для CBC/CTR ключі шифрування та MAC розділені (по 32 байти).
- «Голі» ключі на диску не зберігаються: у `keystore.json` записані лише `key_id` (відбиток SHA-256), `salt`, `iterations`, `uses`, `max_uses`, `status`.
- Журнал `logs/aes.jsonl` містить події `start` / `finish` / `err`, розмір, режим, час виконання та `tag_valid` без паролів, ключів, `IV` та `nonce`.
- Аналіз логів: повторювані події `event=err` із `tag_valid=false` (`InvalidTag` / `InvalidSignature`) вказують на пошкодження файлу або спробу підміни.

## Відомі ризики та рекомендації
- **CBC без MAC:** вразливий до підміни блоків і padding-oracle атак — тому в проєкті реалізовано суворий Encrypt-then-MAC і перевірку тегу до дешифрування.
- **Повтор nonce у GCM:** критично руйнує конфіденційність і автентичність; у проєкті кожна операція створює свіжий 12-байтний nonce (`os.urandom`).
- **Рекомендації:** у продуктивних системах додати `Argon2id` замість `PBKDF2`, апаратні сховища ключів (KMS/HSM), політику складних паролів і централізований збір JSON-логів.
- *Примітка про режим `XTS`:* використовується для секторного шифрування дисків і не підходить як загальний формат шифрування довільних файлів.

## Бенчмарки та висновки
# AES-Lab Benchmark Results

- Key: `ephemeral CSPRNG/PBKDF2 (256-bit, 310000 iter.)`
- Repeats per case: `3`
- PBKDF2-HMAC-SHA256 derivation time: **123.2 ms**

| Size | Mode | Avg Enc (s) | Avg Dec (s) | Enc MB/s | Dec MB/s | Overhead (B) | OK |
|---|---|---:|---:|---:|---:|---:|:--:|
| 1MB | CBC | 0.0151 | 0.0186 | 66.1 | 53.8 | 173 | OK |
| 1MB | GCM | 0.0052 | 0.0213 | 193.0 | 47.0 | 113 | OK |
| 1MB | CTR | 0.0064 | 0.0223 | 156.6 | 44.8 | 146 | OK |
| 10MB | CBC | 0.0479 | 0.0468 | 208.9 | 213.7 | 173 | OK |
| 10MB | GCM | 0.0178 | 0.0331 | 562.2 | 301.8 | 113 | OK |
| 10MB | CTR | 0.0230 | 0.0413 | 435.1 | 242.1 | 146 | OK |
| 100MB | CBC | 0.5428 | 0.6194 | 184.2 | 161.4 | 173 | OK |
| 100MB | GCM | 0.2682 | 0.2515 | 372.9 | 397.6 | 113 | OK |
| 100MB | CTR | 0.3313 | 0.4334 | 301.8 | 230.7 | 146 | OK |

### Приклад записів JSON-логу (`logs/aes.jsonl`)
```json
{"ts": "2026-12-19T00:01:06Z", "level": "INFO", "msg": "dec", "event": "start", "mode": "CBC-HMAC", "file": "outputs\\sample.cbc.enc", "size_bytes": 233, "key_id": "0dcf92953619aad0"}
{"ts": "2026-12-19T00:01:06Z", "level": "INFO", "msg": "dec", "event": "finish", "mode": "CBC-HMAC", "file": "outputs\\sample.cbc.dec", "size_bytes": 37, "sec": 0.0126, "tag_valid": true, "key_id": "0dcf92953619aad0"}
{"ts": "2026-12-19T00:02:05Z", "level": "ERROR", "msg": "dec", "event": "err", "file": "outputs\\sample.gcm.enc.tag.tampered", "mode": "GCM", "tag_valid": false, "error": "InvalidTag", "tamper_test": true}
{"ts": "2026-12-19T00:02:33Z", "level": "ERROR", "msg": "dec", "event": "err", "file": "outputs\\sample.cbc.enc.ciphertext.tampered", "mode": "CBC", "tag_valid": false, "error": "InvalidSignature", "tamper_test": true}
{"ts": "2026-12-19T00:03:19Z", "level": "INFO", "msg": "key_revoke", "event": "finish", "key_id": "0dcf92953619aad0", "label": "default"}
```
