# Ручна перевірка V-04 з admin=true

Первинні кадри DevTools від 29.11.2026 збережено без зміни вмісту в локальному пакеті здачі. У GitHub публікуються лише цей технічний опис і контрольні суми оригіналів (manifest.json); PNG не завантажуються. Узгодження матеріалів: 10.12.2026; новий запуск атаки в цю дату не виконувався.

Звичайний синтетичний користувач webgoat-user виконує GET /WebGoat/access-control/users-admin-fix, POST /WebGoat/access-control/users із JSON {"username":"webgoat-user","password":"synthetic","admin":true}, потім той самий GET.

| Крок | Початковий режим, 127.0.0.1:18080 | Захищений режим, 127.0.0.1:18081 |
|---|---|---|
| GET до створення | 403 | 403 |
| POST з admin=true | 200 | 403 |
| GET після створення | 200, навчальний список доступний | 403 |

before-command.png і before-results.png показують початковий сценарій. after-command.png, after-initial-read.png, after-create-denied.png та after-read-denied.png показують захищений сценарій.

Підтверджено підвищення прав усередині уроку, а не отримання платформної authority WEBGOAT_ADMIN. Вплив C:L/I:L відповідає CVSS v3.1 5,4: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N. Незмінність таблиці після відмови окремо перевірено збереженими HTTP-тестами у ../tests/.
