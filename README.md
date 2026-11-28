# РГР з безпеки програмного забезпечення

Серкелі Артур Вадимович, ІП-32. Варіант 22: аудит контролю доступу в OWASP WebGoat, Java.

Це навчальний проєкт над власним ізольованим стендом із синтетичними даними. Репозиторій містить вихідний код, виправлення, тести, конфігурації та фактичні докази. Текстовий звіт подається окремо.

## Матеріали роботи

| Матеріал | Розташування |
|---|---|
| Опис виправлень і відтворення | [HARDENING.md](rgr22/HARDENING.md) |
| Модель загроз і STRIDE | [threat-model.md](rgr22/threat-model.md), [DFD](rgr22/dfd.png), [CSV](rgr22/stride-matrix.csv) |
| Початкові скани, SBOM, докази й тести | [audit/before](rgr22/audit/before) |
| Повторні скани, тести, HTTP-перевірки й патч | [audit/after](rgr22/audit/after) |
| Поштучний тріаж усіх 98 початкових записів | [Опис](rgr22/audit/triage.md), [CSV](rgr22/audit/triage-items.csv), [HTML](rgr22/audit/triage-items.html) |
| Додаткові цільові правила Semgrep | [audit/targeted](rgr22/audit/targeted) |
| Адресні та Spring MVC-тести | [src/test/java/.../rgr22](src/test/java/org/owasp/webgoat/lessons/rgr22) |
| Походження коду та знімків | [provenance.json](rgr22/provenance.json) |

## Запуск і перевірка

Потрібні Java 25, Docker із Linux-контейнерами та Maven Wrapper із цього репозиторію. Під час збірки потрібне завантаження залежностей.

```powershell
.\mvnw.cmd '-DskipTests' package
.\mvnw.cmd '-Dtest=Rgr22AccessControlTest,Rgr22HardenedMvcTest,Rgr22LiveHttpStateTest,MissingFunctionACUsersTest,ProfileUploadRetrievalTest' test
docker build -t webgoat-rgr22-hardened:latest .
docker compose -f rgr22/compose.hardened.yaml up -d --wait
```

Виправлений браузерний стенд: `http://127.0.0.1:18081/WebGoat/login`. Створюється власний синтетичний обліковий запис. Команди повної HTTP-перевірки наведено в [HARDENING.md](rgr22/HARDENING.md).

Початкова копія без опублікованих портів запускається через `docker compose -f rgr22/compose.yaml up --build --wait`; контроль виконує `rgr22/smoke.sh` усередині контейнера. Для браузерної копії використовується `compose.browser.yaml` і проксі на `127.0.0.1:18080`. Контейнер WebGoat перебуває в ізольованій мережі; порти публікує лише локальний проксі.

## Межі результату

Виправлення V-01–V-05 діють лише при `rgr22.hardened=true`, що ввімкнено в `compose.hardened.yaml`. Стандартні уроки та інші навмисні вразливості WebGoat збережено.

Збережені результати від 09.11.2026: однакові 20 адресних перевірок – 5 PASS / 15 FAIL до, 20 PASS після; набір того дня – 26 тестів без помилок. Основні скани: Semgrep 19 → 19, Gitleaks 24 → 24, Trivy 55 → 55. Додаткові цільові правила від 28.11.2026: 5 → 1; вони перевіряють наявність захисних блоків, а не доводять безумовну авторизацію. Дані та обмеження збережено у відповідних звітах.

## Походження

Основа – [OWASP WebGoat](https://github.com/WebGoat/WebGoat), початковий коміт `7e198f39189f33e1912f7cbb60e24e42635ca06a`. У цьому репозиторії опубліковано окремий знімок коду РГР; історія локальних комітів наведена як provenance, патч збережено в `rgr22/audit/after/fixes.patch`. Ліцензія та авторські повідомлення WebGoat збережені у [LICENSE.txt](LICENSE.txt) і [COPYRIGHT.txt](COPYRIGHT.txt).

Повторна регресія від 28.11.2026: **28 тестів без невдач, помилок і пропусків**, усі виконано в Linux-контейнері без мережі. Два нові тести підтверджують незмінність стану після HTTP-відмов V-02 і V-04 та дозволений запис у тій самій схемі. [Методика, журнали й XML](rgr22/audit/after/live-http-state/README.md).
