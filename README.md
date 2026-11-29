# РГР WebGoat варіант 22

Доопрацювання 29.11.2026. Серкелі Артур, ІП-32.

Ця гілка містить реконструйовану історію для перевірки: точне дерево upstream 7e198f3, окремий коміт виправлень і тестів, окремий коміт матеріалів аудиту. Це не первинна хронологія виконання роботи. Метадані: rgr22/audit/revision-2026-11-29/history.json.

Типовий режим захищає V-01–V-05; початковий режим потребує явного false. Інші навмисно вразливі уроки WebGoat збережено. Використовується власний ізольований стенд із синтетичними даними.

Результати: 33 тести без падінь, 98 первинних поштучних рішень, 30 записів доступної історії Gitleaks та 17 нових кандидатів Semgrep на двох знімках. Межі й пояснення: [повторна перевірка](rgr22/audit/revision-2026-11-29/README.md). Запуск і режими: [HARDENING](rgr22/HARDENING.md). Модель: [threat-model](rgr22/threat-model.md).

Для тестів потрібні Java 25 і Maven Wrapper. `./mvnw -Dtest=Rgr22AccessControlTest,Rgr22HardenedMvcTest,Rgr22LiveHttpStateTest,Rgr22VulnerablePrivilegeTest,MissingFunctionACUsersTest,ProfileUploadRetrievalTest test`. Офлайн-контейнерний запуск у Windows: `./rgr22/verify-live-http.ps1` із попередньо підготовленими образами й кешем. Початкові та нові журнали збережено окремо. Ліцензію WebGoat збережено.
