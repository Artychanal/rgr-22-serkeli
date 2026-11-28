# Поштучний тріаж РГР, варіант 22

Навчальний проєкт OWASP WebGoat. Перегляд: 28.11.2026; знімок сканів: 09.11.2026. Початковий коміт: `7e198f39189f33e1912f7cbb60e24e42635ca06a`.

Перевірено всі 98 записів: Semgrep – 19 (18 істинних шаблонів, 1 FP); Gitleaks – 24 (22 навчальні значення, 2 FP); Trivy – 55 версійних збігів у 7 пакетах, 48 різних CVE. Три пари корельованих SAST-правил позначені duplicate_of. Це кількість записів сканерів, а не 98 окремих підтверджених вразливостей.

**Рішення.** TP – істинний статичний шаблон; FP – хибний збіг; TP_fixture – навчальна константа, без твердження про зовнішній витік; TP_version – встановлена версія відповідає запису сканера. Межі аудиту не є підставою називати збіг хибним.

**Застосовність SCA:** selected_path_not_found – 14, runtime_validation_pending – 23, documented_precondition_absent – 18. Відсутність описаної передумови стосується конкретного ланцюга; вона не доводить безпечність XStream 1.4.5. selected_path_not_found обмежено обраними контролерами. runtime_validation_pending залишається відкритим ризиком. Нових динамічних CVE-перевірок не виконано.

[Таблиця з пошуком](triage-items.html) · [CSV](triage-items.csv) · [JSON](triage-items.json) · [Перевірка повноти](triage-validation.json)

Сирі звіти before/after не змінені. Значення секретів не перенесені в тріаж. Попередню класифікацію Gitleaks 23/1 виправлено на 22/2: CryptoUtil.java:49 формує PEM із ключа, створеного під час роботи, а не містить вбудований приватний ключ. Semgrep EncodingAssignment також перекласифіковано у FP.

## SAST-01 – out.java.lang.security.audit.xxe.documentbuilderfactory-external-general-entities-true.documentbuilderfactory-external-general-entities-true

- Джерело: `before/semgrep.json`, індекс `0`.
- Місце: `src/main/java/org/owasp/webgoat/lessons/challenges/challenge2/ChainedXmlService.java:59`.
- Рішення: **TP**; застосовність: `static_bounded`; кореляція: немає.
- Підстава: XML доходить до parse; external-general-entities явно true. EntityResolver викликає ChainedFetchService з обмеженням origin і навчальних шляхів. Це істинна навчальна конфігурація XXE, а не доказ довільного читання ОС.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/main/java/org/owasp/webgoat/lessons/challenges/challenge2/ChainedXmlService.java:59; огляд навколишнього методу.
- Подальша дія: Зберегти як навчальну поведінку поза обраними модулями; не називати усуненою.

## SAST-02 – out.java.lang.security.audit.xxe.documentbuilderfactory-disallow-doctype-decl-missing.documentbuilderfactory-disallow-doctype-decl-missing

- Джерело: `before/semgrep.json`, індекс `1`.
- Місце: `src/main/java/org/owasp/webgoat/lessons/challenges/challenge2/ChainedXmlService.java:65`.
- Рішення: **TP**; застосовність: `static_bounded`; кореляція: SAST-01.
- Підстава: DOCTYPE не заборонений на тому самому factory; власний resolver обмежує дію уроком. Друге правило на конфігурацію SAST-01; окремою вразливістю не рахується.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/main/java/org/owasp/webgoat/lessons/challenges/challenge2/ChainedXmlService.java:65; огляд навколишнього методу.
- Подальша дія: Зберегти як навчальну поведінку поза обраними модулями; не називати усуненою.

## SAST-03 – out.java.spring.security.injection.tainted-sql-string.tainted-sql-string

- Джерело: `before/semgrep.json`, індекс `2`.
- Місце: `src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java:45`.
- Рішення: **TP**; застосовність: `static_confirmed`; кореляція: немає.
- Підстава: password_login із HTTP конкатенується в SQL до prepareStatement. Перевірка username на Larry не перевіряє пароль; bind-параметра для нього немає.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java:45; огляд навколишнього методу.
- Подальша дія: Зберегти як навчальну поведінку поза обраними модулями; не називати усуненою.

## SAST-04 – out.java.lang.security.audit.formatted-sql-string.formatted-sql-string

- Джерело: `before/semgrep.json`, індекс `3`.
- Місце: `src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java:50`.
- Рішення: **TP**; застосовність: `static_confirmed`; кореляція: SAST-03.
- Підстава: executeQuery виконує той самий конкатенований SQL, що SAST-03. PreparedStatement не параметризує вже складений рядок; це корельований збіг.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java:50; огляд навколишнього методу.
- Подальша дія: Зберегти як навчальну поведінку поза обраними модулями; не називати усуненою.

## SAST-05 – out.java.lang.security.audit.tainted-session-from-http-request.tainted-session-from-http-request

- Джерело: `before/semgrep.json`, індекс `4`.
- Місце: `src/main/java/org/owasp/webgoat/lessons/cryptography/EncodingAssignment.java:39`.
- Рішення: **FP**; застосовність: `not_confirmed`; кореляція: немає.
- Підстава: basicAuth формується з автентифікованого Principal і випадкового серверного SECRETS, потім зберігається в сесії уроку. Довільний параметр HTTP у роль чи виконуваний код тут не передається. Правило надмірно поширило taint від HttpServletRequest на серверне значення.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/main/java/org/owasp/webgoat/lessons/cryptography/EncodingAssignment.java:39; огляд навколишнього методу.
- Подальша дія: Закрити як FP цього правила.

## SAST-06 – out.java.lang.security.audit.crypto.use-of-md5.use-of-md5

- Джерело: `before/semgrep.json`, індекс `5`.
- Місце: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`.
- Рішення: **TP**; застосовність: `static_confirmed`; кореляція: немає.
- Підстава: MessageDigest.getInstance явно обирає MD5 для демонстрації відновлення навчального секрету. Не є доказом використання MD5 у платформному сховищі паролів.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39; огляд навколишнього методу.
- Подальша дія: Зберегти як навчальну поведінку поза обраними модулями; не називати усуненою.

## SAST-07 – out.java.spring.security.injection.tainted-url-host.tainted-url-host

- Джерело: `before/semgrep.json`, індекс `6`.
- Місце: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderJKUEndpoint.java:57`.
- Рішення: **TP**; застосовність: `static_confirmed`; кореляція: немає.
- Підстава: jku береться з ще не перевіреного JWT і передається в URL та JwkProviderBuilder до перевірки підпису. Переліку допустимих джерел ключа в методі немає.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderJKUEndpoint.java:57; огляд навколишнього методу.
- Подальша дія: Зберегти як навчальну поведінку поза обраними модулями; не називати усуненою.

## SAST-08 – out.java.spring.security.audit.spring-unvalidated-redirect.spring-unvalidated-redirect

- Джерело: `before/semgrep.json`, індекс `7`.
- Місце: `src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java:18`.
- Рішення: **TP**; застосовність: `static_confirmed`; кореляція: немає.
- Підстава: url із HTTP без валідації додається до redirect: у ModelAndView. Ціль серверного редиректу керується клієнтом.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java:18; огляд навколишнього методу.
- Подальша дія: Зберегти як навчальну поведінку поза обраними модулями; не називати усуненою.

## SAST-09 – out.java.lang.security.httpservlet-path-traversal.httpservlet-path-traversal

- Джерело: `before/semgrep.json`, індекс `8`.
- Місце: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:100`.
- Рішення: **TP**; застосовність: `manual_confirmed`; кореляція: немає.
- Підстава: id декодується й додається до шляху; перевірка сирого queryString не захищає цей потік. V-05 підтверджено читанням контрольного файла. Захисна гілка діє лише при hardened=true.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:100; огляд навколишнього методу.
- Подальша дія: Зв’язано з V-05 та регресією hardened=true.

## SAST-10 – out.java.spring.security.injection.tainted-sql-string.tainted-sql-string

- Джерело: `before/semgrep.json`, індекс `9`.
- Місце: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionChallenge.java:59`.
- Рішення: **TP**; застосовність: `static_confirmed`; кореляція: немає.
- Підстава: username із реєстрації конкатенується в SELECT. checkArguments перевіряє порожнечу й довжину, а не SQL-синтаксис; далі Statement.executeQuery.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionChallenge.java:59; огляд навколишнього методу.
- Подальша дія: Зберегти як навчальну поведінку поза обраними модулями; не називати усуненою.

## SAST-11 – out.java.lang.security.audit.formatted-sql-string.formatted-sql-string

- Джерело: `before/semgrep.json`, індекс `10`.
- Місце: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionChallenge.java:61`.
- Рішення: **TP**; застосовність: `static_confirmed`; кореляція: SAST-10.
- Підстава: executeQuery використовує checkUserQuery із username. Це друге правило на SAST-10. Параметризований INSERT нижче не захищає попередній SELECT.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionChallenge.java:61; огляд навколишнього методу.
- Подальша дія: Зберегти як навчальну поведінку поза обраними модулями; не називати усуненою.

## SAST-12 – out.java.lang.security.audit.formatted-sql-string.formatted-sql-string

- Джерело: `before/semgrep.json`, індекс `11`.
- Місце: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:56`.
- Рішення: **TP**; застосовність: `static_confirmed`; кореляція: немає.
- Підстава: action із HTTP конкатенується всередині LIKE, далі виконується Statement.executeQuery; bind-параметрів немає.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:56; огляд навколишнього методу.
- Подальша дія: Зберегти як навчальну поведінку поза обраними модулями; не називати усуненою.

## SAST-13 – out.java.lang.security.audit.formatted-sql-string.formatted-sql-string

- Джерело: `before/semgrep.json`, індекс `12`.
- Місце: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5a.java:52`.
- Рішення: **TP**; застосовність: `static_confirmed`; кореляція: немає.
- Підстава: accountName із HTTP конкатенується в last_name, після чого SQL виконується через Statement.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5a.java:52; огляд навколишнього методу.
- Подальша дія: Зберегти як навчальну поведінку поза обраними модулями; не називати усуненою.

## SAST-14 – out.java.lang.security.audit.formatted-sql-string.formatted-sql-string

- Джерело: `before/semgrep.json`, індекс `13`.
- Місце: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:69`.
- Рішення: **TP**; застосовність: `static_confirmed`; кореляція: немає.
- Підстава: login_count зв’язано через setInt, але accountName додано до userid до prepareStatement. Один плейсхолдер не захищає інший керований фрагмент SQL.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:69; огляд навколишнього методу.
- Подальша дія: Зберегти як навчальну поведінку поза обраними модулями; не називати усуненою.

## SAST-15 – out.java.lang.security.audit.formatted-sql-string.formatted-sql-string

- Джерело: `before/semgrep.json`, індекс `14`.
- Місце: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:62`.
- Рішення: **TP**; застосовність: `static_confirmed`; кореляція: немає.
- Підстава: name і auth_tan конкатенуються в SELECT employees; query передається в Statement.executeQuery.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:62; огляд навколишнього методу.
- Подальша дія: Зберегти як навчальну поведінку поза обраними модулями; не називати усуненою.

## SAST-16 – out.java.lang.security.audit.formatted-sql-string.formatted-sql-string

- Джерело: `before/semgrep.json`, індекс `15`.
- Місце: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:142`.
- Рішення: **TP**; застосовність: `static_confirmed`; кореляція: немає.
- Підстава: action у методі log додається до INSERT access_log і передається executeUpdate. Це інший sink, ніж SELECT у SAST-15.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:142; огляд навколишнього методу.
- Подальша дія: Зберегти як навчальну поведінку поза обраними модулями; не називати усуненою.

## SAST-17 – out.java.lang.security.audit.formatted-sql-string.formatted-sql-string

- Джерело: `before/semgrep.json`, індекс `16`.
- Місце: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:65`.
- Рішення: **TP**; застосовність: `static_confirmed`; кореляція: немає.
- Підстава: queryInjection із HTTP без параметризації передається Statement.execute. Перевірки зарплат виконуються вже після SQL.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:65; огляд навколишнього методу.
- Подальша дія: Зберегти як навчальну поведінку поза обраними модулями; не називати усуненою.

## SAST-18 – out.java.spring.security.injection.tainted-sql-string.tainted-sql-string

- Джерело: `before/semgrep.json`, індекс `17`.
- Місце: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/mitigation/Servers.java:51`.
- Рішення: **TP**; застосовність: `static_confirmed`; кореляція: немає.
- Підстава: column із HTTP конкатенується в ORDER BY перед prepareStatement. Переліку допустимих ідентифікаторів у цьому методі немає.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/main/java/org/owasp/webgoat/lessons/sqlinjection/mitigation/Servers.java:51; огляд навколишнього методу.
- Подальша дія: Зберегти як навчальну поведінку поза обраними модулями; не називати усуненою.

## SAST-19 – out.java.spring.security.injection.tainted-file-path.tainted-file-path

- Джерело: `before/semgrep.json`, індекс `18`.
- Місце: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:95`.
- Рішення: **TP**; застосовність: `static_confirmed`; кореляція: немає.
- Підстава: Збіг стоїть на new File у log.debug, але той самий originalFilename вище використано в resolve, deleteIfExists і Files.copy без перевірки меж каталогу. Сам журнал не пише файл; ризиковий файловий sink підтверджується сусіднім кодом.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/main/java/org/owasp/webgoat/webwolf/FileServer.java:95; огляд навколишнього методу.
- Подальша дія: Зберегти як навчальну поведінку поза обраними модулями; не називати усуненою.

## SEC-01 – jwt

- Джерело: `before/gitleaks.json`, індекс `0`.
- Місце: `src/it/java/org/owasp/webgoat/playwright/webwolf/JwtUITest.java:31`.
- Рішення: **TP_fixture**; застосовність: `training_value`; кореляція: немає.
- Підстава: Константа JWT у JwtUITest – вхід браузерного тесту WebWolf, а не секрет стороннього сервісу.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/it/java/org/owasp/webgoat/playwright/webwolf/JwtUITest.java:29–33.
- Подальша дія: Зберегти як навчальне значення; приховувати в доказах, не оголошувати продакшн-витоком без окремого підтвердження.

## SEC-02 – generic-api-key

- Джерело: `before/gitleaks.json`, індекс `1`.
- Місце: `src/main/java/org/owasp/webgoat/lessons/challenges/challenge7/Assignment7.java:36`.
- Рішення: **TP_fixture**; застосовність: `training_value`; кореляція: немає.
- Підстава: ADMIN_PASSWORD_LINK – навмисно вбудована константа challenge7; використовується завданням уроку.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/main/java/org/owasp/webgoat/lessons/challenges/challenge7/Assignment7.java:34–38.
- Подальша дія: Зберегти як навчальне значення; приховувати в доказах, не оголошувати продакшн-витоком без окремого підтвердження.

## SEC-03 – private-key

- Джерело: `before/gitleaks.json`, індекс `2`.
- Місце: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:49`.
- Рішення: **FP**; застосовність: `not_stored_secret`; кореляція: немає.
- Підстава: getPrivateKeyInPEM записує лише PEM-заголовок і додає байти з аргументу keyPair під час виконання. Статичного приватного ключа між BEGIN та END у коді немає.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:47–58.
- Подальша дія: Закрити як FP правила private-key.

## SEC-04 – private-key

- Джерело: `before/gitleaks.json`, індекс `3`.
- Місце: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:137`.
- Рішення: **FP**; застосовність: `not_stored_secret`; кореляція: немає.
- Підстава: getPrivateKeyFromPEM видаляє текстові BEGIN/END і переноси з аргументу. Це літерали PEM-парсера, а не збережений приватний ключ.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:135–140.
- Подальша дія: Закрити як FP правила private-key.

## SEC-05 – generic-api-key

- Джерело: `before/gitleaks.json`, індекс `4`.
- Місце: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45`.
- Рішення: **TP_fixture**; застосовність: `training_value`; кореляція: немає.
- Підстава: PASSWORD – константа входу навчального JWTRefreshEndpoint; зовнішня служба не встановлена.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:43–47.
- Подальша дія: Зберегти як навчальне значення; приховувати в доказах, не оголошувати продакшн-витоком без окремого підтвердження.

## SEC-06 – generic-api-key

- Джерело: `before/gitleaks.json`, індекс `5`.
- Місце: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:46`.
- Рішення: **TP_fixture**; застосовність: `training_value`; кореляція: немає.
- Підстава: JWT_PASSWORD – вбудоване значення підпису/перевірки токенів уроку JWTRefreshEndpoint.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:44–48.
- Подальша дія: Зберегти як навчальне значення; приховувати в доказах, не оголошувати продакшн-витоком без окремого підтвердження.

## SEC-07 – generic-api-key

- Джерело: `before/gitleaks.json`, індекс `6`.
- Місце: `src/main/java/org/owasp/webgoat/lessons/securitymisconfiguration/ActuatorExposureTask.java:28`.
- Рішення: **TP_fixture**; застосовність: `training_value`; кореляція: немає.
- Підстава: LEAKED_API_KEY у ActuatorExposureTask імітує витік в уроці конфігурації; підтверджено оголошенням і маршрутом завдання.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/main/java/org/owasp/webgoat/lessons/securitymisconfiguration/ActuatorExposureTask.java:26–30.
- Подальша дія: Зберегти як навчальне значення; приховувати в доказах, не оголошувати продакшн-витоком без окремого підтвердження.

## SEC-08 – jwt

- Джерело: `before/gitleaks.json`, індекс `7`.
- Місце: `src/main/resources/lessons/jwt/documentation/JWT_libraries_assignment.adoc:7`.
- Рішення: **TP_fixture**; застосовність: `training_value`; кореляція: немає.
- Підстава: Токен знаходиться в source-блоці JWT_libraries_assignment.adoc і є прикладом завдання.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/main/resources/lessons/jwt/documentation/JWT_libraries_assignment.adoc:5–9.
- Подальша дія: Зберегти як навчальне значення; приховувати в доказах, не оголошувати продакшн-витоком без окремого підтвердження.

## SEC-09 – jwt

- Джерело: `before/gitleaks.json`, індекс `8`.
- Місце: `src/main/resources/lessons/jwt/documentation/JWT_libraries.adoc:28`.
- Рішення: **TP_fixture**; застосовність: `training_value`; кореляція: немає.
- Підстава: JWT_libraries.adoc:28 – перший приклад Jwts.parser у документації; не конфігурація застосунку.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/main/resources/lessons/jwt/documentation/JWT_libraries.adoc:26–30.
- Подальша дія: Зберегти як навчальне значення; приховувати в доказах, не оголошувати продакшн-витоком без окремого підтвердження.

## SEC-10 – jwt

- Джерело: `before/gitleaks.json`, індекс `9`.
- Місце: `src/main/resources/lessons/jwt/documentation/JWT_libraries.adoc:40`.
- Рішення: **TP_fixture**; застосовність: `training_value`; кореляція: немає.
- Підстава: JWT_libraries.adoc:40 – окремий приклад токена в документації; контекст source-блока перевірено.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/main/resources/lessons/jwt/documentation/JWT_libraries.adoc:38–42.
- Подальша дія: Зберегти як навчальне значення; приховувати в доказах, не оголошувати продакшн-витоком без окремого підтвердження.

## SEC-11 – jwt

- Джерело: `before/gitleaks.json`, індекс `10`.
- Місце: `src/main/resources/lessons/jwt/documentation/JWT_libraries.adoc:56`.
- Рішення: **TP_fixture**; застосовність: `training_value`; кореляція: немає.
- Підстава: JWT_libraries.adoc:56 – третій приклад токена в тексті уроку; обліковується окремо.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/main/resources/lessons/jwt/documentation/JWT_libraries.adoc:54–58.
- Подальша дія: Зберегти як навчальне значення; приховувати в доказах, не оголошувати продакшн-витоком без окремого підтвердження.

## SEC-12 – jwt

- Джерело: `before/gitleaks.json`, індекс `11`.
- Місце: `src/main/resources/lessons/jwt/documentation/JWT_signing_solution.adoc:35`.
- Рішення: **TP_fixture**; застосовність: `training_value`; кореляція: немає.
- Підстава: JWT_signing_solution.adoc – приклад локальної відповіді WebGoat з access_token у розв’язанні вправи.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/main/resources/lessons/jwt/documentation/JWT_signing_solution.adoc:33–37.
- Подальша дія: Зберегти як навчальне значення; приховувати в доказах, не оголошувати продакшн-витоком без окремого підтвердження.

## SEC-13 – generic-api-key

- Джерело: `before/gitleaks.json`, індекс `12`.
- Місце: `src/main/resources/lessons/jwt/documentation/JWT_refresh.adoc:32`.
- Рішення: **TP_fixture**; застосовність: `training_value`; кореляція: немає.
- Підстава: JWT_refresh.adoc:32 – літеральне поле password у JSON-прикладі навчального запиту.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/main/resources/lessons/jwt/documentation/JWT_refresh.adoc:30–34.
- Подальша дія: Зберегти як навчальне значення; приховувати в доказах, не оголошувати продакшн-витоком без окремого підтвердження.

## SEC-14 – jwt

- Джерело: `before/gitleaks.json`, індекс `13`.
- Місце: `src/main/resources/lessons/jwt/images/logs.txt:2`.
- Рішення: **TP_fixture**; застосовність: `training_value`; кореляція: немає.
- Підстава: Ресурс jwt/images/logs.txt – демонстраційний журнал, що постачається з уроком. Чинність токена в зовнішніх системах не перевірялася.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/main/resources/lessons/jwt/images/logs.txt:1–4.
- Подальша дія: Зберегти як навчальне значення; приховувати в доказах, не оголошувати продакшн-витоком без окремого підтвердження.

## SEC-15 – generic-api-key

- Джерело: `before/gitleaks.json`, індекс `14`.
- Місце: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`.
- Рішення: **TP_fixture**; застосовність: `training_value`; кореляція: немає.
- Підстава: jwt-refresh.js містить пароль у JSON до локального JWT/refresh/login; це вбудовані дані вправи.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/main/resources/lessons/jwt/js/jwt-refresh.js:8–12.
- Подальша дія: Зберегти як навчальне значення; приховувати в доказах, не оголошувати продакшн-витоком без окремого підтвердження.

## SEC-16 – generic-api-key

- Джерело: `before/gitleaks.json`, індекс `15`.
- Місце: `src/test/java/org/owasp/webgoat/lessons/commandinjection/CommandInjectionTask4Test.java:73`.
- Рішення: **TP_fixture**; застосовність: `training_value`; кореляція: немає.
- Підстава: apiKey оголошено всередині CommandInjectionTask4Test і перевіряється assertThat(extractApiKey(...)); синтетичний тестовий рядок.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/test/java/org/owasp/webgoat/lessons/commandinjection/CommandInjectionTask4Test.java:71–75.
- Подальша дія: Зберегти як навчальне значення; приховувати в доказах, не оголошувати продакшн-витоком без окремого підтвердження.

## SEC-17 – jwt

- Джерело: `before/gitleaks.json`, індекс `16`.
- Місце: `src/test/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpointTest.java:55`.
- Рішення: **TP_fixture**; застосовність: `training_value`; кореляція: немає.
- Підстава: accessTokenTom у JWTRefreshEndpointTest:55 – фікстура локальної MockMvc-перевірки оновлення JWT.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/test/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpointTest.java:53–57.
- Подальша дія: Зберегти як навчальне значення; приховувати в доказах, не оголошувати продакшн-витоком без окремого підтвердження.

## SEC-18 – jwt

- Джерело: `before/gitleaks.json`, індекс `17`.
- Місце: `src/test/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpointTest.java:101`.
- Рішення: **TP_fixture**; застосовність: `training_value`; кореляція: немає.
- Підстава: checkoutWithTomsTokenFromAccessLogShouldFail перевіряє відмову для демонстраційного токена із журналу.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/test/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpointTest.java:99–103.
- Подальша дія: Зберегти як навчальне значення; приховувати в доказах, не оголошувати продакшн-витоком без окремого підтвердження.

## SEC-19 – jwt

- Джерело: `before/gitleaks.json`, індекс `18`.
- Місце: `src/test/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpointTest.java:113`.
- Рішення: **TP_fixture**; застосовність: `training_value`; кореляція: немає.
- Підстава: checkoutWitRandomTokenShouldFail – негативний тест із синтетичним JWT.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/test/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpointTest.java:111–115.
- Подальша дія: Зберегти як навчальне значення; приховувати в доказах, не оголошувати продакшн-витоком без окремого підтвердження.

## SEC-20 – generic-api-key

- Джерело: `before/gitleaks.json`, індекс `19`.
- Місце: `src/test/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpointTest.java:68`.
- Рішення: **TP_fixture**; застосовність: `training_value`; кореляція: немає.
- Підстава: JWTHeaderKIDEndpointTest:68 – літеральний параметр локального MockMvc-запиту до навчального endpoint.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/test/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpointTest.java:66–70.
- Подальша дія: Зберегти як навчальне значення; приховувати в доказах, не оголошувати продакшн-витоком без окремого підтвердження.

## SEC-21 – jwt

- Джерело: `before/gitleaks.json`, індекс `20`.
- Місце: `src/test/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpointTest.java:26`.
- Рішення: **TP_fixture**; застосовність: `training_value`; кореляція: немає.
- Підстава: TOKEN_JERRY оголошено як фікстуру JWTHeaderKIDEndpointTest.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/test/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpointTest.java:24–28.
- Подальша дія: Зберегти як навчальне значення; приховувати в доказах, не оголошувати продакшн-витоком без окремого підтвердження.

## SEC-22 – jwt

- Джерело: `before/gitleaks.json`, індекс `21`.
- Місце: `src/test/java/org/owasp/webgoat/webwolf/jwt/JWTTokenTest.java:40`.
- Рішення: **TP_fixture**; застосовність: `training_value`; кореляція: немає.
- Підстава: JWTTokenTest:40 порівнює getEncoded з еталонним рядком серіалізації токена.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/test/java/org/owasp/webgoat/webwolf/jwt/JWTTokenTest.java:38–42.
- Подальша дія: Зберегти як навчальне значення; приховувати в доказах, не оголошувати продакшн-витоком без окремого підтвердження.

## SEC-23 – jwt

- Джерело: `before/gitleaks.json`, індекс `22`.
- Місце: `src/test/java/org/owasp/webgoat/webwolf/jwt/JWTTokenTest.java:54`.
- Рішення: **TP_fixture**; застосовність: `training_value`; кореляція: немає.
- Підстава: JWTTokenTest:54 передає константу в JWTToken.decode як вхід окремого тесту.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/test/java/org/owasp/webgoat/webwolf/jwt/JWTTokenTest.java:52–56.
- Подальша дія: Зберегти як навчальне значення; приховувати в доказах, не оголошувати продакшн-витоком без окремого підтвердження.

## SEC-24 – jwt

- Джерело: `before/gitleaks.json`, індекс `23`.
- Місце: `src/test/java/org/owasp/webgoat/webwolf/jwt/JWTTokenTest.java:65`.
- Рішення: **TP_fixture**; застосовність: `training_value`; кореляція: немає.
- Підстава: JWTTokenTest:65 – інша константа JWTToken.decode для окремої перевірки розбору.
- Доказ: 7e198f39189f33e1912f7cbb60e24e42635ca06a:src/test/java/org/owasp/webgoat/webwolf/jwt/JWTTokenTest.java:63–67.
- Подальша дія: Зберегти як навчальне значення; приховувати в доказах, не оголошувати продакшн-витоком без окремого підтвердження.

## SCA-01 – CVE-2026-89407

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/0`.
- Місце: `com.fasterxml.jackson.core:jackson-core@2.21.5`.
- Рішення: **TP_version**; застосовність: `selected_path_not_found`; кореляція: немає.
- Підстава: Потрібне перетворення керованого рядка через `NumberInput.looksLikeValidNumber`. MVC приймає JSON, але досяжність саме цього методу через обрані контролери лишається невстановленою. FasterXML
- Доказ: before/trivy-sca.json; triage-evidence/runtime-class-index.json; вихідні моделі IDOR/Missing Function AC та конфігурація Spring Security.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://github.com/FasterXML/jackson-core/issues/1649

## SCA-02 – CVE-2026-89425

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/1`.
- Місце: `com.fasterxml.jackson.core:jackson-core@2.21.5`.
- Рішення: **TP_version**; застосовність: `selected_path_not_found`; кореляція: немає.
- Підстава: Уразливий окремий парсер на основі `DataInput`. У вихідному коді WebGoat виклику цього варіанта не виявлено. Транзитивні виклики окремо не трасувалися. FasterXML
- Доказ: before/trivy-sca.json; triage-evidence/runtime-class-index.json; вихідні моделі IDOR/Missing Function AC та конфігурація Spring Security.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://github.com/FasterXML/jackson-core/pull/1698

## SCA-03 – CVE-2026-68497

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/2`.
- Місце: `com.fasterxml.jackson.core:jackson-databind@2.21.5`.
- Рішення: **TP_version**; застосовність: `selected_path_not_found`; кореляція: немає.
- Підстава: Описане виправлення стосується десеріалізації `XMLGregorianCalendar` і `javax.xml.datatype.Duration`. Параметри JSON у розглянутих контролерах IDOR і Missing Function AC не містять цих типів. FasterXML
- Доказ: before/trivy-sca.json; triage-evidence/runtime-class-index.json; вихідні моделі IDOR/Missing Function AC та конфігурація Spring Security.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://github.com/FasterXML/jackson-databind/pull/6127

## SCA-04 – CVE-2026-91776

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/3`.
- Місце: `com.fasterxml.jackson.core:jackson-databind@2.21.5`.
- Рішення: **TP_version**; застосовність: `selected_path_not_found`; кореляція: немає.
- Підстава: Потрібна поліморфна десеріалізація з типовою реалізацією для невідомих ідентифікаторів типів. У розглянутих моделях запиту такої конфігурації не виявлено. FasterXML
- Доказ: before/trivy-sca.json; triage-evidence/runtime-class-index.json; вихідні моделі IDOR/Missing Function AC та конфігурація Spring Security.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://github.com/FasterXML/jackson-databind/security/advisories/GHSA-wv8q-qhhj-9h54

## SCA-05 – CVE-2026-91777

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/4`.
- Місце: `com.fasterxml.jackson.core:jackson-databind@2.21.5`.
- Рішення: **TP_version**; застосовність: `selected_path_not_found`; кореляція: немає.
- Підстава: Потрібна десеріалізація колекції або мапи з посиланнями на ідентичність об’єктів, налаштованими через `@JsonIdentityInfo`. У розглянутих моделях запиту такої конфігурації не виявлено. FasterXML
- Доказ: before/trivy-sca.json; triage-evidence/runtime-class-index.json; вихідні моделі IDOR/Missing Function AC та конфігурація Spring Security.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://github.com/FasterXML/jackson-databind/security/advisories/GHSA-cxp5-3px4-pw24

## SCA-06 – CVE-2026-19032

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/5`.
- Місце: `com.fasterxml.jackson.core:jackson-databind@2.21.5`.
- Рішення: **TP_version**; застосовність: `selected_path_not_found`; кореляція: немає.
- Підстава: Потрібна десеріалізація в `java.nio.file.Path`. У розглянутих JSON-моделях такого типу немає. Обробник файлового уроку формує шлях самостійно, окремо від Jackson. FasterXML
- Доказ: before/trivy-sca.json; triage-evidence/runtime-class-index.json; вихідні моделі IDOR/Missing Function AC та конфігурація Spring Security.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://github.com/FasterXML/jackson-databind/pull/6129

## SCA-07 – CVE-2026-83557

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/6`.
- Місце: `com.fasterxml.jackson.core:jackson-databind@2.21.5`.
- Рішення: **TP_version**; застосовність: `selected_path_not_found`; кореляція: немає.
- Підстава: Передумова — поліморфна десеріалізація із зазначеним у бюлетені валідатором і базовим типом `Comparable`. У розглянутих моделях запиту відповідного налаштування не виявлено. Опис Trivy про файловий обхід не відтворює формулювання розробника. FasterXML
- Доказ: before/trivy-sca.json; triage-evidence/runtime-class-index.json; вихідні моделі IDOR/Missing Function AC та конфігурація Spring Security.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://github.com/FasterXML/jackson-databind/security/advisories/GHSA-gx83-3vf8-gh7j

## SCA-08 – CVE-2013-7285

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/7`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `runtime_validation_pending`; кореляція: немає.
- Підстава: Вхідний XML доходить до fromXML без allowlist; урок прямо посилається на CVE. Конкретний ланцюг виконання на Java 25 не перевірено.
- Доказ: triage-evidence/CVE-2013-7285.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2013-7285.html

## SCA-09 – CVE-2016-3674

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/8`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `documented_precondition_absent`; кореляція: немає.
- Підстава: Бюлетень виключає типовий Xpp3/kXML-парсер. Конструктор встановленого XStream обирає XppDriver; інший XML-driver у навчальному виклику не задається.
- Доказ: triage-evidence/CVE-2016-3674.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2016-3674.html

## SCA-10 – CVE-2017-7957

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/9`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `runtime_validation_pending`; кореляція: немає.
- Підстава: Потрібне unmarshalling значення void; fromXML доступний, але вплив обробки винятку контролером на відмову в обслуговуванні не перевірено.
- Доказ: triage-evidence/CVE-2017-7957.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2017-7957.html

## SCA-11 – CVE-2020-26217

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/10`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `runtime_validation_pending`; кореляція: немає.
- Підстава: Небезпечна десеріалізація досяжна, allowlist немає. Сумісність конкретного ланцюга з Java 25 і модульними обмеженнями не перевірена.
- Доказ: triage-evidence/CVE-2020-26217.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2020-26217.html

## SCA-12 – CVE-2021-21341

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/11`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `runtime_validation_pending`; кореляція: немає.
- Підстава: Сценарій нескінченного циклу з ByteArrayInputStream-підкласом: базовий тип присутній, але повний граф і вплив не перевірено.
- Доказ: triage-evidence/CVE-2021-21341.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2021-21341.html

## SCA-13 – CVE-2021-29505

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/12`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `runtime_validation_pending`; кореляція: немає.
- Підстава: Небезпечний fromXML доступний; конкретний ланцюг виконання команд не запускався, сумісність із runtime не встановлена.
- Доказ: triage-evidence/CVE-2021-29505.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2021-29505.html

## SCA-14 – CVE-2021-39139

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/13`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `documented_precondition_absent`; кореляція: немає.
- Підстава: Передумова бюлетеня: старий JDK до 1.7u21 або зовнішній Xalan. Java 25.0.5 і відсутність org/apache/xalan/ не відповідають цьому сценарію.
- Доказ: triage-evidence/CVE-2021-39139.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2021-39139.html

## SCA-15 – CVE-2021-39141

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/14`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `documented_precondition_absent`; кореляція: немає.
- Підстава: Документований ланцюг використовує внутрішні JAX-WS-класи com.sun.xml.internal.ws.client.sei; відповідний пакет відсутній.
- Доказ: triage-evidence/CVE-2021-39141.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2021-39141.html

## SCA-16 – CVE-2021-39144

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/15`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `documented_precondition_absent`; кореляція: немає.
- Підстава: Документований ланцюг потребує sun.tracing; пакет відсутній у runtime і бібліотеках.
- Доказ: triage-evidence/CVE-2021-39144.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2021-39144.html

## SCA-17 – CVE-2021-39145

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/16`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `runtime_validation_pending`; кореляція: немає.
- Підстава: LdapBindingEnumeration присутній; це лише одна передумова. Повний граф і його ефект не перевірено.
- Доказ: triage-evidence/CVE-2021-39145.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2021-39145.html

## SCA-18 – CVE-2021-39146

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/17`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `runtime_validation_pending`; кореляція: немає.
- Підстава: UIDefaults$ProxyLazyValue присутній; рефлексія та решта графа не перевірені.
- Доказ: triage-evidence/CVE-2021-39146.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2021-39146.html

## SCA-19 – CVE-2021-39147

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/18`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `runtime_validation_pending`; кореляція: немає.
- Підстава: LdapSearchEnumeration присутній; повний ланцюг і його ефект не перевірено.
- Доказ: triage-evidence/CVE-2021-39147.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2021-39147.html

## SCA-20 – CVE-2021-39148

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/19`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `runtime_validation_pending`; кореляція: немає.
- Підстава: ContextEnumerator присутній; сама наявність типу не підтверджує працездатність повного ланцюга.
- Доказ: triage-evidence/CVE-2021-39148.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2021-39148.html

## SCA-21 – CVE-2021-39149

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/20`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `documented_precondition_absent`; кореляція: немає.
- Підстава: Документований ланцюг потребує CORBA; com/sun/corba/ відсутній у runtime і бібліотеках.
- Доказ: triage-evidence/CVE-2021-39149.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2021-39149.html

## SCA-22 – CVE-2021-39150

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/21`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `documented_precondition_absent`; кореляція: немає.
- Підстава: Бюлетень описує Java 8–14 і внутрішні JAX-WS-класи. Контейнер має Java 25.0.5; пакет JAX-WS відсутній.
- Доказ: triage-evidence/CVE-2021-39150.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2021-39150.html

## SCA-23 – CVE-2021-39151

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/22`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `runtime_validation_pending`; кореляція: немає.
- Підстава: LdapBindingEnumeration присутній. Цей запис обліковується окремо від CVE-2021-39145; повний ланцюг не перевірено.
- Доказ: triage-evidence/CVE-2021-39151.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2021-39151.html

## SCA-24 – CVE-2021-39152

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/23`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `documented_precondition_absent`; кореляція: немає.
- Підстава: Бюлетень описує Java 8–14 із Nashorn. Контейнер має Java 25.0.5; jdk/nashorn/ відсутній.
- Доказ: triage-evidence/CVE-2021-39152.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2021-39152.html

## SCA-25 – CVE-2021-39153

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/24`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `documented_precondition_absent`; кореляція: немає.
- Підстава: Потрібна Java 8–14 або JavaFX. Контейнер має Java 25.0.5; javafx/ відсутній.
- Доказ: triage-evidence/CVE-2021-39153.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2021-39153.html

## SCA-26 – CVE-2021-39154

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/25`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `runtime_validation_pending`; кореляція: немає.
- Підстава: UIDefaults$ProxyLazyValue присутній. Цей запис окремий від CVE-2021-39146; повний граф і доступ рефлексії не перевірено.
- Доказ: triage-evidence/CVE-2021-39154.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2021-39154.html

## SCA-27 – CVE-2021-43859

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/26`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `runtime_validation_pending`; кореляція: немає.
- Підстава: Рекурсивні hashCode колекцій використовують стандартні типи; allowlist немає. Відтворення ресурсного виснаження не проводилося.
- Доказ: triage-evidence/CVE-2021-43859.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2021-43859.html

## SCA-28 – CVE-2022-40151

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/27`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `runtime_validation_pending`; кореляція: немає.
- Підстава: Глибоко вкладений граф може спричинити переповнення стека. Прикладного обмеження глибини немає; catch Exception не охоплює всі Error. Навантажувальний тест не запускався.
- Доказ: triage-evidence/CVE-2022-40151.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2022-40151.html

## SCA-29 – CVE-2022-41966

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/28`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `runtime_validation_pending`; кореляція: немає.
- Підстава: Рекурсивний граф HashSet залежить від конкретного вводу. Стандартні типи присутні; тест виснаження стека не запускався.
- Доказ: triage-evidence/CVE-2022-41966.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2022-41966.html

## SCA-30 – CVE-2024-47072

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/29`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `documented_precondition_absent`; кореляція: немає.
- Підстава: Потрібний BinaryStreamDriver. Байткод конструктора new XStream() встановленої версії обирає XppDriver. Наявність класу BinaryStreamDriver у JAR не означає його використання.
- Доказ: triage-evidence/CVE-2024-47072.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2024-47072.html

## SCA-31 – CVE-2020-26258

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/30`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `documented_precondition_absent`; кореляція: немає.
- Підстава: Документований сценарій потребує Java до 15; контейнер використовує Java 25.0.5.
- Доказ: triage-evidence/CVE-2020-26258.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2020-26258.html

## SCA-32 – CVE-2020-26259

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/31`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `documented_precondition_absent`; кореляція: немає.
- Підстава: Потрібні класи JAX-WS. Префікси com/sun/xml/internal/ws/ та com/sun/xml/ws/ відсутні у модульному runtime і вкладених бібліотеках JAR.
- Доказ: triage-evidence/CVE-2020-26259.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2020-26259.html

## SCA-33 – CVE-2021-21342

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/32`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `runtime_validation_pending`; кореляція: немає.
- Підстава: Окремий SSRF-ланцюг десеріалізації. fromXML доступний; мережевий виклик і повний граф не перевірені. Ізоляція мережі не виключає звернень до loopback.
- Доказ: triage-evidence/CVE-2021-21342.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2021-21342.html

## SCA-34 – CVE-2021-21343

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/33`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `runtime_validation_pending`; кореляція: немає.
- Підстава: Сценарій видалення файла залежить від повного графа і прав процесу. Деструктивна перевірка не проводилася.
- Доказ: triage-evidence/CVE-2021-21343.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2021-21343.html

## SCA-35 – CVE-2021-21344

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/34`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `runtime_validation_pending`; кореляція: немає.
- Підстава: javax.sql.rowset.BaseRowSet присутній, але доступність рефлексії й решти ланцюга не встановлено.
- Доказ: triage-evidence/CVE-2021-21344.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2021-21344.html

## SCA-36 – CVE-2021-21345

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/35`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `documented_precondition_absent`; кореляція: немає.
- Підстава: Документований ланцюг потребує CORBA ServerTableEntry; com/sun/corba/ відсутній у runtime і бібліотеках.
- Доказ: triage-evidence/CVE-2021-21345.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2021-21345.html

## SCA-37 – CVE-2021-21346

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/36`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `documented_precondition_absent`; кореляція: немає.
- Підстава: Потрібний sun.swing.SwingLazyValue відсутній у runtime і бібліотеках.
- Доказ: triage-evidence/CVE-2021-21346.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2021-21346.html

## SCA-38 – CVE-2021-21347

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/37`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `runtime_validation_pending`; кореляція: немає.
- Підстава: JavacProcessingEnvironment$NameProcessIterator присутній, але модульний доступ і повний граф не перевірено.
- Доказ: triage-evidence/CVE-2021-21347.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2021-21347.html

## SCA-39 – CVE-2021-21348

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/38`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `runtime_validation_pending`; кореляція: немає.
- Підстава: ReDoS залежить від конкретного десеріалізованого графа. Часове навантаження та наслідки не вимірювалися.
- Доказ: triage-evidence/CVE-2021-21348.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2021-21348.html

## SCA-40 – CVE-2021-21349

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/39`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `runtime_validation_pending`; кореляція: немає.
- Підстава: Окремий від CVE-2021-21342 SSRF-ланцюг. Наявність fromXML не доводить спрацьовування цього графа; динамічної перевірки немає.
- Доказ: triage-evidence/CVE-2021-21349.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2021-21349.html

## SCA-41 – CVE-2021-21350

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/40`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `documented_precondition_absent`; кореляція: немає.
- Підстава: Потрібний com.sun.org.apache.bcel.internal.util.ClassLoader відсутній. Наявність інших завантажувачів класів не підтверджує цей ланцюг.
- Доказ: triage-evidence/CVE-2021-21350.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2021-21350.html

## SCA-42 – CVE-2021-21351

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/41`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `runtime_validation_pending`; кореляція: немає.
- Підстава: Окремий ланцюг завантаження віддалених класів. Повний граф, мережевий доступ і модульні обмеження не перевірено.
- Доказ: triage-evidence/CVE-2021-21351.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2021-21351.html

## SCA-43 – CVE-2021-39140

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/42`.
- Місце: `com.thoughtworks.xstream:xstream@1.4.5`.
- Рішення: **TP_version**; застосовність: `runtime_validation_pending`; кореляція: немає.
- Підстава: AnnotationInvocationHandler присутній; циклічний граф і доступність рефлексії на Java 25 не перевірено.
- Доказ: triage-evidence/CVE-2021-39140.json; triage-evidence/runtime-class-index.json; triage-evidence/class-presence.txt; triage-evidence/xstream-constructor.javap.txt; VulnerableComponentsLesson.java:31–50.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://x-stream.github.io/CVE-2021-39140.html

## SCA-44 – CVE-2025-48924

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/43`.
- Місце: `org.apache.commons:commons-lang3@3.14.0`.
- Рішення: **TP_version**; застосовність: `runtime_validation_pending`; кореляція: немає.
- Підстава: Версія входить у вразливий діапазон. Для прояву потрібен керований рядок, який досягає `ClassUtils.getClass`. Прямого виклику `ClassUtils` у `src/main/java` не виявлено. Транзитивна досяжність лишається невстановленою. Запис CVE
- Доказ: before/trivy-sca.json; triage-evidence/runtime-class-index.json; вихідні моделі IDOR/Missing Function AC та конфігурація Spring Security.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://nvd.nist.gov/vuln/detail/CVE-2025-48924

## SCA-45 – CVE-2026-65182

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/44`.
- Місце: `org.apache.tomcat.embed:tomcat-embed-core@11.0.24`.
- Рішення: **TP_version**; застосовність: `documented_precondition_absent`; кореляція: немає.
- Підстава: Потрібні декларативні обмеження Tomcat для вкладених шляхів із певним порядком. У WebGoat платформа застосовує правила маршрутів через `SecurityFilterChain`. Такої конфігурації Tomcat у коді стенда не виявлено. Apache Tomcat
- Доказ: before/trivy-sca.json; triage-evidence/runtime-class-index.json; вихідні моделі IDOR/Missing Function AC та конфігурація Spring Security.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://tomcat.apache.org/security-11

## SCA-46 – CVE-2026-65637

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/45`.
- Місце: `org.apache.tomcat.embed:tomcat-embed-core@11.0.24`.
- Рішення: **TP_version**; застосовність: `documented_precondition_absent`; кореляція: немає.
- Підстава: Передумова — HTTP/2 поверх TLS зі строгою перевіркою SNI. Стенд запускає WebGoat через HTTP, TLS вимкнено за замовчуванням і Compose його не вмикає. У поточній конфігурації передумова відсутня. Apache Tomcat
- Доказ: before/trivy-sca.json; triage-evidence/runtime-class-index.json; вихідні моделі IDOR/Missing Function AC та конфігурація Spring Security.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://tomcat.apache.org/security-11

## SCA-47 – CVE-2026-65905

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/46`.
- Місце: `org.apache.tomcat.embed:tomcat-embed-core@11.0.24`.
- Рішення: **TP_version**; застосовність: `documented_precondition_absent`; кореляція: немає.
- Підстава: Потрібна контейнерна DIGEST-автентифікація. WebGoat використовує Spring Security form login, конфігурації DIGEST у застосунку не виявлено. Apache Tomcat
- Доказ: before/trivy-sca.json; triage-evidence/runtime-class-index.json; вихідні моделі IDOR/Missing Function AC та конфігурація Spring Security.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://tomcat.apache.org/security-11

## SCA-48 – CVE-2026-68525

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/47`.
- Місце: `org.apache.tomcat.embed:tomcat-embed-core@11.0.24`.
- Рішення: **TP_version**; застосовність: `documented_precondition_absent`; кореляція: немає.
- Підстава: Потрібна контейнерна FORM-автентифікація Tomcat із декларативними обмеженнями за HTTP-методами. Вхід через форму WebGoat обробляє Spring Security. Відповідної конфігурації Tomcat у стенді не виявлено. Apache Tomcat
- Доказ: before/trivy-sca.json; triage-evidence/runtime-class-index.json; вихідні моделі IDOR/Missing Function AC та конфігурація Spring Security.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://tomcat.apache.org/security-11

## SCA-49 – CVE-2026-89407

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/48`.
- Місце: `tools.jackson.core:jackson-core@3.1.5`.
- Рішення: **TP_version**; застосовність: `selected_path_not_found`; кореляція: немає.
- Підстава: Потрібне перетворення керованого рядка через `NumberInput.looksLikeValidNumber`. MVC приймає JSON, але досяжність саме цього методу через обрані контролери лишається невстановленою. FasterXML
- Доказ: before/trivy-sca.json; triage-evidence/runtime-class-index.json; вихідні моделі IDOR/Missing Function AC та конфігурація Spring Security.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://github.com/FasterXML/jackson-core/issues/1649

## SCA-50 – CVE-2026-89425

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/49`.
- Місце: `tools.jackson.core:jackson-core@3.1.5`.
- Рішення: **TP_version**; застосовність: `selected_path_not_found`; кореляція: немає.
- Підстава: Уразливий окремий парсер на основі `DataInput`. У вихідному коді WebGoat виклику цього варіанта не виявлено. Транзитивні виклики окремо не трасувалися. FasterXML
- Доказ: before/trivy-sca.json; triage-evidence/runtime-class-index.json; вихідні моделі IDOR/Missing Function AC та конфігурація Spring Security.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://github.com/FasterXML/jackson-core/pull/1698

## SCA-51 – CVE-2026-68497

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/50`.
- Місце: `tools.jackson.core:jackson-databind@3.1.5`.
- Рішення: **TP_version**; застосовність: `selected_path_not_found`; кореляція: немає.
- Підстава: Описане виправлення стосується десеріалізації `XMLGregorianCalendar` і `javax.xml.datatype.Duration`. Параметри JSON у розглянутих контролерах IDOR і Missing Function AC не містять цих типів. FasterXML
- Доказ: before/trivy-sca.json; triage-evidence/runtime-class-index.json; вихідні моделі IDOR/Missing Function AC та конфігурація Spring Security.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://github.com/FasterXML/jackson-databind/pull/6127

## SCA-52 – CVE-2026-91776

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/51`.
- Місце: `tools.jackson.core:jackson-databind@3.1.5`.
- Рішення: **TP_version**; застосовність: `selected_path_not_found`; кореляція: немає.
- Підстава: Потрібна поліморфна десеріалізація з типовою реалізацією для невідомих ідентифікаторів типів. У розглянутих моделях запиту такої конфігурації не виявлено. FasterXML
- Доказ: before/trivy-sca.json; triage-evidence/runtime-class-index.json; вихідні моделі IDOR/Missing Function AC та конфігурація Spring Security.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://github.com/FasterXML/jackson-databind/security/advisories/GHSA-wv8q-qhhj-9h54

## SCA-53 – CVE-2026-91777

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/52`.
- Місце: `tools.jackson.core:jackson-databind@3.1.5`.
- Рішення: **TP_version**; застосовність: `selected_path_not_found`; кореляція: немає.
- Підстава: Потрібна десеріалізація колекції або мапи з посиланнями на ідентичність об’єктів, налаштованими через `@JsonIdentityInfo`. У розглянутих моделях запиту такої конфігурації не виявлено. FasterXML
- Доказ: before/trivy-sca.json; triage-evidence/runtime-class-index.json; вихідні моделі IDOR/Missing Function AC та конфігурація Spring Security.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://github.com/FasterXML/jackson-databind/security/advisories/GHSA-cxp5-3px4-pw24

## SCA-54 – CVE-2026-19032

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/53`.
- Місце: `tools.jackson.core:jackson-databind@3.1.5`.
- Рішення: **TP_version**; застосовність: `selected_path_not_found`; кореляція: немає.
- Підстава: Потрібна десеріалізація в `java.nio.file.Path`. У розглянутих JSON-моделях такого типу немає. Обробник файлового уроку формує шлях самостійно, окремо від Jackson. FasterXML
- Доказ: before/trivy-sca.json; triage-evidence/runtime-class-index.json; вихідні моделі IDOR/Missing Function AC та конфігурація Spring Security.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://github.com/FasterXML/jackson-databind/pull/6129

## SCA-55 – CVE-2026-83557

- Джерело: `before/trivy-sca.json`, індекс `Results/0/Vulnerabilities/54`.
- Місце: `tools.jackson.core:jackson-databind@3.1.5`.
- Рішення: **TP_version**; застосовність: `selected_path_not_found`; кореляція: немає.
- Підстава: Передумова — поліморфна десеріалізація із зазначеним у бюлетені валідатором і базовим типом `Comparable`. У розглянутих моделях запиту відповідного налаштування не виявлено. Опис Trivy про файловий обхід не відтворює формулювання розробника. FasterXML
- Доказ: before/trivy-sca.json; triage-evidence/runtime-class-index.json; вихідні моделі IDOR/Missing Function AC та конфігурація Spring Security.
- Подальша дія: Зберегти версійний ризик; перевірити сумісне оновлення в окремій копії зі збереженням навчального сценарію. Відсутність описаної передумови не виключає інших ланцюгів.
- Першоджерело: https://github.com/FasterXML/jackson-databind/security/advisories/GHSA-gx83-3vf8-gh7j

## Відповідність TP/FP і рішення щодо SCA

Усі 55 SCA-записів є істинними версійними збігами (TP_version): пакет і версія присутні. Це не підтвердження працездатної атаки. Невстановлену досяжність не перекласифіковано у FP. Для 23 записів рішення – відкладено, P2; для 14 поза обраними шляхами – відкладено, P3; для 18 без описаної передумови – прийнято для поточної ізольованої конфігурації.

- **SCA-01 CVE-2026-89407**: Відкладено, P3: поза обраними шляхами. Відкладено аналіз транзитивної досяжності за межами обраних контролерів. Повернутися до запису при розширенні аудиту; не оголошувати бібліотеку безпечною.
- **SCA-02 CVE-2026-89425**: Відкладено, P3: поза обраними шляхами. Відкладено аналіз транзитивної досяжності за межами обраних контролерів. Повернутися до запису при розширенні аудиту; не оголошувати бібліотеку безпечною.
- **SCA-03 CVE-2026-68497**: Відкладено, P3: поза обраними шляхами. Відкладено аналіз транзитивної досяжності за межами обраних контролерів. Повернутися до запису при розширенні аудиту; не оголошувати бібліотеку безпечною.
- **SCA-04 CVE-2026-91776**: Відкладено, P3: поза обраними шляхами. Відкладено аналіз транзитивної досяжності за межами обраних контролерів. Повернутися до запису при розширенні аудиту; не оголошувати бібліотеку безпечною.
- **SCA-05 CVE-2026-91777**: Відкладено, P3: поза обраними шляхами. Відкладено аналіз транзитивної досяжності за межами обраних контролерів. Повернутися до запису при розширенні аудиту; не оголошувати бібліотеку безпечною.
- **SCA-06 CVE-2026-19032**: Відкладено, P3: поза обраними шляхами. Відкладено аналіз транзитивної досяжності за межами обраних контролерів. Повернутися до запису при розширенні аудиту; не оголошувати бібліотеку безпечною.
- **SCA-07 CVE-2026-83557**: Відкладено, P3: поза обраними шляхами. Відкладено аналіз транзитивної досяжності за межами обраних контролерів. Повернутися до запису при розширенні аудиту; не оголошувати бібліотеку безпечною.
- **SCA-08 CVE-2013-7285**: Відкладено, P2. Відкладено уточнення застосовності до окремого контрольованого дослідження. До його завершення залежність обліковується як версійний ризик; стенд залишається локальним та ізольованим.
- **SCA-09 CVE-2016-3674**: Прийнято для поточної конфігурації стенда. Прийнято залишковий версійний ризик лише для перевіреної ізольованої конфігурації: документована передумова відсутня. Повторно оцінити після зміни Java, драйвера, бібліотек або експозиції.
- **SCA-10 CVE-2017-7957**: Відкладено, P2. Відкладено уточнення застосовності до окремого контрольованого дослідження. До його завершення залежність обліковується як версійний ризик; стенд залишається локальним та ізольованим.
- **SCA-11 CVE-2020-26217**: Відкладено, P2. Відкладено уточнення застосовності до окремого контрольованого дослідження. До його завершення залежність обліковується як версійний ризик; стенд залишається локальним та ізольованим.
- **SCA-12 CVE-2021-21341**: Відкладено, P2. Відкладено уточнення застосовності до окремого контрольованого дослідження. До його завершення залежність обліковується як версійний ризик; стенд залишається локальним та ізольованим.
- **SCA-13 CVE-2021-29505**: Відкладено, P2. Відкладено уточнення застосовності до окремого контрольованого дослідження. До його завершення залежність обліковується як версійний ризик; стенд залишається локальним та ізольованим.
- **SCA-14 CVE-2021-39139**: Прийнято для поточної конфігурації стенда. Прийнято залишковий версійний ризик лише для перевіреної ізольованої конфігурації: документована передумова відсутня. Повторно оцінити після зміни Java, драйвера, бібліотек або експозиції.
- **SCA-15 CVE-2021-39141**: Прийнято для поточної конфігурації стенда. Прийнято залишковий версійний ризик лише для перевіреної ізольованої конфігурації: документована передумова відсутня. Повторно оцінити після зміни Java, драйвера, бібліотек або експозиції.
- **SCA-16 CVE-2021-39144**: Прийнято для поточної конфігурації стенда. Прийнято залишковий версійний ризик лише для перевіреної ізольованої конфігурації: документована передумова відсутня. Повторно оцінити після зміни Java, драйвера, бібліотек або експозиції.
- **SCA-17 CVE-2021-39145**: Відкладено, P2. Відкладено уточнення застосовності до окремого контрольованого дослідження. До його завершення залежність обліковується як версійний ризик; стенд залишається локальним та ізольованим.
- **SCA-18 CVE-2021-39146**: Відкладено, P2. Відкладено уточнення застосовності до окремого контрольованого дослідження. До його завершення залежність обліковується як версійний ризик; стенд залишається локальним та ізольованим.
- **SCA-19 CVE-2021-39147**: Відкладено, P2. Відкладено уточнення застосовності до окремого контрольованого дослідження. До його завершення залежність обліковується як версійний ризик; стенд залишається локальним та ізольованим.
- **SCA-20 CVE-2021-39148**: Відкладено, P2. Відкладено уточнення застосовності до окремого контрольованого дослідження. До його завершення залежність обліковується як версійний ризик; стенд залишається локальним та ізольованим.
- **SCA-21 CVE-2021-39149**: Прийнято для поточної конфігурації стенда. Прийнято залишковий версійний ризик лише для перевіреної ізольованої конфігурації: документована передумова відсутня. Повторно оцінити після зміни Java, драйвера, бібліотек або експозиції.
- **SCA-22 CVE-2021-39150**: Прийнято для поточної конфігурації стенда. Прийнято залишковий версійний ризик лише для перевіреної ізольованої конфігурації: документована передумова відсутня. Повторно оцінити після зміни Java, драйвера, бібліотек або експозиції.
- **SCA-23 CVE-2021-39151**: Відкладено, P2. Відкладено уточнення застосовності до окремого контрольованого дослідження. До його завершення залежність обліковується як версійний ризик; стенд залишається локальним та ізольованим.
- **SCA-24 CVE-2021-39152**: Прийнято для поточної конфігурації стенда. Прийнято залишковий версійний ризик лише для перевіреної ізольованої конфігурації: документована передумова відсутня. Повторно оцінити після зміни Java, драйвера, бібліотек або експозиції.
- **SCA-25 CVE-2021-39153**: Прийнято для поточної конфігурації стенда. Прийнято залишковий версійний ризик лише для перевіреної ізольованої конфігурації: документована передумова відсутня. Повторно оцінити після зміни Java, драйвера, бібліотек або експозиції.
- **SCA-26 CVE-2021-39154**: Відкладено, P2. Відкладено уточнення застосовності до окремого контрольованого дослідження. До його завершення залежність обліковується як версійний ризик; стенд залишається локальним та ізольованим.
- **SCA-27 CVE-2021-43859**: Відкладено, P2. Відкладено уточнення застосовності до окремого контрольованого дослідження. До його завершення залежність обліковується як версійний ризик; стенд залишається локальним та ізольованим.
- **SCA-28 CVE-2022-40151**: Відкладено, P2. Відкладено уточнення застосовності до окремого контрольованого дослідження. До його завершення залежність обліковується як версійний ризик; стенд залишається локальним та ізольованим.
- **SCA-29 CVE-2022-41966**: Відкладено, P2. Відкладено уточнення застосовності до окремого контрольованого дослідження. До його завершення залежність обліковується як версійний ризик; стенд залишається локальним та ізольованим.
- **SCA-30 CVE-2024-47072**: Прийнято для поточної конфігурації стенда. Прийнято залишковий версійний ризик лише для перевіреної ізольованої конфігурації: документована передумова відсутня. Повторно оцінити після зміни Java, драйвера, бібліотек або експозиції.
- **SCA-31 CVE-2020-26258**: Прийнято для поточної конфігурації стенда. Прийнято залишковий версійний ризик лише для перевіреної ізольованої конфігурації: документована передумова відсутня. Повторно оцінити після зміни Java, драйвера, бібліотек або експозиції.
- **SCA-32 CVE-2020-26259**: Прийнято для поточної конфігурації стенда. Прийнято залишковий версійний ризик лише для перевіреної ізольованої конфігурації: документована передумова відсутня. Повторно оцінити після зміни Java, драйвера, бібліотек або експозиції.
- **SCA-33 CVE-2021-21342**: Відкладено, P2. Відкладено уточнення застосовності до окремого контрольованого дослідження. До його завершення залежність обліковується як версійний ризик; стенд залишається локальним та ізольованим.
- **SCA-34 CVE-2021-21343**: Відкладено, P2. Відкладено уточнення застосовності до окремого контрольованого дослідження. До його завершення залежність обліковується як версійний ризик; стенд залишається локальним та ізольованим.
- **SCA-35 CVE-2021-21344**: Відкладено, P2. Відкладено уточнення застосовності до окремого контрольованого дослідження. До його завершення залежність обліковується як версійний ризик; стенд залишається локальним та ізольованим.
- **SCA-36 CVE-2021-21345**: Прийнято для поточної конфігурації стенда. Прийнято залишковий версійний ризик лише для перевіреної ізольованої конфігурації: документована передумова відсутня. Повторно оцінити після зміни Java, драйвера, бібліотек або експозиції.
- **SCA-37 CVE-2021-21346**: Прийнято для поточної конфігурації стенда. Прийнято залишковий версійний ризик лише для перевіреної ізольованої конфігурації: документована передумова відсутня. Повторно оцінити після зміни Java, драйвера, бібліотек або експозиції.
- **SCA-38 CVE-2021-21347**: Відкладено, P2. Відкладено уточнення застосовності до окремого контрольованого дослідження. До його завершення залежність обліковується як версійний ризик; стенд залишається локальним та ізольованим.
- **SCA-39 CVE-2021-21348**: Відкладено, P2. Відкладено уточнення застосовності до окремого контрольованого дослідження. До його завершення залежність обліковується як версійний ризик; стенд залишається локальним та ізольованим.
- **SCA-40 CVE-2021-21349**: Відкладено, P2. Відкладено уточнення застосовності до окремого контрольованого дослідження. До його завершення залежність обліковується як версійний ризик; стенд залишається локальним та ізольованим.
- **SCA-41 CVE-2021-21350**: Прийнято для поточної конфігурації стенда. Прийнято залишковий версійний ризик лише для перевіреної ізольованої конфігурації: документована передумова відсутня. Повторно оцінити після зміни Java, драйвера, бібліотек або експозиції.
- **SCA-42 CVE-2021-21351**: Відкладено, P2. Відкладено уточнення застосовності до окремого контрольованого дослідження. До його завершення залежність обліковується як версійний ризик; стенд залишається локальним та ізольованим.
- **SCA-43 CVE-2021-39140**: Відкладено, P2. Відкладено уточнення застосовності до окремого контрольованого дослідження. До його завершення залежність обліковується як версійний ризик; стенд залишається локальним та ізольованим.
- **SCA-44 CVE-2025-48924**: Відкладено, P2. Відкладено уточнення застосовності до окремого контрольованого дослідження. До його завершення залежність обліковується як версійний ризик; стенд залишається локальним та ізольованим.
- **SCA-45 CVE-2026-65182**: Прийнято для поточної конфігурації стенда. Прийнято залишковий версійний ризик лише для перевіреної ізольованої конфігурації: документована передумова відсутня. Повторно оцінити після зміни Java, драйвера, бібліотек або експозиції.
- **SCA-46 CVE-2026-65637**: Прийнято для поточної конфігурації стенда. Прийнято залишковий версійний ризик лише для перевіреної ізольованої конфігурації: документована передумова відсутня. Повторно оцінити після зміни Java, драйвера, бібліотек або експозиції.
- **SCA-47 CVE-2026-65905**: Прийнято для поточної конфігурації стенда. Прийнято залишковий версійний ризик лише для перевіреної ізольованої конфігурації: документована передумова відсутня. Повторно оцінити після зміни Java, драйвера, бібліотек або експозиції.
- **SCA-48 CVE-2026-68525**: Прийнято для поточної конфігурації стенда. Прийнято залишковий версійний ризик лише для перевіреної ізольованої конфігурації: документована передумова відсутня. Повторно оцінити після зміни Java, драйвера, бібліотек або експозиції.
- **SCA-49 CVE-2026-89407**: Відкладено, P3: поза обраними шляхами. Відкладено аналіз транзитивної досяжності за межами обраних контролерів. Повернутися до запису при розширенні аудиту; не оголошувати бібліотеку безпечною.
- **SCA-50 CVE-2026-89425**: Відкладено, P3: поза обраними шляхами. Відкладено аналіз транзитивної досяжності за межами обраних контролерів. Повернутися до запису при розширенні аудиту; не оголошувати бібліотеку безпечною.
- **SCA-51 CVE-2026-68497**: Відкладено, P3: поза обраними шляхами. Відкладено аналіз транзитивної досяжності за межами обраних контролерів. Повернутися до запису при розширенні аудиту; не оголошувати бібліотеку безпечною.
- **SCA-52 CVE-2026-91776**: Відкладено, P3: поза обраними шляхами. Відкладено аналіз транзитивної досяжності за межами обраних контролерів. Повернутися до запису при розширенні аудиту; не оголошувати бібліотеку безпечною.
- **SCA-53 CVE-2026-91777**: Відкладено, P3: поза обраними шляхами. Відкладено аналіз транзитивної досяжності за межами обраних контролерів. Повернутися до запису при розширенні аудиту; не оголошувати бібліотеку безпечною.
- **SCA-54 CVE-2026-19032**: Відкладено, P3: поза обраними шляхами. Відкладено аналіз транзитивної досяжності за межами обраних контролерів. Повернутися до запису при розширенні аудиту; не оголошувати бібліотеку безпечною.
- **SCA-55 CVE-2026-83557**: Відкладено, P3: поза обраними шляхами. Відкладено аналіз транзитивної досяжності за межами обраних контролерів. Повернутися до запису при розширенні аудиту; не оголошувати бібліотеку безпечною.
