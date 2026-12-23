package web

import (
	"fmt"
	"net/http"
	"strings"
)

// Languages supported by the UI.
var Languages = []string{"ru", "en"}

func pickLang(r *http.Request) string {
	if c, err := r.Cookie("lang"); err == nil {
		for _, l := range Languages {
			if c.Value == l {
				return l
			}
		}
	}
	al := strings.ToLower(r.Header.Get("Accept-Language"))
	if strings.HasPrefix(al, "en") {
		return "en"
	}
	return "ru"
}

// T translates key into lang; args are applied with fmt.Sprintf.
func T(lang, key string, args ...any) string {
	m := messages[lang]
	s, ok := m[key]
	if !ok {
		if s, ok = messages["en"][key]; !ok {
			s = key
		}
	}
	if len(args) > 0 {
		return fmt.Sprintf(s, args...)
	}
	return s
}

var messages = map[string]map[string]string{
	"ru": {
		"app.name": "Berth",
		// nav
		"nav.overview": "Обзор", "nav.publish": "Публикация", "nav.containers": "Контейнеры", "nav.sites": "Сайты",
		"nav.certs": "Сертификаты", "nav.ca": "Центр сертификации", "nav.system": "Система",
		"nav.history": "История конфигураций", "nav.audit": "Аудит", "nav.settings": "Настройки",
		"nav.logout": "Выйти", "nav.logout_all": "Выйти на всех устройствах", "nav.theme": "Тема",
		// common
		"common.save": "Сохранить", "common.cancel": "Отмена", "common.apply": "Применить", "common.preview": "Предпросмотр",
		"common.delete": "Удалить", "common.edit": "Изменить", "common.enable": "Включить", "common.disable": "Выключить",
		"common.yes": "Да", "common.no": "Нет", "common.none": "—", "common.close": "Закрыть", "common.search": "Поиск",
		"common.all": "Все", "common.status": "Статус", "common.actions": "Действия", "common.docs": "Документация Caddy",
		"common.copy": "Копировать", "common.copied": "Скопировано", "common.back": "Назад", "common.download": "Скачать",
		"common.enabled": "Включён", "common.disabled": "Выключен", "common.duplicate": "Дублировать",
		"common.readonly": "только чтение",
		// auth
		"setup.title": "Первый запуск", "setup.lead": "Создайте администратора и укажите базовый домен. Паролей по умолчанию нет.",
		"setup.username": "Имя администратора", "setup.password": "Пароль (не короче 12 символов)", "setup.password2": "Повторите пароль",
		"setup.base_domain": "Базовый домен", "setup.base_domain_hint": "Субдомены будут вида grafana.<домен>. Нужна wildcard-запись DNS *.<домен> → IP этого хоста.",
		"setup.default_tls": "Сертификаты по умолчанию", "setup.offline": "Работать без интернета",
		"setup.offline_hint": "Запрещает публичные ACME-серверы, все сертификаты — от встроенного CA.",
		"setup.panel_host":   "Публиковать панель на panel.<домен> (только из LAN)",
		"setup.submit":       "Создать и войти",
		"login.title":        "Вход", "login.username": "Имя пользователя", "login.password": "Пароль", "login.submit": "Войти",
		"login.invalid": "Неверное имя или пароль.", "login.blocked": "Слишком много попыток. Повторите после %s.",
		"err.password_short": "Пароль должен быть не короче 12 символов.", "err.password_mismatch": "Пароли не совпадают.",
		"err.username": "Имя: 3–64 символа, латиница, цифры, . _ -", "err.csrf": "Сессия устарела, обновите страницу.",
		"err.forbidden": "Недостаточно прав.", "err.not_found": "Не найдено.",
		// overview
		"ov.title": "Обзор", "ov.caddy": "Caddy", "ov.reachable": "На связи", "ov.unreachable": "Недоступен",
		"ov.insync": "Конфиг синхронизирован", "ov.outofsync": "Конфиг расходится", "ov.version": "Версия",
		"ov.last_apply": "Последнее применение", "ov.since": "На связи с", "ov.sites": "Сайты", "ov.containers": "Контейнеры",
		"ov.unpublished": "не опубликовано", "ov.backends_down": "Недоступные бэкенды", "ov.recent": "Последние события",
		"ov.last_error": "Последняя ошибка", "ov.no_errors": "Ошибок нет", "ov.mode": "Режим", "ov.offline": "Без интернета",
		"ov.online": "С интернетом", "ov.quickstart": "Быстрый старт",
		"ov.quick1": "Подключите контейнер к сети «%s» (или добавьте её в compose).",
		"ov.quick2": "Откройте «Контейнеры» и нажмите «Опубликовать».",
		"ov.quick3": "Установите корневой сертификат на устройства — страница «Центр сертификации».",
		// containers
		"ct.title": "Контейнеры", "ct.lead": "Все контейнеры хоста и порты, которые они слушают. Список обновляется сам.",
		"ct.name": "Контейнер", "ct.project": "Проект / сервис", "ct.image": "Образ", "ct.ports": "Порты", "ct.route": "Маршрут",
		"ct.publish": "Опубликовать", "ct.published": "Опубликован", "ct.not_published": "Не опубликован",
		"ct.filter_all": "Все", "ct.filter_pub": "Опубликованные", "ct.filter_unpub": "Неопубликованные",
		"ct.all_projects": "Все проекты", "ct.no_network": "Нет общей сети с Caddy",
		"ct.connect": "Подключить к сети «%s»", "ct.connect_confirm": "Подключить контейнер к сети %s?",
		"ct.connect_hint": "Выполните на хосте:", "ct.compose_hint": "или добавьте в docker-compose.yml сервиса:",
		"ct.empty":           "Контейнеры не найдены. Проверьте доступ к Docker (docker-socket-proxy).",
		"ct.discovery_error": "Не удалось получить список контейнеров: %s", "ct.updated": "Обновлено %s",
		"ct.no_web_ports": "Нет HTTP-портов", "ct.stopped": "Остановлен",
		"src.label": "метка", "src.expose": "EXPOSE", "src.published": "опубликован", "src.probe": "проверка",
		"proto.http": "HTTP", "proto.https": "HTTPS", "proto.tcp": "не HTTP", "proto.closed": "закрыт", "proto.": "не проверен",
		// publish drawer
		"pub.title": "Публикация контейнера", "pub.port": "Порт", "pub.subdomain": "Субдомен", "pub.base": "Базовый домен",
		"pub.tls": "Сертификат", "pub.lan_only": "Только из локальной сети", "pub.lan_hint": "Запросы не из частных сетей получат 403.",
		"pub.scheme": "Протокол бэкенда", "pub.insecure": "Не проверять сертификат бэкенда",
		"pub.insecure_warn": "Небезопасно: Caddy примет любой сертификат бэкенда. Используйте только для самоподписанных сертификатов внутри хоста.",
		"pub.maintenance":   "Страница обслуживания, если бэкенд недоступен",
		"pub.what":          "Что произойдёт", "pub.what1": "Caddy начнёт принимать запросы на %s.",
		"pub.what2":             "Запросы уйдут на %s по DNS-имени контейнера — маршрут переживёт пересоздание контейнера.",
		"pub.what_tls_internal": "Сертификат выпустит встроенный CA за пару секунд, интернет не нужен.",
		"pub.what_tls_acme":     "Сертификат выпустит Let’s Encrypt: домен должен быть доступен из интернета на портах 80/443.",
		"pub.what_tls_none":     "Сайт будет доступен только по HTTP без шифрования.",
		"pub.done":              "Готово", "pub.done_lead": "Сайт опубликован:", "pub.done_cert": "Если браузер ругается на сертификат — установите корневой сертификат CA.",
		"pub.conflict": "Хост %s уже занят другим сайтом.", "pub.port_required": "Выберите порт.",
		"pub.no_network_warn": "Контейнер не в сети «%s»: Caddy не сможет до него достучаться, пока вы его не подключите.",
		// tls
		"tls.internal": "Встроенный CA Caddy", "tls.local_acme": "Свой ACME (step-ca)", "tls.public_acme": "Let’s Encrypt",
		"tls.custom": "Свои файлы", "tls.none": "Без TLS (HTTP)", "tls.": "По умолчанию", "tls.soon": "этап 3",
		"tls.offline_blocked": "недоступно в режиме без интернета",
		// sites
		"st.title": "Сайты", "st.new": "Новый сайт", "st.hosts": "Хосты", "st.upstreams": "Бэкенды", "st.tls": "TLS",
		"st.backend": "Бэкенд", "st.cert": "Сертификат", "st.empty": "Сайтов пока нет. Опубликуйте контейнер или создайте сайт вручную.",
		"st.name": "Название", "st.hosts_hint": "По одному на строку: grafana.home.lan, *.home.lan, 192.168.1.10. Можно указать субдомен — базовый домен добавится сам.",
		"st.upstreams_hint": "По одному на строку: grafana:3000. WebSocket и SSE работают без настройки.",
		"st.from_container": "из контейнера %s", "st.from_labels": "из меток", "st.edit": "Сайт %s",
		"st.delete_confirm": "Удалить сайт %s? Маршрут будет удалён из Caddy.",
		"st.up":             "доступен", "st.down": "недоступен", "st.checking": "проверка…", "st.cert_ok": "до %s", "st.cert_none": "нет",
		"st.cert_expiring": "истекает %s", "st.as_caddyfile": "Показать как Caddyfile", "st.saved": "Сохранено и применено.", "st.copy_note": "Копия сохранит правила, заголовки, настройки прокси, логов и доступа исходного сайта. Сайт создаётся выключенным.",
		"st.basic": "Основное", "st.access": "Доступ", "st.advanced": "Дополнительно",
		"st.advanced_soon": "Правила, заголовки, логи и фрагменты Caddyfile появятся на этапе 4.",
		// preview
		"pv.title": "Предпросмотр изменений", "pv.nochange": "Конфигурация не изменится.",
		"pv.added": "Новые домены", "pv.removed": "Удаляемые домены", "pv.certs": "Будут выпущены сертификаты",
		"pv.diff": "Изменения JSON",
		// pki
		"pki.title": "Центр сертификации", "pki.lead": "Встроенный CA Caddy подписывает сертификаты для локальных доменов без интернета.",
		"pki.name": "Имя", "pki.root_cn": "Корневой сертификат", "pki.int_cn": "Промежуточный", "pki.fp": "SHA-256 отпечаток",
		"pki.valid": "Действителен до", "pki.download": "Скачать корневой сертификат",
		"pki.pem": "PEM (.crt)", "pki.der": "DER (.cer)", "pki.mobileconfig": "Профиль iOS/macOS",
		"pki.install": "Установка на устройства", "pki.warn_short": "Сертификаты встроенного CA живут недолго и продлеваются автоматически — Caddy должен работать постоянно.",
		"pki.public": "Публичная страница раздачи корня", "pki.public_off": "Выключена. Включите в настройках, чтобы новые устройства могли скачать корень по HTTP.",
		"pki.unavailable": "CA пока недоступен: %s", "pki.verify": "Сверьте отпечаток после установки.",
		"pki.public_title": "Корневой сертификат локальной сети", "pki.public_lead": "Установите этот сертификат, чтобы браузер доверял сайтам в локальной сети.",
		// history
		"hi.stored": "Версий в истории: %d.", "hi.keep_all": "Старые версии не удаляются.", "hi.keep_n": "Хранятся последние %d.",
		"hi.keep_days": "Версии старше %d дн. удаляются.", "hi.change": "Изменить",
		"se.history": "История конфигураций", "se.history_keep": "Хранить версий", "se.history_days": "Хранить дней",
		"se.history_hint":    "0 — без ограничения. Версия удаляется, если выходит за любое из двух ограничений; текущая остаётся всегда. Вместе с версией удаляются сертификаты, ключи и секреты, на которые ссылалась только она: откатиться к удалённой версии нельзя.",
		"se.history_invalid": "Хранение истории: от 0 до 100000 версий и от 0 до 36500 дней.",
		"hi.title":           "История конфигураций", "hi.version": "Версия", "hi.when": "Когда", "hi.who": "Кто", "hi.comment": "Описание",
		"hi.rollback": "Откатить к этой версии", "hi.rollback_confirm": "Откатить сайты и настройки к версии #%d?",
		"hi.applied": "применена", "hi.failed": "ошибка", "hi.diff_prev": "Изменения относительно предыдущей применённой версии",
		"hi.current": "текущая", "hi.rolled_back": "Откат выполнен.",
		// audit
		"au.title": "Журнал аудита", "au.when": "Когда", "au.who": "Кто", "au.ip": "IP", "au.action": "Действие", "au.target": "Объект",
		"au.details": "Подробности",
		// settings
		"se.title": "Настройки", "se.general": "Общие", "se.offline": "Без интернета",
		"se.offline_hint": "Публичные ACME запрещены, OCSP-stapling выключен, панель не делает внешних запросов.",
		"se.default_tls":  "TLS-режим по умолчанию", "se.acme_email": "Email для ACME-аккаунта", "se.acme_staging": "Тестовый сервер Let’s Encrypt (staging)",
		"se.panel_host": "Адрес панели", "se.panel_host_hint": "Панель публикуется через Caddy только для частных сетей. Пусто — не публиковать.",
		"se.root_pub": "Раздавать корневой сертификат по HTTP", "se.root_host": "Хост страницы корня",
		"se.probe": "Активная проверка портов", "se.probe_hint": "Panel подключается к портам контейнеров в сети Caddy и определяет HTTP/HTTPS.",
		"se.base_domains": "Базовые домены", "se.add_domain": "Добавить домен", "se.default": "по умолчанию",
		"se.caddy": "Связь с Caddy", "se.admin": "Admin API", "se.persist": "persist_config",
		"se.managed": "Управляется панелью, чтобы не отрезать её от Caddy.", "se.saved": "Настройки сохранены и применены.",
		"se.dns_hint": "Субдоменам нужна wildcard-запись DNS *.%s → IP прокси (AdGuard Home, Pi-hole, dnsmasq).",
		"se.dns_ok":   "%s резолвится в %s", "se.dns_fail": "%s не резолвится — добавьте wildcard-запись в локальный DNS.",
		"se.ports": "Порты HTTP/HTTPS",
	},
	"en": {
		"app.name":     "Berth",
		"nav.overview": "Overview", "nav.publish": "Publishing", "nav.containers": "Containers", "nav.sites": "Sites",
		"nav.certs": "Certificates", "nav.ca": "Certificate authority", "nav.system": "System",
		"nav.history": "Config history", "nav.audit": "Audit log", "nav.settings": "Settings",
		"nav.logout": "Sign out", "nav.logout_all": "Sign out everywhere", "nav.theme": "Theme",
		"common.save": "Save", "common.cancel": "Cancel", "common.apply": "Apply", "common.preview": "Preview",
		"common.delete": "Delete", "common.edit": "Edit", "common.enable": "Enable", "common.disable": "Disable",
		"common.yes": "Yes", "common.no": "No", "common.none": "—", "common.close": "Close", "common.search": "Search",
		"common.all": "All", "common.status": "Status", "common.actions": "Actions", "common.docs": "Caddy docs",
		"common.copy": "Copy", "common.copied": "Copied", "common.back": "Back", "common.download": "Download",
		"common.enabled": "Enabled", "common.disabled": "Disabled", "common.duplicate": "Duplicate",
		"common.readonly": "read-only",
		"setup.title":     "First run", "setup.lead": "Create the administrator and set the base domain. There are no default passwords.",
		"setup.username": "Admin username", "setup.password": "Password (at least 12 characters)", "setup.password2": "Repeat password",
		"setup.base_domain": "Base domain", "setup.base_domain_hint": "Subdomains look like grafana.<domain>. You need a wildcard DNS record *.<domain> → this host's IP.",
		"setup.default_tls": "Default certificates", "setup.offline": "Work without internet",
		"setup.offline_hint": "Disallows public ACME servers; all certificates come from the built-in CA.",
		"setup.panel_host":   "Publish the panel on panel.<domain> (LAN only)",
		"setup.submit":       "Create and sign in",
		"login.title":        "Sign in", "login.username": "Username", "login.password": "Password", "login.submit": "Sign in",
		"login.invalid": "Invalid username or password.", "login.blocked": "Too many attempts. Try again after %s.",
		"err.password_short": "Password must be at least 12 characters.", "err.password_mismatch": "Passwords do not match.",
		"err.username": "Username: 3–64 chars, latin letters, digits, . _ -", "err.csrf": "Session expired, reload the page.",
		"err.forbidden": "Insufficient permissions.", "err.not_found": "Not found.",
		"ov.title": "Overview", "ov.caddy": "Caddy", "ov.reachable": "Connected", "ov.unreachable": "Unreachable",
		"ov.insync": "Config in sync", "ov.outofsync": "Config drift", "ov.version": "Version",
		"ov.last_apply": "Last applied", "ov.since": "Connected since", "ov.sites": "Sites", "ov.containers": "Containers",
		"ov.unpublished": "unpublished", "ov.backends_down": "Unavailable backends", "ov.recent": "Recent events",
		"ov.last_error": "Last error", "ov.no_errors": "No errors", "ov.mode": "Mode", "ov.offline": "Offline",
		"ov.online": "Online", "ov.quickstart": "Quick start",
		"ov.quick1": "Attach a container to the “%s” network (or add it in compose).",
		"ov.quick2": "Open “Containers” and click “Publish”.",
		"ov.quick3": "Install the root certificate on your devices — see “Certificate authority”.",
		"ct.title":  "Containers", "ct.lead": "Every container on the host and the ports it listens on. The list updates live.",
		"ct.name": "Container", "ct.project": "Project / service", "ct.image": "Image", "ct.ports": "Ports", "ct.route": "Route",
		"ct.publish": "Publish", "ct.published": "Published", "ct.not_published": "Not published",
		"ct.filter_all": "All", "ct.filter_pub": "Published", "ct.filter_unpub": "Unpublished",
		"ct.all_projects": "All projects", "ct.no_network": "No network shared with Caddy",
		"ct.connect": "Attach to “%s”", "ct.connect_confirm": "Attach the container to network %s?",
		"ct.connect_hint": "Run on the host:", "ct.compose_hint": "or add to the service in docker-compose.yml:",
		"ct.empty":           "No containers found. Check Docker access (docker-socket-proxy).",
		"ct.discovery_error": "Could not list containers: %s", "ct.updated": "Updated %s",
		"ct.no_web_ports": "No HTTP ports", "ct.stopped": "Stopped",
		"src.label": "label", "src.expose": "EXPOSE", "src.published": "published", "src.probe": "probe",
		"proto.http": "HTTP", "proto.https": "HTTPS", "proto.tcp": "not HTTP", "proto.closed": "closed", "proto.": "unchecked",
		"pub.title": "Publish container", "pub.port": "Port", "pub.subdomain": "Subdomain", "pub.base": "Base domain",
		"pub.tls": "Certificate", "pub.lan_only": "Local network only", "pub.lan_hint": "Requests from outside private networks get 403.",
		"pub.scheme": "Backend protocol", "pub.insecure": "Do not verify the backend certificate",
		"pub.insecure_warn": "Insecure: Caddy will accept any backend certificate. Use only for self-signed certs inside the host.",
		"pub.maintenance":   "Maintenance page when the backend is down",
		"pub.what":          "What will happen", "pub.what1": "Caddy will start serving %s.",
		"pub.what2":             "Requests go to %s by container DNS name — the route survives container re-creation.",
		"pub.what_tls_internal": "The built-in CA issues the certificate in seconds, no internet needed.",
		"pub.what_tls_acme":     "Let’s Encrypt issues the certificate: the domain must be reachable from the internet on ports 80/443.",
		"pub.what_tls_none":     "The site is served over plain HTTP without encryption.",
		"pub.done":              "Done", "pub.done_lead": "The site is live:", "pub.done_cert": "If the browser warns about the certificate, install the CA root certificate.",
		"pub.conflict": "Host %s is already used by another site.", "pub.port_required": "Choose a port.",
		"pub.no_network_warn": "The container is not on the “%s” network: Caddy cannot reach it until you attach it.",
		"tls.internal":        "Caddy built-in CA", "tls.local_acme": "Own ACME (step-ca)", "tls.public_acme": "Let’s Encrypt",
		"tls.custom": "Own files", "tls.none": "No TLS (HTTP)", "tls.": "Default", "tls.soon": "stage 3",
		"tls.offline_blocked": "not available offline",
		"st.title":            "Sites", "st.new": "New site", "st.hosts": "Hosts", "st.upstreams": "Backends", "st.tls": "TLS",
		"st.backend": "Backend", "st.cert": "Certificate", "st.empty": "No sites yet. Publish a container or create a site manually.",
		"st.name": "Name", "st.hosts_hint": "One per line: grafana.home.lan, *.home.lan, 192.168.1.10. A bare subdomain gets the base domain appended.",
		"st.upstreams_hint": "One per line: grafana:3000. WebSocket and SSE work without extra settings.",
		"st.from_container": "from container %s", "st.from_labels": "from labels", "st.edit": "Site %s",
		"st.delete_confirm": "Delete site %s? Its route will be removed from Caddy.",
		"st.up":             "up", "st.down": "down", "st.checking": "checking…", "st.cert_ok": "until %s", "st.cert_none": "none",
		"st.cert_expiring": "expires %s", "st.as_caddyfile": "Show as Caddyfile", "st.saved": "Saved and applied.", "st.copy_note": "The copy keeps the rules, headers, proxy, log and access settings of the original site. It is created disabled.",
		"st.basic": "Basics", "st.access": "Access", "st.advanced": "Advanced",
		"st.advanced_soon": "Rules, headers, logs and Caddyfile snippets arrive in stage 4.",
		"pv.title":         "Change preview", "pv.nochange": "The configuration will not change.",
		"pv.added": "New domains", "pv.removed": "Removed domains", "pv.certs": "Certificates to be issued",
		"pv.diff":   "JSON changes",
		"pki.title": "Certificate authority", "pki.lead": "Caddy's built-in CA signs certificates for local domains without internet.",
		"pki.name": "Name", "pki.root_cn": "Root certificate", "pki.int_cn": "Intermediate", "pki.fp": "SHA-256 fingerprint",
		"pki.valid": "Valid until", "pki.download": "Download root certificate",
		"pki.pem": "PEM (.crt)", "pki.der": "DER (.cer)", "pki.mobileconfig": "iOS/macOS profile",
		"pki.install": "Install on devices", "pki.warn_short": "Built-in CA certificates are short-lived and renew automatically — keep Caddy running.",
		"pki.public": "Public root download page", "pki.public_off": "Disabled. Enable it in settings so new devices can fetch the root over HTTP.",
		"pki.unavailable": "CA not available yet: %s", "pki.verify": "Compare the fingerprint after installing.",
		"pki.public_title": "Local network root certificate", "pki.public_lead": "Install this certificate so your browser trusts sites on the local network.",
		"hi.stored": "Versions in history: %d.", "hi.keep_all": "Old versions are never deleted.", "hi.keep_n": "The newest %d are kept.",
		"hi.keep_days": "Versions older than %d days are deleted.", "hi.change": "Change",
		"se.history": "Config history", "se.history_keep": "Versions to keep", "se.history_days": "Days to keep",
		"se.history_hint":    "0 means no limit. A version is deleted once it is beyond either limit; the current one always stays. Certificates, keys and secrets that only a deleted version referred to go with it: a deleted version cannot be rolled back to.",
		"se.history_invalid": "History retention: 0 to 100000 versions and 0 to 36500 days.",
		"hi.title":           "Config history", "hi.version": "Version", "hi.when": "When", "hi.who": "Who", "hi.comment": "Description",
		"hi.rollback": "Roll back to this version", "hi.rollback_confirm": "Roll sites and settings back to version #%d?",
		"hi.applied": "applied", "hi.failed": "failed", "hi.diff_prev": "Changes since the previous applied version",
		"hi.current": "current", "hi.rolled_back": "Rolled back.",
		"au.title": "Audit log", "au.when": "When", "au.who": "Who", "au.ip": "IP", "au.action": "Action", "au.target": "Target",
		"au.details": "Details",
		"se.title":   "Settings", "se.general": "General", "se.offline": "Offline mode",
		"se.offline_hint": "Public ACME is blocked, OCSP stapling is off, the panel makes no outbound requests.",
		"se.default_tls":  "Default TLS mode", "se.acme_email": "ACME account email", "se.acme_staging": "Let’s Encrypt staging server",
		"se.panel_host": "Panel address", "se.panel_host_hint": "The panel is published through Caddy for private networks only. Empty — not published.",
		"se.root_pub": "Serve the root certificate over HTTP", "se.root_host": "Root page host",
		"se.probe": "Active port probing", "se.probe_hint": "The panel connects to container ports on the Caddy network and detects HTTP/HTTPS.",
		"se.base_domains": "Base domains", "se.add_domain": "Add domain", "se.default": "default",
		"se.caddy": "Caddy connection", "se.admin": "Admin API", "se.persist": "persist_config",
		"se.managed": "Managed by the panel so it cannot be cut off from Caddy.", "se.saved": "Settings saved and applied.",
		"se.dns_hint": "Subdomains need a wildcard DNS record *.%s → proxy IP (AdGuard Home, Pi-hole, dnsmasq).",
		"se.dns_ok":   "%s resolves to %s", "se.dns_fail": "%s does not resolve — add a wildcard record to your local DNS.",
		"se.ports": "HTTP/HTTPS ports",
	},
}
