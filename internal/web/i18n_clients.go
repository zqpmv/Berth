package web

// Client certificate strings.
var clientMessages = map[string]map[string]string{
	"ru": {
		"nav.clients": "Клиентские сертификаты",
		"cl.title":    "Клиентские сертификаты",
		"cl.lead":     "Сертификаты для входа на сайты по mTLS: панель выпускает их своим отдельным центром сертификации и умеет отзывать.",
		"cl.list":     "Выпущенные сертификаты", "cl.empty": "Сертификатов пока нет.",
		"cl.issued": "Выпущен", "cl.revoked": "отозван", "cl.revoke": "Отозвать",
		"cl.revoke_confirm": "Отозвать сертификат «%s»? Его владелец потеряет доступ к сайтам, вернуть сертификат нельзя.",
		"cl.delete_confirm": "Убрать сертификат «%s» из списка?",
		"cl.delete_active":  "Действующий сертификат сначала нужно отозвать.",
		"cl.name":           "Кому выдаётся", "cl.name_ph": "Ноутбук Анны",
		"cl.name_hint": "Попадает в сертификат (CN) и в этот список. Буквы, цифры, пробел и . _ @ -",
		"cl.days":      "Срок, дней", "cl.issue": "Выпустить",
		"cl.no_key":       "Нужен ключ шифрования панели (PANEL_SECRET_KEY_FILE): им защищается ключ центра сертификации.",
		"cl.issued_title": "Сертификат «%s» выпущен",
		"cl.issued_once":  "Закрытый ключ и пароль показаны один раз: панель их не хранит. Скачайте файл сейчас.",
		"cl.p12_password": "Пароль файла .p12 — его спросят при установке:",
		"cl.download_p12": "Скачать .p12", "cl.download_pem": "Скачать PEM (сертификат и ключ)",
		"cl.download_p12_legacy":   "Скачать .p12 для старых систем",
		"cl.ca_soon":               "Центр сертификации истекает меньше чем через год. Замените его заранее: сертификаты не действуют дольше своего центра.",
		"cl.rotate":                "Заменить центр сертификации",
		"cl.rotate_hint":           "Создаёт новый центр. Без отметки ниже все выпущенные сертификаты отзываются: старые перестают работать сразу, каждому владельцу нужен новый — так и нужно, если ключ центра мог утечь (например, утекла резервная копия вместе с ключом панели). С отметкой выпущенные сертификаты работают до конца своего срока или до отзыва, а новые выпускает уже новый центр — это плановая замена перед окончанием срока центра.",
		"cl.rotate_keep":           "Оставить выпущенные сертификаты рабочими",
		"cl.old_cas":               "Прежних центров, которым сайты ещё доверяют ради выпущенных ими сертификатов:",
		"cl.rotate_confirm":        "Для подтверждения введите ROTATE.",
		"cl.rotate_confirm_needed": "Центр не заменён: для подтверждения введите ROTATE.",
		"cl.rotate_btn":            "Заменить центр",
		"cl.issued_hint":           "Файл .p12 устанавливается двойным щелчком в Windows, macOS, Android и iOS и импортируется в Firefox (Настройки → Сертификаты). Если система отвергает его или не принимает верный пароль (так бывает на macOS и iOS), возьмите вариант для старых систем: пароль тот же, но ключ в нём защищён слабее. PEM нужен для curl и программ; ключ в PEM не зашифрован.",
		"cl.how":                   "Как это работает",
		"cl.how_site":              "Чтобы сайт пускал только по этим сертификатам, откройте сайт → вкладка TLS → «Версии TLS и клиентские сертификаты», выберите режим require_and_verify и отметьте «Сертификаты, выпущенные панелью».",
		"cl.used_by":               "Сейчас их принимают сайты:", "cl.used_none": "Сейчас их не принимает ни один сайт.",
		"cl.how_revoke": "Отзыв действует сразу: панель передаёт Caddy список действующих сертификатов, и отозванный в него больше не входит.",
		"cl.ca":         "Центр сертификации", "cl.ca_none": "Центр сертификации будет создан при выпуске первого сертификата.",

		"stls.panel":      "Сертификаты, выпущенные панелью",
		"stls.panel_hint": "Сайт принимает сертификаты со страницы «Клиентские сертификаты», кроме отозванных. Свои центры сертификации ниже при этом не указываются.",
	},
	"en": {
		"nav.clients": "Client certificates",
		"cl.title":    "Client certificates",
		"cl.lead":     "Certificates for signing in to sites with mTLS: the panel issues them from a separate authority of its own and can revoke them.",
		"cl.list":     "Issued certificates", "cl.empty": "No certificates yet.",
		"cl.issued": "Issued", "cl.revoked": "revoked", "cl.revoke": "Revoke",
		"cl.revoke_confirm": "Revoke the certificate “%s”? Its holder loses access to the sites; this cannot be undone.",
		"cl.delete_confirm": "Remove the certificate “%s” from the list?",
		"cl.delete_active":  "Revoke a valid certificate before removing it.",
		"cl.name":           "Issued to", "cl.name_ph": "Anna's laptop",
		"cl.name_hint": "Goes into the certificate (CN) and this list. Letters, digits, space and . _ @ -",
		"cl.days":      "Valid, days", "cl.issue": "Issue",
		"cl.no_key":       "The panel's encryption key (PANEL_SECRET_KEY_FILE) is required: it protects the authority's key.",
		"cl.issued_title": "Certificate “%s” issued",
		"cl.issued_once":  "The private key and the password are shown once: the panel does not keep them. Download the file now.",
		"cl.p12_password": "Password of the .p12 file — you are asked for it on installation:",
		"cl.download_p12": "Download .p12", "cl.download_pem": "Download PEM (certificate and key)",
		"cl.download_p12_legacy":   "Download .p12 for older systems",
		"cl.ca_soon":               "The authority expires in less than a year. Replace it in advance: certificates do not outlive their authority.",
		"cl.rotate":                "Replace the certificate authority",
		"cl.rotate_hint":           "Creates a new authority. Without the box below every issued certificate is revoked: the old ones stop working at once and every holder needs a new one, which is what you want when the authority's key may have leaked (for example a backup leaked together with the panel key). With the box the issued certificates work until they expire or are revoked, and new ones come from the new authority: a planned replacement before the authority expires.",
		"cl.rotate_keep":           "Keep the issued certificates working",
		"cl.old_cas":               "Earlier authorities the sites still trust for the certificates they issued:",
		"cl.rotate_confirm":        "Type ROTATE to confirm.",
		"cl.rotate_confirm_needed": "The authority was not replaced: type ROTATE to confirm.",
		"cl.rotate_btn":            "Replace the authority",
		"cl.issued_hint":           "The .p12 file installs with a double click on Windows, macOS, Android and iOS and imports into Firefox (Settings → Certificates). If a system rejects it or refuses the right password (this happens on macOS and iOS), take the file for older systems: the password is the same, but it protects the key less well. PEM is for curl and programs; the key in the PEM file is not encrypted.",
		"cl.how":                   "How it works",
		"cl.how_site":              "To let a site in with these certificates only, open the site → TLS tab → “TLS versions and client certificates”, choose the mode require_and_verify and tick “Certificates issued by the panel”.",
		"cl.used_by":               "Sites that accept them now:", "cl.used_none": "No site accepts them now.",
		"cl.how_revoke": "A revocation takes effect at once: the panel gives Caddy the list of valid certificates, and a revoked one is no longer in it.",
		"cl.ca":         "Certificate authority", "cl.ca_none": "The authority is created when the first certificate is issued.",

		"stls.panel":      "Certificates issued by the panel",
		"stls.panel_hint": "The site accepts the certificates from the “Client certificates” page, except revoked ones. Your own authorities below are then left empty.",
	},
}

func init() {
	for lang, m := range clientMessages {
		for k, v := range m {
			messages[lang][k] = v
		}
	}
}
