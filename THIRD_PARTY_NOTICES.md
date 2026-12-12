# Сторонние компоненты web_ovpn

[LICENSE](LICENSE) относится только к собственному коду web_ovpn. Права на сторонние программы, фрагменты кода, данные, обозначения и материалы сохраняются за их правообладателями. Условия отдельных лицензий действуют независимо от способа установки компонента.

## Материалы в репозитории

| Материал | Условия |
| --- | --- |
| Модули GPOA из пакетов gpupdate и gpoa-lib в [тестовых данных 0.16.1](tests/alt_linux/fixtures/gpupdate-0.16.1/) и [0.16.4](tests/alt_linux/fixtures/gpupdate-0.16.4/) | В зависимости от заголовка файла действует уведомление Copyright (C) 2019-2025 BaseALT Ltd. или Copyright (C) 2019-2026 BaseALT Ltd. Лицензия GNU GPL версии 3 или более поздней на выбор получателя. |
| [gpupdate_compat.py](deploy/alt-linux/ansible/roles/alt_group_policy_compat/files/gpupdate_compat.py) и включённые в него исправления GPOA | GPL-3.0-or-later. Самостоятельный скрипт содержит изменения обработки служб, KDE и ярлыков. Исправления добавлены 1 ноября 2026 года, поддержка версии 0.16.4 добавлена 4 ноября 2026 года. |
| [Endpoint Platform Client](deploy/wheels/) 0.2.0 и 0.2.1 | Отдельный SDK. [Файл фиксации версии](deploy/endpoint-platform-client.lock) указывает 0.2.1. В обоих архивах отсутствуют сведения о лицензии. Право на распространение необходимо получить или подтвердить отдельно. |
| Сертификаты в [government_ca](deploy/alt-linux/ansible/files/government_ca/) и фрагменты конфигураций загрузчиков в [патчах установочных образов](deploy/alt-linux/iso/) | Для исходных материалов действуют условия их поставщиков. Разрешение на распространение сторонних образов, пакетов и сертификатов в составе продукта здесь не предоставляется. |

Для материалов GPL-3.0-or-later приложен [текст GNU GPL v3](LICENSES/GPL-3.0.txt). При передаче сохраняйте исходные уведомления, сведения об изменениях, текст лицензии и предусмотренный ею доступ к соответствующим исходным текстам. Гарантии предоставляются только в пределах, указанных в лицензии или отдельном соглашении.

## Основные зависимости Python

Версии взяты из [requirements.txt](requirements.txt) и [списка для отдельной службы](deploy/helpdesk-route-staging-requirements.txt). Пакеты устанавливаются отдельно. Ссылки ведут на конкретные выпуски.

| Лицензия | Пакеты |
| --- | --- |
| MIT | [FastAPI 0.115.6](https://pypi.org/project/fastapi/0.115.6/), [SQLAlchemy 2.0.36](https://pypi.org/project/SQLAlchemy/2.0.36/), [PyYAML 6.0.2](https://pypi.org/project/PyYAML/6.0.2/), [jsonschema 4.23.0](https://pypi.org/project/jsonschema/4.23.0/), [openpyxl 3.1.5](https://pypi.org/project/openpyxl/3.1.5/), [h11 0.16.0](https://pypi.org/project/h11/0.16.0/), [pytest 8.3.4](https://pypi.org/project/pytest/8.3.4/) для тестов |
| BSD-3-Clause | [Uvicorn 0.34.0](https://pypi.org/project/uvicorn/0.34.0/), [Jinja2 3.1.5](https://pypi.org/project/Jinja2/3.1.5/), [ItsDangerous 2.2.0](https://pypi.org/project/itsdangerous/2.2.0/), [HTTPX 0.28.1](https://pypi.org/project/httpx/0.28.1/), [Click 8.5.0](https://pypi.org/project/click/8.5.0/) |
| BSD-3-Clause с дополнительными уведомлениями для заимствованного кода | [Passlib 1.7.4](https://pypi.org/project/passlib/1.7.4/), см. полный файл LICENSE пакета |
| BSD-2-Clause | [PySNMP 7.1.27](https://pypi.org/project/pysnmp/7.1.27/) |
| Apache-2.0 | [bcrypt 4.0.1](https://pypi.org/project/bcrypt/4.0.1/), [python-multipart 0.0.20](https://pypi.org/project/python-multipart/0.0.20/) |
| Apache-2.0 или BSD-3-Clause | [cryptography 46.0.5](https://pypi.org/project/cryptography/46.0.5/) |
| ISC | [dnspython 2.8.0](https://pypi.org/project/dnspython/2.8.0/) |
| LGPL-3.0-or-later | [ldap3 2.9.1](https://pypi.org/project/ldap3/2.9.1/) |

Код также импортирует [Starlette](https://pypi.org/project/starlette/) (BSD-3-Clause), [Pydantic](https://pypi.org/project/pydantic/) и [referencing](https://pypi.org/project/referencing/) (MIT). Их версии отдельно не закреплены. Дополнительные пакеты Uvicorn и другие косвенные зависимости имеют собственные лицензии.

При поставке готового окружения приложите тексты лицензий и обязательные уведомления фактически включённых версий, в том числе для встроенных библиотек. Для ldap3 сохраните возможность замены библиотеки совместимой изменённой версией и отладки таких изменений, приложите тексты GPL и [LGPL](https://www.gnu.org/licenses/lgpl-3.0.en.html) и обеспечьте доступ к исходному коду библиотеки в предусмотренной лицензией форме.

## Внешние программы

- **OpenVPN Community Edition** и **Easy-RSA 3** вызываются через [vpnctl](deploy/vpnctl). Основная лицензия обеих программ — GPLv2. Для отдельных частей и исключений действуют [условия OpenVPN](https://github.com/OpenVPN/openvpn/blob/master/COPYING) и [условия Easy-RSA](https://github.com/OpenVPN/easy-rsa/blob/master/COPYING.md) соответствующего выпуска. Права на [товарные знаки OpenVPN](https://openvpn.net/legal/) не предоставляются.
- **Nmap** устанавливается отдельно. [Установщик](deploy/install-openvpn-web.sh) проверяет его наличие, [модуль диагностики](netctl/nmap/runner.py) запускает вспомогательный скрипт и разбирает XML, [модуль идентификации](netctl/fingerprint/oui.py) читает базу MAC-префиксов. Проверьте лицензию конкретной версии и применимость [раздела 3 NPSL](https://svn.nmap.org/nmap/LICENSE) к выбранной поставке. При необходимости получите [коммерческую лицензию Nmap](https://nmap.org/oem/).
- **Ansible Core** используется при развёртывании рабочих мест. Лицензия [ansible-core](https://github.com/ansible/ansible/blob/devel/COPYING) — GPL-3.0-or-later. Встроенные в процесс Ansible [обработчики событий](deploy/alt-linux/ansible/callback_plugins/) и [фильтры](deploy/alt-linux/ansible/filter_plugins/) исключены из области действия корневого LICENSE до определения условий их отдельного распространения.

Перечень охватывает основные компоненты проекта. Для распространяемой сборки применяются условия каждого включённого в неё компонента.
