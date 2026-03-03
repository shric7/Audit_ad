#!/usr/bin/env python3
"""
Скрипт для мониторинга истечения паролей пользователей Active Directory,
отправки уведомлений и блокировки учётных записей при истечении срока.
автор mailshric@gmail.com
"""

import logging
import sys
from datetime import datetime, timedelta
from ldap3 import Server, Connection, ALL, MODIFY_REPLACE
from ldap3.core.exceptions import LDAPException, LDAPBindError
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.utils import formataddr
from email.header import Header

# ==================== КОНФИГУРАЦИЯ ====================
# Укажите здесь свои параметры подключения
# Почтовый сервер (SMTP)
SMTP_SERVER = '***'
SMTP_USER = '***'
SMTP_PASSWORD = '***'
FROM_ADDR = '***'
# Отображаемое имя отправителя (будет показано в поле "От")
DISPLAY_NAME = "Техническая поддержка"
# Сервер Active Directory (LDAP)
LDAP_SERVER = '***'
LDAP_USER = '***'          # Или user@domain.com
LDAP_PASSWORD = '***'
# Корень домена (для получения параметров)
DOMAIN_BASE_DN = 'DC=***,DC=ru'
# Где искать пользователей (можно указать конкретное OU или оставить как DOMAIN_BASE_DN)
USERS_SEARCH_BASE = 'OU=users,DC=***,DC=ru'
# Дополнительные настройки
USE_SSL = False                           # True для LDAPS, False для STARTTLS
DEBUG = True                              # Включить отладку (детальные логи)
# Тестовый режим (True – только сбор статистики и отчёт админу, False – реальные действия)
TEST_MODE = False   # установите False, когда будете готовы к работе
# Адрес администратора для получения отчёта (в тестовом режиме)
ADMIN_EMAIL = '***'   # замените на реальный адрес администратора
# Темы писем (можно редактировать без изменения основного кода)
SUBJECT_14_DAYS = "Напоминание: требуется смена пароля. Осталось {days} дней до истечения пароля"
SUBJECT_7_DAYS = "Важно: осталось  {days} дней до истечения пароля"
SUBJECT_1TO6_DAYS = "Срочно: осталось {days} дней до истечения пароля"
SUBJECT_0_DAYS = "Учетная запись заблокирована"
SUBJECT_EXPIRED = "Требуется заявка на разблокировку учетной записи. Ваша учётная запись заблокирована (просрочено {days} дн.)"
# ======================================================
# Константы для работы с Active Directory
UF_ACCOUNTDISABLE = 0x0002
UF_DONT_EXPIRE_PASSWD = 0x10000
LDAP_EPOCH = datetime(1601, 1, 1)
HUNDRED_NS_INTERVALS_PER_SECOND = 10**7
# Тела писем (можно использовать HTML)
BODY_14_DAYS = """
<html>
<head>
    <meta charset="UTF-8">
</head>
<body style="font-family: Arial, sans-serif; line-height: 1.6; color: #333; max-width: 600px; margin: 0 auto; padding: 20px; border: 1px solid #ddd; border-radius: 8px;">
    <h2 style="color: #2c3e50; border-bottom: 2px solid #3498db; padding-bottom: 10px;">Уведомление об истечении срока пароля</h2>
    <p>Здравствуйте!</p>
    <p>Срок действия Вашего пароля истекает через <strong style="color: #e74c3c;">{days} дней</strong>.</p>
    <p>Пожалуйста, смените пароль заранее, чтобы избежать блокировки учетной записи.</p>
    <p style="background-color: #f8f9fa; padding: 10px; border-left: 4px solid #dc3545;">
        <strong>Важно:</strong> После блокировки восстановление доступа возможно только по заявке в сервис-деск 
        <strong>с приложением объяснительной записки на имя Генерального директора.</strong>
    </p>
    <p><strong>Как сменить пароль:</strong></p>
    <ul style="background-color: #f1f1f1; padding: 15px 30px; border-radius: 5px;">
        <li><kbd style="background: #eee; padding: 2px 5px; border-radius: 3px;">Ctrl + Alt + Delete</kbd> → «Сменить пароль»</li>
        <li>При удалённой работе — корпоративный портал самообслуживания</li>
    </ul>
    <p style="font-style: italic; color: #555;">Если пароль уже обновлён — проигнорируйте это сообщение.</p>
    <hr style="border: 0; border-top: 1px solid #ccc; margin: 20px 0;">
    <p style="color: #777; font-size: 0.9em;">С уважением,<br>Служба технической поддержки</p>
</body>
</html>
"""


BODY_7_DAYS = """
<html>
<head>
    <meta charset="UTF-8">
</head>
<body style="font-family: Arial, sans-serif; line-height: 1.6; color: #333; max-width: 600px; margin: 0 auto; padding: 20px; border: 1px solid #ddd; border-radius: 8px;">
    <h2 style="color: #2c3e50; border-bottom: 2px solid #3498db; padding-bottom: 10px;">Уведомление об истечении срока пароля</h2>
    <p>Здравствуйте!</p>
    <p>Срок действия Вашего корпоративного пароля истекает через <strong style="color: #e74c3c;">{days} дней</strong>.</p>
    <p>Чтобы избежать блокировки и необходимости предоставления <strong>объяснительной записки на имя Генерального директора,</strong> обновите пароль заблаговременно.</p>
    <p><strong>Инструкция по смене:</strong></p>
    <ul style="background-color: #f1f1f1; padding: 15px 30px; border-radius: 5px;">
        <li><kbd style="background: #eee; padding: 2px 5px; border-radius: 3px;">Ctrl + Alt + Delete</kbd> → «Сменить пароль»</li>
        <li>Портал самообслуживания — при удалённой работе</li>
    </ul>
    <p style="font-style: italic; color: #555;">Если пароль уже обновлён — игнорируйте это сообщение.</p>
    <hr style="border: 0; border-top: 1px solid #ccc; margin: 20px 0;">
    <p style="color: #777; font-size: 0.9em;">С уважением,<br>Служба технической поддержки</p>
</body>
</html>
"""


BODY_1TO6_DAYS = """
<html>
<head>
    <meta charset="UTF-8">
</head>
<body style="font-family: Arial, sans-serif; line-height: 1.6; color: #333; max-width: 600px; margin: 0 auto; padding: 20px; border: 1px solid #ddd; border-radius: 8px;">
    <h2 style="color: #2c3e50; border-bottom: 2px solid #3498db; padding-bottom: 10px;">Срочное уведомление об истечении пароля</h2>
    <p>Здравствуйте!</p>
    <p>Срок действия Вашего пароля истекает через <strong style="color: #e74c3c;">{days} дней</strong>.</p>
    <p>Если пароль не будет изменён — <strong>учётная запись будет автоматически заблокирована.</strong></p>
    <p style="background-color: #f8f9fa; padding: 10px; border-left: 4px solid #dc3545;">
        <strong>Важно:</strong> Разблокировка выполняется только <strong>по заявке с приложением объяснительной записки на имя Генерального директора.</strong>
    </p>
    <p><strong>Обновите пароль сегодня:</strong></p>
    <ul style="background-color: #f1f1f1; padding: 15px 30px; border-radius: 5px;">
        <li><kbd style="background: #eee; padding: 2px 5px; border-radius: 3px;">Ctrl + Alt + Delete</kbd> → «Сменить пароль»</li>
        <li>Портал самообслуживания — при удалённой работе</li>
    </ul>
    <hr style="border: 0; border-top: 1px solid #ccc; margin: 20px 0;">
    <p style="color: #777; font-size: 0.9em;">С уважением,<br>Служба технической поддержки</p>
</body>
</html>
"""

BODY_0_DAYS  = """
<html>
<head>
    <meta charset="UTF-8">
</head>
<body style="font-family: Arial, sans-serif; line-height: 1.6; color: #333; max-width: 600px; margin: 0 auto; padding: 20px; border: 1px solid #ddd; border-radius: 8px;">
    <h2 style="color: #2c3e50; border-bottom: 2px solid #e74c3c; padding-bottom: 10px;">Учетная запись заблокирована</h2>
    <p>Здравствуйте!</p>
    <p>Срок действия Вашего пароля <strong>истёк</strong>, учётная запись заблокирована.</p>
    <p><strong>Для восстановления доступа необходимо:</strong></p>
    <ol style="background-color: #f8f9fa; padding: 15px 30px; border-radius: 5px;">
        <li>Подать заявку в сервис-деск</li>
        <li>Приложить <strong>объяснительную записку на имя Генерального директора</strong></li>
        <li>Дождаться утверждения</li>
    </ol>
    <p style="background-color: #f1f1f1; padding: 10px; border-left: 4px solid #3498db;">
        После одобрения будет установлен временный пароль с обязательной сменой при входе.
    </p>
    <hr style="border: 0; border-top: 1px solid #ccc; margin: 20px 0;">
    <p style="color: #777; font-size: 0.9em;">С уважением,<br>Служба технической поддержки</p>
</body>
</html>
"""

BODY_EXPIRED = """
<html>
<head>
    <meta charset="UTF-8">
</head>
<body style="font-family: Arial, sans-serif; line-height: 1.6; color: #333; max-width: 600px; margin: 0 auto; padding: 20px; border: 1px solid #ddd; border-radius: 8px;">
    <h2 style="color: #2c3e50; border-bottom: 2px solid #e74c3c; padding-bottom: 10px;">Учетная запись заблокирована</h2>
    <p>Здравствуйте!</p>
    <p>Доступ к Вашей учетной записи остаётся заблокированным.</p>
    <p><strong>Для восстановления Вам необходимо:</strong></p>
    <ul style="background-color: #f8f9fa; padding: 15px 30px; border-radius: 5px;">
        <li>Создать заявку в сервис-деск</li>
        <li>Приложить <strong>объяснительную записку на имя Генерального директора</strong></li>
        <li>Дождаться утверждения</li>
    </ul>
    <p style="background-color: #f1f1f1; padding: 10px; border-left: 4px solid #3498db;">
        <strong>Важно:</strong> Мы не сможем выполнить разблокировку без объяснительной.
    </p>
    <hr style="border: 0; border-top: 1px solid #ccc; margin: 20px 0;">
    <p style="color: #777; font-size: 0.9em;">С уважением,<br>Служба технической поддержки</p>
</body>
</html>
"""

# Аналогично для других случаев, используя переменную <b>{days}</b>

# Функционал работы с логированием при включении DEBUG = True
logging.basicConfig(level=logging.DEBUG if DEBUG else logging.INFO,
                    format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# Функция работы с датой
def ldap_timestamp_to_datetime(timestamp):
    """
    Преобразует 100-нс timestamp LDAP (с 1601-01-01) в datetime.
    Если timestamp уже является datetime, проверяем, не является ли он 1601-01-01.
    Возвращает None для эпохи (пароль никогда не устанавливался).
    """
    if timestamp is None:
        return None
    # Если это уже datetime
    if isinstance(timestamp, datetime):
        # Проверяем, не равна ли дата 1601-01-01 (эпоха)
        if timestamp.year == 1601 and timestamp.month == 1 and timestamp.day == 1:
            return None
        return timestamp
    # Если это число 0
    if timestamp == 0:
        return None
    # Иначе считаем, что это число (LDAP timestamp)
    seconds = timestamp // HUNDRED_NS_INTERVALS_PER_SECOND
    dt = LDAP_EPOCH + timedelta(seconds=seconds)
    # Проверяем, не равна ли полученная дата эпохе (может быть из-за малых чисел)
    if dt.year == 1601 and dt.month == 1 and dt.day == 1:
        return None
    return dt

# Функция получения срока действия пароля
def get_domain_max_pwd_age(conn, base_dn):
    conn.search(search_base=base_dn, search_filter='(objectClass=domain)',
                search_scope='BASE', attributes=['maxPwdAge'])
    if not conn.entries:
        logger.error("Не удалось найти объект домена")
        return None
    domain_entry = conn.entries[0]
    max_pwd_age = domain_entry.maxPwdAge.value
    logger.debug(f"Сырое значение maxPwdAge: {max_pwd_age} (тип {type(max_pwd_age)})")
    if max_pwd_age is None:
        return None
    # Если это timedelta, возвращаем количество дней (с дробной частью)
    if isinstance(max_pwd_age, timedelta):
        return max_pwd_age.total_seconds() / 86400.0
    # Иначе это число (случай, если библиотека вернула raw)
    if max_pwd_age == 0 or max_pwd_age == 0x8000000000000000:
        logger.info("Пароли в домене не истекают")
        return None
    intervals = abs(max_pwd_age)
    seconds = intervals / HUNDRED_NS_INTERVALS_PER_SECOND
    days = seconds / 86400.0
    return days

# Функция получения пользователей
def get_users(conn, base_dn):
    """
    Возвращает список реальных пользователей (не компьютеров) с активными учётными записями,
    у которых пароль ограничен по сроку.
    """
    # Флаги
    UF_ACCOUNTDISABLE = 0x0002
    UF_DONT_EXPIRE_PASSWD = 0x10000

    # LDAP-фильтр: objectClass=user, не компьютер, не заблокирован, пароль не бессрочный
    search_filter = (
        '(&(objectClass=user)'
        '(!(objectClass=computer))'
        '(!(userAccountControl:1.2.840.113556.1.4.803:=%d))'
        '(!(userAccountControl:1.2.840.113556.1.4.803:=%d))'
        ')' % (UF_ACCOUNTDISABLE, UF_DONT_EXPIRE_PASSWD)
    )

    attributes = ['distinguishedName', 'userPrincipalName', 'mail', 'pwdLastSet',
                  'userAccountControl', 'description']
    try:
        conn.search(search_base=base_dn, search_filter=search_filter,
                    attributes=attributes)
    except LDAPException as e:
        logger.error("Ошибка поиска пользователей: %s", e)
        return []
    return conn.entries

# Функция получения срока действия пароля у пользователя
def user_password_expiry_info(user_entry, max_pwd_age_days):
    uac = user_entry.userAccountControl.value
    if uac & UF_DONT_EXPIRE_PASSWD:
        logger.debug("Пользователь %s: пароль не истекает", user_entry.entry_dn)
        return None, None, None
    pwd_last_set = user_entry.pwdLastSet.value
    if pwd_last_set == 0 or pwd_last_set is None:
        logger.debug("Пользователь %s: пароль никогда не устанавливался", user_entry.entry_dn)
        return None, None, None
    if max_pwd_age_days is None:
        return None, None, None
    pwd_set_date = ldap_timestamp_to_datetime(pwd_last_set)
    if pwd_set_date is None:
        return None, None, None

    # Приводим max_pwd_age_days к числу дней, если это timedelta
    if isinstance(max_pwd_age_days, timedelta):
        age_days = max_pwd_age_days.days
    else:
        age_days = max_pwd_age_days
    expiry_date = pwd_set_date + timedelta(days=age_days)
    now = datetime.now(pwd_set_date.tzinfo)
    days_left = (expiry_date - now).days
    return expiry_date, days_left, pwd_set_date

# Функция отправке почты
def send_email(to_addr, subject, body, is_html=True):
    """Отправляет email через SMTP. Если is_html=True, отправляет как HTML."""
    try:
        msg = MIMEMultipart()
        # Формируем поле From с отображаемым именем
        #msg['From'] = f"{DISPLAY_NAME} <{FROM_ADDR}>"
        msg['From'] = formataddr((str(Header(DISPLAY_NAME, 'utf-8')), FROM_ADDR))
        msg['To'] = to_addr
        msg['Subject'] = subject

        if is_html:
            msg.attach(MIMEText(body, 'html', 'utf-8'))
        else:
            msg.attach(MIMEText(body, 'plain', 'utf-8'))

        with smtplib.SMTP(SMTP_SERVER) as server:
            server.starttls()
            server.login(SMTP_USER, SMTP_PASSWORD)
            server.send_message(msg)
        logger.info("Письмо отправлено на %s: тема '%s'", to_addr, subject)
    except Exception as e:
        logger.error("Ошибка отправки письма на %s: %s", to_addr, e)

# Функция формирования отчета администратору
def format_test_report(users_14, users_7, users_1to6, users_expired, max_age_days):
    # Если max_age_days - timedelta, преобразуем в число дней
    if isinstance(max_age_days, timedelta):
        max_age_days = max_age_days.days
    # Если вдруг отрицательное – делаем положительным (на всякий случай)
    if max_age_days < 0:
        max_age_days = abs(max_age_days)
    lines = []
    lines.append("ОТЧЁТ ТЕСТОВОГО РЕЖИМА ПРОВЕРКИ ПАРОЛЕЙ")
    lines.append(f"Дата и время: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append(f"Максимальный срок действия пароля в домене: {max_age_days:.1f} дней")
    # ... остальная часть функции без изменений
    lines.append("")
    def format_date(dt):
        return dt.strftime('%Y-%m-%d') if dt else 'неизвестно'
    lines.append("Пользователи, у которых осталось 14 дней:")
    if users_14:
        for name, email, days, pwd_date, exp_date in users_14:
            lines.append(f"  - {name} ({email if email else 'нет email'}) – осталось {days} дн., последняя смена: {format_date(pwd_date)}, истекает: {format_date(exp_date)}")
    else:
        lines.append("  (нет)")
    lines.append("")
    lines.append("Пользователи, у которых осталось 7 дней:")
    if users_7:
        for name, email, days, pwd_date, exp_date in users_7:
            lines.append(f"  - {name} ({email if email else 'нет email'}) – осталось {days} дн., последняя смена: {format_date(pwd_date)}, истекает: {format_date(exp_date)}")
    else:
        lines.append("  (нет)")
    lines.append("")
    lines.append("Пользователи, у которых осталось от 1 до 6 дней:")
    if users_1to6:
        for name, email, days, pwd_date, exp_date in users_1to6:
            lines.append(f"  - {name} ({email if email else 'нет email'}) – осталось {days} дн., последняя смена: {format_date(pwd_date)}, истекает: {format_date(exp_date)}")
    else:
        lines.append("  (нет)")
    lines.append("")
    lines.append("Пользователи с истекшим сроком пароля (просрочено дней):")
    if users_expired:
        for name, email, expired_days, pwd_date, exp_date in users_expired:
            lines.append(f"  - {name} ({email if email else 'нет email'}) — просрочено {expired_days} дн., последняя смена: {format_date(pwd_date)}, истекал: {format_date(exp_date)}")
    else:
        lines.append("  (нет)")
    return "\n".join(lines)


def format_test_report_html(users_14, users_7, users_1to6, users_expired, max_age_days):
    """Формирует HTML-отчёт для администратора с таблицами по категориям"""
    from datetime import datetime

    def format_date(dt):
        return dt.strftime('%Y-%m-%d') if dt else 'неизвестно'

    # Базовая структура HTML
    html = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <style>
        body {{ font-family: Arial, sans-serif; line-height: 1.6; color: #333; margin: 20px; }}
        h1 {{ color: #2c3e50; border-bottom: 2px solid #3498db; padding-bottom: 5px; }}
        h2 {{ color: #2c3e50; margin-top: 25px; }}
        table {{ border-collapse: collapse; width: 100%; margin-bottom: 20px; }}
        th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
        th {{ background-color: #f2f2f2; }}
        .none {{ font-style: italic; color: #777; }}
        .expired {{ background-color: #ffe6e6; }}
        .footer {{ margin-top: 30px; font-size: 0.9em; color: #777; }}
    </style>
</head>
<body>
    <h1>ОТЧЁТ ТЕСТОВОГО РЕЖИМА ПРОВЕРКИ ПАРОЛЕЙ</h1>
    <p><strong>Дата и время:</strong> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
    <p><strong>Максимальный срок действия пароля в домене:</strong> {max_age_days:.1f} дней</p>
"""

    # Функция для печати таблицы по категории
    def print_category(title, users, extra_col=False, extra_header='Просрочено'):
        if not users:
            html_local = f"<h2>{title}</h2>\n<p class='none'>(нет)</p>\n"
            return html_local
        html_local = f"<h2>{title}</h2>\n<table>\n<thead><tr>"
        if extra_col:
            html_local += "<th>Имя</th><th>Email</th><th>Дней</th><th>Последняя смена</th><th>Истекает</th>"
        else:
            html_local += "<th>Имя</th><th>Email</th><th>Дней</th><th>Последняя смена</th><th>Истекает</th>"
        html_local += "</tr></thead>\n<tbody>\n"
        for rec in users:
            if extra_col:
                name, email, days, pwd_date, exp_date = rec
                # для просроченных days это положительное число дней просрочки, но в таблице используем его как есть
            else:
                name, email, days, pwd_date, exp_date = rec
            row_class = 'expired' if title.startswith('Просрочен') else ''
            html_local += f"<tr class='{row_class}'>"
            html_local += f"<td>{name}</td>"
            html_local += f"<td>{email if email else 'нет email'}</td>"
            html_local += f"<td>{days}</td>"
            html_local += f"<td>{format_date(pwd_date)}</td>"
            html_local += f"<td>{format_date(exp_date)}</td>"
            html_local += "</tr>\n"
        html_local += "</tbody>\n</table>\n"
        return html_local

    html += print_category("Пользователи, у которых осталось 14 дней", users_14)
    html += print_category("Пользователи, у которых осталось 7 дней", users_7)
    html += print_category("Пользователи, у которых осталось от 1 до 6 дней", users_1to6)
    html += print_category("Пользователи с истекшим сроком пароля (просрочено дней)", users_expired, extra_col=True)

    html += """
    <hr>
    <p class='footer'>Служебный отчёт сгенерирован автоматически.</p>
</body>
</html>
"""
    return html

# Функция блокировки пользователей
def disable_user(conn, user_dn, reason):
    """
    Блокирует учётную запись и добавляет причину в description.
    Возвращает True при успехе.
    """
    try:
        conn.search(search_base=user_dn, search_filter='(objectClass=user)',
                    attributes=['userAccountControl', 'description'], size_limit=1)
        if not conn.entries:
            logger.error("Пользователь %s не найден для блокировки", user_dn)
            return False
        entry = conn.entries[0]
        current_uac = entry.userAccountControl.value
        new_uac = current_uac | UF_ACCOUNTDISABLE
        current_desc = entry.description.value if entry.description.value else ''
        new_desc = current_desc + ('' if not current_desc else '\n') + reason
        conn.modify(user_dn, {
            'userAccountControl': [(MODIFY_REPLACE, [new_uac])],
            'description': [(MODIFY_REPLACE, [new_desc])]
        })
        if conn.result['result'] == 0:
            logger.info("Пользователь %s заблокирован. Причина: %s", user_dn, reason)
            return True
        else:
            logger.error("Ошибка модификации %s: %s", user_dn, conn.result)
            return False
    except Exception as e:
        logger.error("Исключение при блокировке %s: %s", user_dn, e)
        return False


def main():
    print("Скрипт запущен")
    logger.info("Скрипт запущен (лог)")
    # 1. Подключение к LDAP с отключением авто-перехода по рефералам
    server = Server(LDAP_SERVER, get_info=ALL, use_ssl=USE_SSL)
    try:
        conn = Connection(server, user=LDAP_USER, password=LDAP_PASSWORD,
                          auto_bind=True, auto_referrals=False)
        logger.info("Подключено к LDAP серверу %s", LDAP_SERVER)
    except LDAPBindError as e:
        logger.error("Ошибка аутентификации LDAP: %s", e)
        sys.exit(1)
    except LDAPException as e:
        logger.error("Ошибка подключения к LDAP: %s", e)
        sys.exit(1)

    # 2. Получаем maxPwdAge домена
    max_pwd_age_days = get_domain_max_pwd_age(conn, DOMAIN_BASE_DN)
    if max_pwd_age_days is None:
        logger.info("Пароли в домене не истекают. Завершение работы.")
        conn.unbind()
        sys.exit(0)

    # 3. Получаем список пользователей
    users = get_users(conn, USERS_SEARCH_BASE)
    logger.info("Найдено %d активных пользователей для проверки", len(users))
    # --- Для тестового режима: списки для сбора информации ---
    test_users_14 = []      # (имя, email, дней, дата смены, дата истечения)
    test_users_7 = []
    test_users_1to6 = []
    test_users_expired = []
    # -------------------------------------------------------

    for user in users:
        dn = user.entry_dn
        email = user.mail.value if user.mail.value else None
        upn = user.userPrincipalName.value if user.userPrincipalName.value else ''
        logger.debug("Обработка пользователя: %s (%s)", dn, upn)
        expiry_date, days_left, pwd_set_date = user_password_expiry_info(user, max_pwd_age_days)
        if expiry_date is None or days_left is None:
            continue
        logger.debug("Пользователь %s: осталось дней = %d", upn, days_left)
        display_name = upn if upn else dn
        if days_left == 14:
            if TEST_MODE:
                test_users_14.append((display_name, email, days_left, pwd_set_date, expiry_date))
            else:
                subject = SUBJECT_14_DAYS.format(days=days_left)
                body = BODY_14_DAYS.format(days=days_left)
                if email:
                    send_email(email, subject, body, is_html=True)  # если используете HTML
        elif days_left == 7:
            if TEST_MODE:
                test_users_7.append((display_name, email, days_left, pwd_set_date, expiry_date))
            else:
                subject = SUBJECT_7_DAYS.format(days=days_left)
                body = BODY_7_DAYS.format(days=days_left)
                if email:
                    send_email(email, subject, body, is_html=True)  # если используете HTML
        elif 1 <= days_left <= 6:
            if TEST_MODE:
                test_users_1to6.append((display_name, email, days_left, pwd_set_date, expiry_date))
            else:
                subject = SUBJECT_1TO6_DAYS.format(days=days_left)
                body = BODY_1TO6_DAYS.format(days=days_left)
                if email:
                    send_email(email, subject, body, is_html=True)  # если используете HTML                   
        elif days_left == 0:
            if TEST_MODE:
                test_users_expired.append((display_name, email, days_left, pwd_set_date, expiry_date))
            else:
                subject = SUBJECT_0_DAYS.format(days=days_left)
                body = BODY_0_DAYS.format(days=days_left)
                if email:
                    send_email(email, subject, body, is_html=True)  # если используете HTML                      
        elif days_left < 0:
           expired_days = -days_left
           if TEST_MODE:
               test_users_expired.append((display_name, email, expired_days, pwd_set_date, expiry_date))
           else:
               reason = f"Account locked due to password expiration on {datetime.now().strftime('%Y-%m-%d')}"
               if disable_user(conn, dn, reason):
                   subject = SUBJECT_EXPIRED.format(days=expired_days)
                   body = BODY_EXPIRED.format(days=expired_days)
                   if email:
                       send_email(email, subject, body)              
    # --- Если тестовый режим, отправляем отчёт администратору ---
    if TEST_MODE and ADMIN_EMAIL:
        report_body = format_test_report_html(test_users_14, test_users_7, test_users_1to6, test_users_expired, max_pwd_age_days)
        send_email(ADMIN_EMAIL, "Тестовый отчёт о состоянии паролей пользователей", report_body, is_html=True)
        logger.info("Тестовый отчёт отправлен администратору %s", ADMIN_EMAIL)
    elif TEST_MODE and not ADMIN_EMAIL:
        logger.warning("Тестовый режим включён, но ADMIN_EMAIL не указан. Отчёт не отправлен.")
    # ----------------------------------------------------------
    conn.unbind()
    logger.info("Обработка завершена")
    
if __name__ == '__main__':
    main()
    