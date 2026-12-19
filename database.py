import hmac
import json
import os
import re
import sqlite3
import threading
from datetime import date, datetime, timedelta
import pyodbc
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE_DIR, 'db_config.json')

_ENGINE_LOCK = threading.Lock()
_ACTIVE_ENGINE = None
_FALLBACK_REASON = None


def reset_engine_cache():
    """Reset cached database engine selection (useful for tests or config reloads)."""
    global _ACTIVE_ENGINE, _FALLBACK_REASON
    with _ENGINE_LOCK:
        _ACTIVE_ENGINE = None
        _FALLBACK_REASON = None


def load_db_config():
    """Load database connection configuration from db_config.json with env overrides."""
    config = {
        'engine': 'auto',
        'sqlite_path': 'archive.db',
        'server': 'localhost',
        'port': '',
        'database': 'ArchiveDB',
        'username': 'sa',
        'password': '',
        'driver': '',
        'trust_server_certificate': True,
    }
    if os.path.exists(CONFIG_PATH):
        with open(CONFIG_PATH, 'r', encoding='utf-8') as f:
            file_cfg = json.load(f)
            if isinstance(file_cfg, dict):
                config.update(file_cfg)

    env_map = {
        'engine': 'ARCHIVE_DB_ENGINE',
        'sqlite_path': 'ARCHIVE_SQLITE_PATH',
        'server': 'ARCHIVE_SQL_SERVER',
        'port': 'ARCHIVE_SQL_PORT',
        'database': 'ARCHIVE_SQL_DB',
        'username': 'ARCHIVE_SQL_USER',
        'password': 'ARCHIVE_SQL_PASSWORD',
        'driver': 'ARCHIVE_SQL_DRIVER',
    }
    for key, env_key in env_map.items():
        val = os.environ.get(env_key)
        if val is not None:
            config[key] = val

    config['engine'] = (config.get('engine') or 'auto').strip().lower()
    return config


def get_sqlite_path(config=None):
    """Resolve absolute path to the SQLite database file."""
    cfg = config or load_db_config()
    raw_path = (cfg.get('sqlite_path') or 'archive.db').strip()
    if os.path.isabs(raw_path):
        return raw_path
    return os.path.join(BASE_DIR, raw_path)


def pick_odbc_driver(preferred=''):
    """Select an installed SQL Server ODBC driver."""
    if preferred:
        return preferred
    installed = pyodbc.drivers()
    for candidate in (
        'ODBC Driver 18 for SQL Server',
        'ODBC Driver 17 for SQL Server',
        'SQL Server',
    ):
        if candidate in installed:
            return candidate
    if installed:
        for drv in installed:
            if 'sql server' in drv.lower():
                return drv
    raise RuntimeError(
        'لم يتم العثور على مشغل SQL Server ODBC. الرجاء تثبيت ODBC Driver 17 أو 18 for SQL Server.'
    )


def _validate_db_name(name):
    if not re.fullmatch(r'[A-Za-z0-9_]+', name or ''):
        raise ValueError(f'اسم قاعدة البيانات غير صالح: {name}')
    return name


def build_conn_str(config, database_name=None):
    """Build ODBC connection string for SQL Server."""
    driver = pick_odbc_driver((config.get('driver') or '').strip())
    server = (config.get('server') or 'localhost').strip()
    port = str(config.get('port') or '').strip()
    server_part = f'{server},{port}' if port else server
    db_name = database_name or _validate_db_name(config.get('database', 'ArchiveDB'))

    parts = [
        f'DRIVER={{{driver}}}',
        f'SERVER={server_part}',
        f'DATABASE={db_name}',
    ]

    username = (config.get('username') or '').strip()
    password = config.get('password') or ''
    if username:
        parts.append(f'UID={username}')
        parts.append(f'PWD={password}')
    else:
        parts.append('Trusted_Connection=yes')

    if config.get('trust_server_certificate', True):
        if '18' in driver:
            parts.append('Encrypt=yes')
            parts.append('TrustServerCertificate=yes')
        elif '17' in driver:
            parts.append('TrustServerCertificate=yes')

    return ';'.join(parts) + ';'


def _connect_sqlserver(config, database_name=None, autocommit=False, timeout=10):
    conn_str = build_conn_str(config, database_name=database_name)
    return pyodbc.connect(conn_str, autocommit=autocommit, timeout=timeout)


def _connect_sqlite(config, autocommit=False):
    db_path = get_sqlite_path(config)
    os.makedirs(os.path.dirname(db_path) or BASE_DIR, exist_ok=True)
    isolation = None if autocommit else ''
    conn = sqlite3.connect(db_path, timeout=10, isolation_level=isolation)
    conn.execute('PRAGMA foreign_keys = ON')
    return conn


def resolve_engine():
    """Determine and cache the active database engine ('sqlserver' or 'sqlite')."""
    global _ACTIVE_ENGINE, _FALLBACK_REASON
    with _ENGINE_LOCK:
        if _ACTIVE_ENGINE is not None:
            return _ACTIVE_ENGINE

        cfg = load_db_config()
        mode = cfg.get('engine', 'auto')
        if mode == 'sqlite':
            _ACTIVE_ENGINE = 'sqlite'
            _FALLBACK_REASON = None
            return _ACTIVE_ENGINE

        if mode == 'sqlserver':
            _ACTIVE_ENGINE = 'sqlserver'
            _FALLBACK_REASON = None
            return _ACTIVE_ENGINE

        # Auto mode: probe SQL Server briefly, otherwise fall back to local SQLite
        try:
            conn = _connect_sqlserver(cfg, database_name='master', autocommit=True, timeout=2)
            conn.close()
            _ACTIVE_ENGINE = 'sqlserver'
            _FALLBACK_REASON = None
        except Exception as exc:
            _ACTIVE_ENGINE = 'sqlite'
            _FALLBACK_REASON = str(exc)

        return _ACTIVE_ENGINE


def is_sqlite():
    return resolve_engine() == 'sqlite'


def get_engine_info():
    """Return active database engine metadata for UI diagnostics."""
    engine = resolve_engine()
    cfg = load_db_config()
    return {
        'engine': engine,
        'configured_mode': cfg.get('engine', 'auto'),
        'label': 'SQLite (قاعدة محلية)' if engine == 'sqlite' else 'SQL Server',
        'sqlite_file': os.path.basename(get_sqlite_path(cfg)) if engine == 'sqlite' else None,
        'fallback_reason': _FALLBACK_REASON,
    }


def get_db(database_name=None, autocommit=False):
    """Open a connection to the active database engine."""
    cfg = load_db_config()
    engine = resolve_engine()
    if engine == 'sqlite':
        return _connect_sqlite(cfg, autocommit=autocommit)
    return _connect_sqlserver(cfg, database_name=database_name, autocommit=autocommit)


def is_password_hashed(stored_password):
    if not stored_password:
        return False
    return stored_password.startswith('scrypt:') or stored_password.startswith('pbkdf2:')


def hash_password(plain_password):
    """Hash a password using Werkzeug's salted hash."""
    return generate_password_hash(str(plain_password))


def verify_password(stored_password, candidate_password):
    """Verify candidate password against stored hash or legacy plain-text password.

    Returns (is_valid, needs_rehash).
    """
    if not stored_password or candidate_password is None:
        return False, False
    if is_password_hashed(stored_password):
        return check_password_hash(stored_password, str(candidate_password)), False
    is_valid = hmac.compare_digest(str(stored_password), str(candidate_password))
    return is_valid, is_valid


def _serialize_value(val):
    if isinstance(val, datetime):
        return val.strftime('%Y-%m-%d %H:%M:%S')
    if isinstance(val, date):
        return val.strftime('%Y-%m-%d')
    return val


def row_to_dict(cursor, row):
    """Convert a database Row/tuple into a JSON-serializable dict."""
    if row is None:
        return None
    cols = [col[0] for col in cursor.description]
    return {col: _serialize_value(val) for col, val in zip(cols, row)}


def fetchall_dicts(cursor):
    """Convert all remaining cursor rows into a list of dicts."""
    if not cursor.description:
        return []
    cols = [col[0] for col in cursor.description]
    return [
        {col: _serialize_value(val) for col, val in zip(cols, row)}
        for row in cursor.fetchall()
    ]


def execute_insert_returning_id(cursor, sql_with_placeholder, params):
    """Execute an INSERT statement and return the generated integer ID.

    Use `{OUTPUT_ID}` right before `VALUES` in the SQL string.
    """
    if is_sqlite():
        sql = sql_with_placeholder.replace('{OUTPUT_ID}', '')
        cursor.execute(sql, params)
        return cursor.lastrowid
    sql = sql_with_placeholder.replace('{OUTPUT_ID}', 'OUTPUT INSERTED.id')
    cursor.execute(sql, params)
    return cursor.fetchone()[0]


def upsert_setting(cursor, key, value):
    """Insert or update a setting key in the active database."""
    if is_sqlite():
        cursor.execute(
            """
            INSERT INTO settings ([key], value) VALUES (?, ?)
            ON CONFLICT([key]) DO UPDATE SET value = excluded.value
            """,
            (key, str(value)),
        )
        return

    cursor.execute(
        """
        IF EXISTS (SELECT 1 FROM settings WHERE [key] = ?)
            UPDATE settings SET value = ? WHERE [key] = ?
        ELSE
            INSERT INTO settings ([key], value) VALUES (?, ?)
        """,
        (key, str(value), key, key, str(value)),
    )


def ensure_database_exists():
    """Create the target SQL Server database if it does not already exist."""
    if is_sqlite():
        return
    config = load_db_config()
    db_name = _validate_db_name(config.get('database', 'ArchiveDB'))
    conn = get_db(database_name='master', autocommit=True)
    try:
        cursor = conn.cursor()
        cursor.execute('SELECT database_id FROM sys.databases WHERE name = ?', (db_name,))
        if cursor.fetchone() is None:
            cursor.execute(f'CREATE DATABASE [{db_name}]')
    finally:
        conn.close()


def _create_tables_sqlite(cursor):
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            job TEXT NOT NULL,
            avatar TEXT DEFAULT NULL,
            update_permission INTEGER DEFAULT 0 NOT NULL,
            insert_permission INTEGER DEFAULT 0 NOT NULL,
            print_permission INTEGER DEFAULT 0 NOT NULL,
            users_permission INTEGER DEFAULT 0 NOT NULL,
            settings_permission INTEGER DEFAULT 0 NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS contacts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS outters (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            num INTEGER NOT NULL,
            year INTEGER NOT NULL,
            subject TEXT NOT NULL,
            contact_id INTEGER NOT NULL,
            send_date TEXT NOT NULL,
            reg_date TEXT NOT NULL,
            file_name TEXT,
            file_path TEXT,
            file_ext TEXT,
            file_size INTEGER DEFAULT 0,
            user_id INTEGER NOT NULL,
            notes TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (contact_id) REFERENCES contacts (id) ON DELETE RESTRICT,
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE RESTRICT,
            UNIQUE(num, year)
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS inners (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            num INTEGER NOT NULL,
            year INTEGER NOT NULL,
            recived_num TEXT NOT NULL,
            subject TEXT NOT NULL,
            contact_id INTEGER NOT NULL,
            msg_date TEXT NOT NULL,
            reg_date TEXT NOT NULL,
            file_name TEXT,
            file_path TEXT,
            file_ext TEXT,
            file_size INTEGER DEFAULT 0,
            user_id INTEGER NOT NULL,
            notes TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (contact_id) REFERENCES contacts (id) ON DELETE RESTRICT,
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE RESTRICT,
            UNIQUE(num, year)
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS settings (
            [key] TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NULL,
            action TEXT NOT NULL,
            details TEXT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')


def _create_tables_sqlserver(cursor):
    cursor.execute('''
        IF OBJECT_ID(N'dbo.users', N'U') IS NULL
        CREATE TABLE dbo.users (
            id INT IDENTITY(1,1) PRIMARY KEY,
            username NVARCHAR(150) UNIQUE NOT NULL,
            password NVARCHAR(255) NOT NULL,
            job NVARCHAR(150) NOT NULL,
            avatar NVARCHAR(500) NULL,
            update_permission INT DEFAULT 0 NOT NULL,
            insert_permission INT DEFAULT 0 NOT NULL,
            print_permission INT DEFAULT 0 NOT NULL,
            users_permission INT DEFAULT 0 NOT NULL,
            settings_permission INT DEFAULT 0 NOT NULL,
            created_at DATETIME2 DEFAULT GETDATE()
        )
    ''')
    cursor.execute('''
        IF OBJECT_ID(N'dbo.contacts', N'U') IS NULL
        CREATE TABLE dbo.contacts (
            id INT IDENTITY(1,1) PRIMARY KEY,
            name NVARCHAR(255) UNIQUE NOT NULL,
            created_at DATETIME2 DEFAULT GETDATE()
        )
    ''')
    cursor.execute('''
        IF OBJECT_ID(N'dbo.outters', N'U') IS NULL
        CREATE TABLE dbo.outters (
            id INT IDENTITY(1,1) PRIMARY KEY,
            num INT NOT NULL,
            year INT NOT NULL,
            subject NVARCHAR(MAX) NOT NULL,
            contact_id INT NOT NULL,
            send_date NVARCHAR(20) NOT NULL,
            reg_date NVARCHAR(20) NOT NULL,
            file_name NVARCHAR(500) NULL,
            file_path NVARCHAR(500) NULL,
            file_ext NVARCHAR(50) NULL,
            file_size BIGINT DEFAULT 0,
            user_id INT NOT NULL,
            notes NVARCHAR(MAX) NULL,
            created_at DATETIME2 DEFAULT GETDATE(),
            CONSTRAINT FK_outters_contact FOREIGN KEY (contact_id) REFERENCES dbo.contacts(id),
            CONSTRAINT FK_outters_user FOREIGN KEY (user_id) REFERENCES dbo.users(id),
            CONSTRAINT UQ_outters_num_year UNIQUE (num, year)
        )
    ''')
    cursor.execute('''
        IF OBJECT_ID(N'dbo.inners', N'U') IS NULL
        CREATE TABLE dbo.inners (
            id INT IDENTITY(1,1) PRIMARY KEY,
            num INT NOT NULL,
            year INT NOT NULL,
            recived_num NVARCHAR(150) NOT NULL,
            subject NVARCHAR(MAX) NOT NULL,
            contact_id INT NOT NULL,
            msg_date NVARCHAR(20) NOT NULL,
            reg_date NVARCHAR(20) NOT NULL,
            file_name NVARCHAR(500) NULL,
            file_path NVARCHAR(500) NULL,
            file_ext NVARCHAR(50) NULL,
            file_size BIGINT DEFAULT 0,
            user_id INT NOT NULL,
            notes NVARCHAR(MAX) NULL,
            created_at DATETIME2 DEFAULT GETDATE(),
            CONSTRAINT FK_inners_contact FOREIGN KEY (contact_id) REFERENCES dbo.contacts(id),
            CONSTRAINT FK_inners_user FOREIGN KEY (user_id) REFERENCES dbo.users(id),
            CONSTRAINT UQ_inners_num_year UNIQUE (num, year)
        )
    ''')
    cursor.execute('''
        IF OBJECT_ID(N'dbo.settings', N'U') IS NULL
        CREATE TABLE dbo.settings (
            [key] NVARCHAR(100) PRIMARY KEY,
            value NVARCHAR(MAX) NOT NULL
        )
    ''')
    cursor.execute('''
        IF OBJECT_ID(N'dbo.logs', N'U') IS NULL
        CREATE TABLE dbo.logs (
            id INT IDENTITY(1,1) PRIMARY KEY,
            user_id INT NULL,
            action NVARCHAR(255) NOT NULL,
            details NVARCHAR(MAX) NULL,
            created_at DATETIME2 DEFAULT GETDATE()
        )
    ''')


def init_db():
    """Initialize active database, tables, and default seed records."""
    ensure_database_exists()
    conn = get_db()
    try:
        cursor = conn.cursor()
        sqlite_mode = is_sqlite()

        if sqlite_mode:
            _create_tables_sqlite(cursor)
        else:
            _create_tables_sqlserver(cursor)
        conn.commit()

        # Seed default settings if missing
        default_settings = {
            'company_name': 'شركة المبرمج المحترف',
            'date_format': 'YYYY-MM-DD',
            'min_year': str(datetime.now().year - 10),
            'auto_backup': 'true',
            'backup_days': '365',
            'admin_name': 'admin',
        }
        for k, v in default_settings.items():
            if sqlite_mode:
                cursor.execute('INSERT OR IGNORE INTO settings ([key], value) VALUES (?, ?)', (k, v))
            else:
                cursor.execute(
                    '''
                    IF NOT EXISTS (SELECT 1 FROM settings WHERE [key] = ?)
                        INSERT INTO settings ([key], value) VALUES (?, ?)
                    ''',
                    (k, k, v),
                )
        conn.commit()

        # Seed default users if empty
        cursor.execute('SELECT COUNT(*) FROM users')
        if cursor.fetchone()[0] == 0:
            cursor.execute(
                '''
                INSERT INTO users (username, password, job, update_permission, insert_permission, print_permission, users_permission, settings_permission)
                VALUES (?, ?, ?, 1, 1, 1, 1, 1)
                ''',
                ('admin', hash_password('111'), 'مدير النظام'),
            )
            cursor.execute(
                '''
                INSERT INTO users (username, password, job, update_permission, insert_permission, print_permission, users_permission, settings_permission)
                VALUES (?, ?, ?, 0, 1, 1, 0, 0)
                ''',
                ('موظف الأرشيف', hash_password('1234'), 'مسؤول التوثيق والأرشفة'),
            )
            conn.commit()

        # Seed sample contacts if empty
        cursor.execute('SELECT COUNT(*) FROM contacts')
        if cursor.fetchone()[0] == 0:
            sample_contacts = [
                'وزارة التعليم العالي والبحث العلمي',
                'المصرف التجاري الوطني',
                'مصلحة الضرائب والرسوم',
                'الهيئة العامة للاتصالات وتقنية المعلومات',
                'شركة التقنية المتقدمة',
                'إدارة الشؤون القانونية والتوثيق',
            ]
            for name in sample_contacts:
                cursor.execute('INSERT INTO contacts (name) VALUES (?)', (name,))
            conn.commit()

        # Fetch valid seed contact/user IDs for sample correspondence
        if sqlite_mode:
            cursor.execute('SELECT id FROM users ORDER BY id ASC LIMIT 1')
        else:
            cursor.execute('SELECT TOP 1 id FROM users ORDER BY id ASC')
        first_user_row = cursor.fetchone()
        first_user_id = first_user_row[0] if first_user_row else 1

        cursor.execute('SELECT id FROM contacts ORDER BY id ASC')
        contact_ids = [r[0] for r in cursor.fetchall()]

        current_year = datetime.now().year
        today_str = datetime.now().strftime('%Y-%m-%d')

        cursor.execute('SELECT COUNT(*) FROM outters')
        if cursor.fetchone()[0] == 0 and contact_ids:
            c1 = contact_ids[0]
            c2 = contact_ids[1] if len(contact_ids) > 1 else contact_ids[0]
            cursor.execute(
                '''
                INSERT INTO outters (num, year, subject, contact_id, send_date, reg_date, user_id, notes)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ''',
                (1, current_year, 'إحالة التقرير الفني السنوي لتقنية المعلومات', c1, today_str, today_str, first_user_id, 'تم الإرسال بالبريد المضمون'),
            )
            cursor.execute(
                '''
                INSERT INTO outters (num, year, subject, contact_id, send_date, reg_date, user_id, notes)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ''',
                (2, current_year, 'طلب تسوية الحسابات البنكية لشهر يناير', c2, today_str, today_str, first_user_id, 'عاجل ومهم'),
            )
            conn.commit()

        cursor.execute('SELECT COUNT(*) FROM inners')
        if cursor.fetchone()[0] == 0 and contact_ids:
            c3 = contact_ids[2] if len(contact_ids) > 2 else contact_ids[0]
            c4 = contact_ids[3] if len(contact_ids) > 3 else contact_ids[0]
            cursor.execute(
                '''
                INSERT INTO inners (num, year, recived_num, subject, contact_id, msg_date, reg_date, user_id, notes)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''',
                (1, current_year, 'و/2026/45', 'كتاب بخصوص الإجراءات الضريبية الجديدة', c3, today_str, today_str, first_user_id, 'نسخة أصلية محفوظة'),
            )
            cursor.execute(
                '''
                INSERT INTO inners (num, year, recived_num, subject, contact_id, msg_date, reg_date, user_id, notes)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''',
                (2, current_year, 'هـ/889/ت', 'دعوة لحضور ملتقى التحول الرقمي والأرشفة الإلكترونية', c4, today_str, today_str, first_user_id, 'للعرض على المدير العام'),
            )
            conn.commit()
    finally:
        conn.close()


def get_next_num(table_name, year):
    """Calculate next sequential number for the given year (Num/Year)."""
    if table_name not in ('outters', 'inners'):
        raise ValueError('اسم جدول غير صالح')
    conn = get_db()
    try:
        cursor = conn.cursor()
        qualified = table_name if is_sqlite() else f'dbo.{table_name}'
        cursor.execute(f'SELECT COALESCE(MAX(num), 0) + 1 FROM {qualified} WHERE year = ?', (int(year),))
        return cursor.fetchone()[0]
    finally:
        conn.close()


def log_action(user_id, action, details=''):
    """Record an audit log entry without breaking the caller on failure."""
    try:
        conn = get_db()
        try:
            cursor = conn.cursor()
            cursor.execute(
                'INSERT INTO logs (user_id, action, details) VALUES (?, ?, ?)',
                (user_id, str(action)[:255], str(details or '')),
            )
            conn.commit()
        finally:
            conn.close()
    except Exception:
        pass


def get_logs(limit=100):
    """Fetch recent audit logs with username."""
    safe_limit = max(1, min(int(limit or 100), 500))
    conn = get_db()
    try:
        cursor = conn.cursor()
        if is_sqlite():
            cursor.execute(
                '''
                SELECT l.id, l.user_id, COALESCE(u.username, 'النظام') AS username,
                       l.action, l.details, l.created_at
                FROM logs l
                LEFT JOIN users u ON l.user_id = u.id
                ORDER BY l.id DESC
                LIMIT ?
                ''',
                (safe_limit,),
            )
        else:
            cursor.execute(
                f'''
                SELECT TOP {safe_limit} l.id, l.user_id, COALESCE(u.username, N'النظام') AS username,
                       l.action, l.details, l.created_at
                FROM logs l
                LEFT JOIN users u ON l.user_id = u.id
                ORDER BY l.id DESC
                '''
            )
        return fetchall_dicts(cursor)
    finally:
        conn.close()


def export_json_backup():
    """Export all archive tables as a JSON-serializable dict."""
    conn = get_db()
    try:
        cursor = conn.cursor()
        cursor.execute('SELECT [key], value FROM settings')
        settings_dict = {}
        for k, v in cursor.fetchall():
            if k == 'auto_backup':
                settings_dict[k] = (str(v).lower() == 'true')
            elif k in ('backup_days', 'min_year'):
                try:
                    settings_dict[k] = int(v)
                except ValueError:
                    settings_dict[k] = v
            else:
                settings_dict[k] = v

        cursor.execute('SELECT * FROM users ORDER BY id ASC')
        users = fetchall_dicts(cursor)

        cursor.execute('SELECT * FROM contacts ORDER BY id ASC')
        contacts = fetchall_dicts(cursor)

        cursor.execute('SELECT * FROM outters ORDER BY id ASC')
        outters = fetchall_dicts(cursor)

        cursor.execute('SELECT * FROM inners ORDER BY id ASC')
        inners = fetchall_dicts(cursor)

        return {
            'settings': settings_dict,
            'users': users,
            'contacts': contacts,
            'outters': outters,
            'inners': inners,
            'engine': resolve_engine(),
            'timestamp': datetime.now().isoformat(),
        }
    finally:
        conn.close()


def import_json_backup(data):
    """Restore JSON backup data into the active database inside a transaction."""
    if not isinstance(data, dict):
        raise ValueError('ملف النسخة الاحتياطية غير صالح')

    required_any = ('users', 'contacts', 'outters', 'inners', 'settings')
    if not any(k in data for k in required_any):
        raise ValueError('الملف لا يحتوي على بيانات منظومة الأرشيف المطلوبة')

    sqlite_mode = is_sqlite()
    conn = get_db(autocommit=False)
    try:
        cursor = conn.cursor()

        def tbl(name):
            return name if sqlite_mode else f'dbo.{name}'

        # Clear in FK-safe order
        if 'inners' in data:
            cursor.execute(f'DELETE FROM {tbl("inners")}')
        if 'outters' in data:
            cursor.execute(f'DELETE FROM {tbl("outters")}')
        if 'contacts' in data:
            cursor.execute(f'DELETE FROM {tbl("contacts")}')
        if 'users' in data:
            cursor.execute(f'DELETE FROM {tbl("users")}')

        if isinstance(data.get('settings'), dict):
            for k, v in data['settings'].items():
                val_str = 'true' if v is True else ('false' if v is False else str(v))
                upsert_setting(cursor, str(k), val_str)

        if isinstance(data.get('users'), list):
            has_ids = all(u.get('id') is not None for u in data['users'])
            if not sqlite_mode and has_ids and data['users']:
                cursor.execute('SET IDENTITY_INSERT dbo.users ON')
            for u in data['users']:
                is_admin = bool(u.get('is_admin'))
                upd = 1 if (is_admin or u.get('update_permission')) else 0
                ins = 1 if (is_admin or u.get('insert_permission')) else 0
                prt = 1 if (is_admin or u.get('print_permission')) else 0
                usr = 1 if (is_admin or u.get('users_permission')) else 0
                stg = 1 if (is_admin or u.get('settings_permission')) else 0
                raw_pw = u.get('password', '0000')
                stored_pw = raw_pw if is_password_hashed(raw_pw) else hash_password(raw_pw)
                if has_ids:
                    cursor.execute(
                        f'''
                        INSERT INTO {tbl("users")} (id, username, password, job, avatar, update_permission, insert_permission, print_permission, users_permission, settings_permission)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ''',
                        (int(u['id']), u['username'], stored_pw, u.get('job', 'موظف'), u.get('avatar'), upd, ins, prt, usr, stg),
                    )
                else:
                    cursor.execute(
                        f'''
                        INSERT INTO {tbl("users")} (username, password, job, avatar, update_permission, insert_permission, print_permission, users_permission, settings_permission)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ''',
                        (u['username'], stored_pw, u.get('job', 'موظف'), u.get('avatar'), upd, ins, prt, usr, stg),
                    )
            if not sqlite_mode and has_ids and data['users']:
                cursor.execute('SET IDENTITY_INSERT dbo.users OFF')

        if isinstance(data.get('contacts'), list):
            has_ids = all(c.get('id') is not None for c in data['contacts'])
            if not sqlite_mode and has_ids and data['contacts']:
                cursor.execute('SET IDENTITY_INSERT dbo.contacts ON')
            for c in data['contacts']:
                if has_ids:
                    cursor.execute(f'INSERT INTO {tbl("contacts")} (id, name) VALUES (?, ?)', (int(c['id']), c['name']))
                else:
                    cursor.execute(f'INSERT INTO {tbl("contacts")} (name) VALUES (?)', (c['name'],))
            if not sqlite_mode and has_ids and data['contacts']:
                cursor.execute('SET IDENTITY_INSERT dbo.contacts OFF')

        if isinstance(data.get('outters'), list):
            has_ids = all(o.get('id') is not None for o in data['outters'])
            if not sqlite_mode and has_ids and data['outters']:
                cursor.execute('SET IDENTITY_INSERT dbo.outters ON')
            for o in data['outters']:
                cols = (
                    int(o['num']),
                    int(o['year']),
                    o['subject'],
                    int(o['contact_id']),
                    o['send_date'],
                    o.get('reg_date') or o['send_date'],
                    o.get('file_name'),
                    o.get('file_path'),
                    o.get('file_ext'),
                    int(o.get('file_size') or 0),
                    int(o.get('user_id') or 1),
                    o.get('notes'),
                )
                if has_ids:
                    cursor.execute(
                        f'''
                        INSERT INTO {tbl("outters")} (id, num, year, subject, contact_id, send_date, reg_date, file_name, file_path, file_ext, file_size, user_id, notes)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ''',
                        (int(o['id']),) + cols,
                    )
                else:
                    cursor.execute(
                        f'''
                        INSERT INTO {tbl("outters")} (num, year, subject, contact_id, send_date, reg_date, file_name, file_path, file_ext, file_size, user_id, notes)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ''',
                        cols,
                    )
            if not sqlite_mode and has_ids and data['outters']:
                cursor.execute('SET IDENTITY_INSERT dbo.outters OFF')

        if isinstance(data.get('inners'), list):
            has_ids = all(i.get('id') is not None for i in data['inners'])
            if not sqlite_mode and has_ids and data['inners']:
                cursor.execute('SET IDENTITY_INSERT dbo.inners ON')
            for i in data['inners']:
                cols = (
                    int(i['num']),
                    int(i['year']),
                    i['recived_num'],
                    i['subject'],
                    int(i['contact_id']),
                    i['msg_date'],
                    i.get('reg_date') or i['msg_date'],
                    i.get('file_name'),
                    i.get('file_path'),
                    i.get('file_ext'),
                    int(i.get('file_size') or 0),
                    int(i.get('user_id') or 1),
                    i.get('notes'),
                )
                if has_ids:
                    cursor.execute(
                        f'''
                        INSERT INTO {tbl("inners")} (id, num, year, recived_num, subject, contact_id, msg_date, reg_date, file_name, file_path, file_ext, file_size, user_id, notes)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ''',
                        (int(i['id']),) + cols,
                    )
                else:
                    cursor.execute(
                        f'''
                        INSERT INTO {tbl("inners")} (num, year, recived_num, subject, contact_id, msg_date, reg_date, file_name, file_path, file_ext, file_size, user_id, notes)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ''',
                        cols,
                    )
            if not sqlite_mode and has_ids and data['inners']:
                cursor.execute('SET IDENTITY_INSERT dbo.inners OFF')

        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def run_auto_backup_if_due(backup_dir):
    """Create a daily automatic backup in backup_dir when enabled and prune old backups."""
    os.makedirs(backup_dir, exist_ok=True)
    conn = get_db()
    try:
        cursor = conn.cursor()
        cursor.execute('SELECT [key], value FROM settings')
        raw = {r[0]: r[1] for r in cursor.fetchall()}
    finally:
        conn.close()

    if str(raw.get('auto_backup', 'true')).lower() != 'true':
        return None

    try:
        retention_days = max(1, int(raw.get('backup_days', 365)))
    except (TypeError, ValueError):
        retention_days = 365

    today_str = datetime.now().strftime('%Y-%m-%d')
    target_file = os.path.join(backup_dir, f'auto_backup_{today_str}.json')
    created_path = None
    if not os.path.exists(target_file):
        payload = export_json_backup()
        with open(target_file, 'w', encoding='utf-8') as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
        created_path = target_file

    cutoff = datetime.now() - timedelta(days=retention_days)
    for name in os.listdir(backup_dir):
        if name.startswith('auto_backup_') and name.endswith('.json'):
            full = os.path.join(backup_dir, name)
            try:
                if datetime.fromtimestamp(os.path.getmtime(full)) < cutoff:
                    os.remove(full)
            except OSError:
                pass

    return created_path


if __name__ == '__main__':
    init_db()
    info = get_engine_info()
    print('Database initialized successfully:', info)
