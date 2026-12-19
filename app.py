import csv
import io
import json
import os
import re
import secrets
import sqlite3
import time
import uuid
import zipfile
from datetime import datetime
from functools import wraps
import pyodbc
from flask import Flask, g, jsonify, redirect, render_template, request, send_file, send_from_directory, session, url_for
import database

app = Flask(__name__, static_folder='.', static_url_path='')

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_BASE = os.path.join(BASE_DIR, 'uploads')
UPLOAD_OUTTERS = os.path.join(UPLOAD_BASE, 'outters')
UPLOAD_INNERS = os.path.join(UPLOAD_BASE, 'inners')
UPLOAD_AVATARS = os.path.join(UPLOAD_BASE, 'avatars')
BACKUP_DIR = os.path.join(BASE_DIR, 'backups')
SECRET_KEY_FILE = os.path.join(BASE_DIR, '.secret_key')

for d in [UPLOAD_BASE, UPLOAD_OUTTERS, UPLOAD_INNERS, UPLOAD_AVATARS, BACKUP_DIR]:
    os.makedirs(d, exist_ok=True)


def _load_or_create_secret_key():
    env_key = os.environ.get('ARCHIVE_SECRET_KEY')
    if env_key:
        return env_key
    if os.path.exists(SECRET_KEY_FILE):
        with open(SECRET_KEY_FILE, 'r', encoding='utf-8') as f:
            key = f.read().strip()
            if key:
                return key
    key = secrets.token_hex(32)
    with open(SECRET_KEY_FILE, 'w', encoding='utf-8') as f:
        f.write(key)
    return key


app.secret_key = _load_or_create_secret_key()

ALLOWED_EXTENSIONS = {'pdf', 'png', 'jpg', 'jpeg', 'gif', 'doc', 'docx', 'xls', 'xlsx', 'txt', 'zip', 'rar'}
ALLOWED_AVATAR_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'webp'}


def allowed_file(filename, allowed_exts=ALLOWED_EXTENSIONS):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in allowed_exts


def sanitize_display_filename(filename):
    """Preserve Unicode/Arabic characters while removing path separators and unsafe characters."""
    base = os.path.basename((filename or '').replace('\\', '/')).strip()
    cleaned = re.sub(r'[<>:"/\\|?*\x00-\x1f]', '_', base)
    return cleaned or 'file'


def _parse_optional_int(value, field_name='القيمة'):
    if value is None or str(value).strip() == '':
        return None, None
    try:
        return int(str(value).strip()), None
    except (TypeError, ValueError):
        return None, f'{field_name} يجب أن يكون رقماً صحيحاً'


def get_db():
    if 'db' not in g:
        g.db = database.get_db()
    return g.db


@app.teardown_appcontext
def close_db(error):
    db = g.pop('db', None)
    if db is not None:
        db.close()


@app.errorhandler(pyodbc.Error)
@app.errorhandler(sqlite3.Error)
def handle_sql_error(err):
    if request.is_json or request.path.startswith('/api/'):
        return jsonify({
            'success': False,
            'message': f'خطأ في الاتصال بقاعدة البيانات: {str(err)}'
        }), 500
    return f'خطأ في الاتصال بقاعدة البيانات: {str(err)}', 500


def _compute_is_admin(user):
    if not user:
        return False
    return user.get('username') == 'admin' or (
        bool(user.get('update_permission'))
        and bool(user.get('insert_permission'))
        and bool(user.get('print_permission'))
        and bool(user.get('users_permission'))
        and bool(user.get('settings_permission'))
    )


def _attach_file_url(row):
    if row is None:
        return None
    fp = row.get('file_path')
    row['file_data'] = '/' + fp.lstrip('/') if fp else None
    return row


def _attach_avatar_url(row):
    if row is None:
        return None
    av = row.get('avatar')
    row['avatar_url'] = '/' + av.lstrip('/') if av else None
    return row


def _get_settings_dict(cursor):
    cursor.execute('SELECT [key], value FROM settings')
    raw = {row[0]: row[1] for row in cursor.fetchall()}
    min_year_default = datetime.now().year - 10
    try:
        min_year = int(raw.get('min_year', min_year_default))
    except (TypeError, ValueError):
        min_year = min_year_default
    try:
        backup_days = int(raw.get('backup_days', 365))
    except (TypeError, ValueError):
        backup_days = 365
    return {
        'company_name': raw.get('company_name', 'شركة المبرمج المحترف'),
        'date_format': raw.get('date_format', 'YYYY-MM-DD'),
        'min_year': min_year,
        'auto_backup': str(raw.get('auto_backup', 'true')).lower() == 'true',
        'backup_days': backup_days,
        'admin_name': raw.get('admin_name', 'admin'),
    }


def _set_user_session(user):
    session['user_id'] = user['id']
    session['username'] = user['username']
    session['job'] = user['job']
    session['avatar'] = user.get('avatar')
    session['update_permission'] = bool(user['update_permission'])
    session['insert_permission'] = bool(user['insert_permission'])
    session['print_permission'] = bool(user['print_permission'])
    session['users_permission'] = bool(user['users_permission'])
    session['settings_permission'] = bool(user['settings_permission'])
    session['is_admin'] = _compute_is_admin(user)


def _session_user_dict():
    if 'user_id' not in session:
        return None
    av = session.get('avatar')
    return {
        'id': session.get('user_id'),
        'username': session.get('username'),
        'job': session.get('job'),
        'avatar': av,
        'avatar_url': '/' + av.lstrip('/') if av else None,
        'update_permission': bool(session.get('update_permission')),
        'insert_permission': bool(session.get('insert_permission')),
        'print_permission': bool(session.get('print_permission')),
        'users_permission': bool(session.get('users_permission')),
        'settings_permission': bool(session.get('settings_permission')),
        'is_admin': bool(session.get('is_admin')),
    }


def _save_uploaded_file(file_storage, target_dir, rel_subdir, prefix, allowed_exts=ALLOWED_EXTENSIONS):
    if not file_storage or not file_storage.filename:
        return None, None, None, 0
    orig_name = sanitize_display_filename(file_storage.filename)
    if not allowed_file(orig_name, allowed_exts=allowed_exts):
        raise ValueError(f'صيغة الملف غير مدعومة: {orig_name}')
    _, ext_with_dot = os.path.splitext(orig_name)
    file_ext = ext_with_dot.lstrip('.').lower()
    unique_name = f'{prefix}_{uuid.uuid4().hex[:8]}.{file_ext}' if file_ext else f'{prefix}_{uuid.uuid4().hex[:8]}'
    saved_path = os.path.join(target_dir, unique_name)
    file_storage.save(saved_path)
    file_path = os.path.join('uploads', rel_subdir, unique_name).replace('\\', '/')
    file_size = os.path.getsize(saved_path)
    return orig_name, file_path, file_ext, file_size


def _delete_local_file(file_path):
    if not file_path:
        return
    norm = file_path.replace('\\', '/').lstrip('/')
    if norm.startswith('uploads/'):
        full_path = os.path.join(UPLOAD_BASE, norm[len('uploads/'):])
    else:
        full_path = os.path.join(BASE_DIR, file_path)
    if os.path.exists(full_path):
        try:
            os.remove(full_path)
        except OSError:
            pass


def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            if request.is_json or request.path.startswith('/api/'):
                return jsonify({'success': False, 'message': 'يجب تسجيل الدخول أولاً'}), 401
            return redirect(url_for('login_page'))
        return f(*args, **kwargs)
    return decorated_function


def permission_required(perm_name):
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if 'user_id' not in session:
                if request.is_json or request.path.startswith('/api/'):
                    return jsonify({'success': False, 'message': 'يجب تسجيل الدخول أولاً'}), 401
                return redirect(url_for('login_page'))
            if not session.get('is_admin') and not session.get(perm_name):
                if request.is_json or request.path.startswith('/api/'):
                    return jsonify({'success': False, 'message': 'عذراً، ليس لديك صلاحية للقيام بهذا الإجراء'}), 403
                return render_template('unauthorized.html'), 403
            return f(*args, **kwargs)
        return decorated_function
    return decorator


@app.context_processor
def inject_system_info():
    settings_dict = {
        'company_name': 'شركة المبرمج المحترف',
        'date_format': 'YYYY-MM-DD',
    }
    try:
        db = get_db()
        cursor = db.cursor()
        settings_dict = _get_settings_dict(cursor)
    except Exception:
        pass
    return {
        'company_name': settings_dict.get('company_name', 'شركة المبرمج المحترف'),
        'date_format': settings_dict.get('date_format', 'YYYY-MM-DD'),
        'current_year': datetime.now().year,
        'user_session': session,
    }


# ----------------- Auth & Session Routes -----------------
@app.route('/login', methods=['GET', 'POST'])
@app.route('/login.html', methods=['GET', 'POST'])
def login_page():
    if request.method == 'GET':
        if 'user_id' in session:
            return redirect(url_for('dashboard_page'))
        return render_template('login.html')

    data = request.form if request.form else (request.get_json(silent=True) or {})
    username = (data.get('username') or '').strip()
    password = (data.get('password') or '').strip()

    failed_attempts = session.get('failed_attempts', 0)
    lock_until = session.get('lock_until', 0)
    if time.time() < lock_until:
        remaining = int(lock_until - time.time())
        return jsonify({
            'success': False,
            'message': f'تم قفل النظام مؤقتاً لتكرار المحاولات الخاطئة. الرجاء الانتظار {remaining} ثانية.'
        }), 429

    if not username or not password:
        return jsonify({'success': False, 'message': 'الرجاء إدخال اسم المستخدم وكلمة المرور'}), 400

    db = get_db()
    cursor = db.cursor()
    cursor.execute('SELECT * FROM users WHERE username = ?', (username,))
    user = database.row_to_dict(cursor, cursor.fetchone())

    is_valid, needs_rehash = database.verify_password(user['password'] if user else None, password)
    if user and is_valid:
        if needs_rehash:
            cursor.execute(
                'UPDATE users SET password = ? WHERE id = ?',
                (database.hash_password(password), user['id']),
            )
            db.commit()

        session['failed_attempts'] = 0
        session['lock_until'] = 0
        _set_user_session(user)
        database.log_action(user['id'], 'تسجيل الدخول', f"دخول المستخدم: {user['username']}")

        return jsonify({
            'success': True,
            'message': 'تم تسجيل الدخول بنجاح',
            'needs_password_change': (password == '0000'),
            'user': _session_user_dict(),
            'redirect': url_for('dashboard_page'),
        })

    failed_attempts += 1
    session['failed_attempts'] = failed_attempts
    database.log_action(None, 'محاولة دخول فاشلة', f'اسم المستخدم: {username} (المحاولة {failed_attempts})')
    if failed_attempts >= 3:
        session['lock_until'] = time.time() + 30
        return jsonify({'success': False, 'message': 'لقد استنفذت 3 محاولات خاطئة. تم قفل النظام لمدة 30 ثانية.'}), 429
    return jsonify({'success': False, 'message': f'بيانات الدخول غير صحيحة. المحاولة {failed_attempts} من 3.'}), 401


@app.route('/logout')
def logout():
    uid = session.get('user_id')
    uname = session.get('username')
    if uid:
        database.log_action(uid, 'تسجيل الخروج', f'خروج المستخدم: {uname}')
    session.clear()
    return redirect(url_for('login_page'))


@app.route('/api/public/settings', methods=['GET'])
def public_settings():
    db = get_db()
    cursor = db.cursor()
    settings_dict = _get_settings_dict(cursor)
    return jsonify({
        'success': True,
        'settings': {
            'company_name': settings_dict['company_name'],
            'date_format': settings_dict['date_format'],
            'min_year': settings_dict['min_year'],
        },
        'engine': database.get_engine_info(),
    })


@app.route('/api/auth/me', methods=['GET'])
def auth_me():
    user = _session_user_dict()
    if not user:
        return jsonify({'success': False, 'message': 'غير مسجل الدخول'}), 401
    db = get_db()
    cursor = db.cursor()
    settings_dict = _get_settings_dict(cursor)
    return jsonify({
        'success': True,
        'user': user,
        'settings': settings_dict,
        'engine': database.get_engine_info(),
    })


@app.route('/api/auth/change_password', methods=['POST'])
@login_required
def change_password():
    data = request.get_json(silent=True) or {}
    old_pass = (data.get('old_password') or '').strip()
    new_pass = (data.get('new_password') or '').strip()
    confirm_pass = (data.get('confirm_password') or '').strip()

    if not new_pass or new_pass != confirm_pass:
        return jsonify({'success': False, 'message': 'كلمة المرور الجديدة غير متطابقة أو فارغة'}), 400
    if new_pass == '0000':
        return jsonify({'success': False, 'message': 'لا يمكن استخدام كلمة المرور الافتراضية 0000'}), 400

    db = get_db()
    cursor = db.cursor()
    cursor.execute('SELECT password FROM users WHERE id = ?', (session['user_id'],))
    user = database.row_to_dict(cursor, cursor.fetchone())

    is_valid, _ = database.verify_password(user['password'] if user else None, old_pass)
    if not user or not is_valid:
        return jsonify({'success': False, 'message': 'كلمة المرور الحالية غير صحيحة'}), 400

    cursor.execute(
        'UPDATE users SET password = ? WHERE id = ?',
        (database.hash_password(new_pass), session['user_id']),
    )
    db.commit()
    database.log_action(session['user_id'], 'تغيير كلمة المرور', f"تم تغيير كلمة المرور للمستخدم {session.get('username')}")
    return jsonify({'success': True, 'message': 'تم تغيير كلمة المرور بنجاح'})


@app.route('/api/users/list_simple')
def list_simple_users():
    db = get_db()
    cursor = db.cursor()
    cursor.execute('SELECT id, username, job, avatar FROM users ORDER BY username ASC')
    users = [_attach_avatar_url(u) for u in database.fetchall_dicts(cursor)]
    return jsonify({'success': True, 'users': users})


# ----------------- Dashboard -----------------
@app.route('/')
@app.route('/index.html')
@login_required
def dashboard_page():
    return render_template('index.html')


@app.route('/api/dashboard/stats')
@login_required
def dashboard_stats():
    db = get_db()
    cursor = db.cursor()

    cursor.execute('SELECT COUNT(*) FROM outters')
    total_outters = cursor.fetchone()[0]

    cursor.execute('SELECT COUNT(*) FROM inners')
    total_inners = cursor.fetchone()[0]

    cursor.execute('SELECT COUNT(*) FROM contacts')
    total_contacts = cursor.fetchone()[0]

    cursor.execute('SELECT COUNT(*) FROM users')
    total_users = cursor.fetchone()[0]

    sqlite_mode = database.is_sqlite()
    top_clause = '' if sqlite_mode else 'TOP 5 '
    limit_clause = ' LIMIT 5' if sqlite_mode else ''

    cursor.execute(f'''
        SELECT {top_clause}o.id, o.num, o.year, o.subject, c.name as contact_name, o.send_date, o.file_name, o.file_path, o.file_ext
        FROM outters o
        LEFT JOIN contacts c ON o.contact_id = c.id
        ORDER BY o.year DESC, o.num DESC{limit_clause}
    ''')
    recent_outters = [_attach_file_url(r) for r in database.fetchall_dicts(cursor)]

    cursor.execute(f'''
        SELECT {top_clause}i.id, i.num, i.year, i.recived_num, i.subject, c.name as contact_name, i.msg_date, i.file_name, i.file_path, i.file_ext
        FROM inners i
        LEFT JOIN contacts c ON i.contact_id = c.id
        ORDER BY i.year DESC, i.num DESC{limit_clause}
    ''')
    recent_inners = [_attach_file_url(r) for r in database.fetchall_dicts(cursor)]

    return jsonify({
        'success': True,
        'stats': {
            'total_outters': total_outters,
            'total_inners': total_inners,
            'total_contacts': total_contacts,
            'total_users': total_users,
        },
        'recent_outters': recent_outters,
        'recent_inners': recent_inners,
    })


# ----------------- Outgoing Archive (الصادر الخارجي) -----------------
@app.route('/outters')
@app.route('/outters.html')
@login_required
def outters_page():
    return render_template('outters.html')


@app.route('/api/outters', methods=['GET'])
@login_required
def get_outters():
    year_val, year_err = _parse_optional_int(request.args.get('year'), 'السنة')
    if year_err:
        return jsonify({'success': False, 'message': year_err}), 400
    contact_val, contact_err = _parse_optional_int(request.args.get('contact_id'), 'الجهة')
    if contact_err:
        return jsonify({'success': False, 'message': contact_err}), 400
    search = request.args.get('search', '').strip()

    num_cast = 'CAST(o.num AS TEXT)' if database.is_sqlite() else 'CAST(o.num AS NVARCHAR(50))'
    query = '''
        SELECT o.*, c.name as contact_name, u.username as user_name, u.username as registered_by
        FROM outters o
        LEFT JOIN contacts c ON o.contact_id = c.id
        LEFT JOIN users u ON o.user_id = u.id
        WHERE 1=1
    '''
    params = []

    if year_val is not None:
        query += ' AND o.year = ?'
        params.append(year_val)
    if contact_val is not None:
        query += ' AND o.contact_id = ?'
        params.append(contact_val)
    if search:
        query += f' AND (o.subject LIKE ? OR {num_cast} LIKE ? OR o.notes LIKE ? OR c.name LIKE ?)'
        term = f'%{search}%'
        params.extend([term, term, term, term])

    query += ' ORDER BY o.year DESC, o.num DESC'

    db = get_db()
    cursor = db.cursor()
    cursor.execute(query, params)
    rows = [_attach_file_url(r) for r in database.fetchall_dicts(cursor)]
    return jsonify({'success': True, 'data': rows})


@app.route('/api/outters/next_num')
@login_required
def outters_next_num():
    year_val, year_err = _parse_optional_int(request.args.get('year'), 'السنة')
    if year_err:
        return jsonify({'success': False, 'message': year_err}), 400
    year = year_val if year_val is not None else datetime.now().year
    next_num = database.get_next_num('outters', year)
    return jsonify({'success': True, 'next_num': next_num, 'year': year})


@app.route('/api/outters', methods=['POST'])
@login_required
def create_outter():
    if not session.get('is_admin') and not session.get('insert_permission'):
        return jsonify({'success': False, 'message': 'ليس لديك صلاحية لإضافة صادر جديد'}), 403

    data = request.form if request.form else (request.get_json(silent=True) or {})
    year_val, year_err = _parse_optional_int(data.get('year'), 'السنة')
    if year_err:
        return jsonify({'success': False, 'message': year_err}), 400
    year = year_val if year_val is not None else datetime.now().year

    contact_val, contact_err = _parse_optional_int(data.get('contact_id'), 'الجهة')
    if contact_err:
        return jsonify({'success': False, 'message': contact_err}), 400

    subject = (data.get('subject') or '').strip()
    send_date = data.get('send_date') or datetime.now().strftime('%Y-%m-%d')
    reg_date = data.get('reg_date') or datetime.now().strftime('%Y-%m-%d')
    notes = (data.get('notes') or '').strip()

    if not subject or contact_val is None:
        return jsonify({'success': False, 'message': 'الموضوع والجهة حقول مطلوبة'}), 400

    num = database.get_next_num('outters', year)
    try:
        file_name, file_path, file_ext, file_size = _save_uploaded_file(
            request.files.get('file'), UPLOAD_OUTTERS, 'outters', f'outter_{year}_{num}'
        )
    except ValueError as ve:
        return jsonify({'success': False, 'message': str(ve)}), 400

    db = get_db()
    cursor = db.cursor()
    try:
        new_id = database.execute_insert_returning_id(
            cursor,
            '''
            INSERT INTO outters (num, year, subject, contact_id, send_date, reg_date, file_name, file_path, file_ext, file_size, user_id, notes)
            {OUTPUT_ID}
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''',
            (num, year, subject, contact_val, send_date, reg_date, file_name, file_path, file_ext, file_size, session['user_id'], notes),
        )
        db.commit()
        database.log_action(session['user_id'], 'إضافة صادر', f'إشاري {num}/{year} - {subject}')
        return jsonify({'success': True, 'message': 'تم تسجيل المعاملة الصادرة بنجاح', 'id': new_id, 'num': num, 'ref': f'{num}/{year}'})
    except Exception as e:
        db.rollback()
        _delete_local_file(file_path)
        return jsonify({'success': False, 'message': f'خطأ أثناء الحفظ: {str(e)}'}), 500


@app.route('/api/outters/<int:id>', methods=['GET'])
@login_required
def get_outter_single(id):
    db = get_db()
    cursor = db.cursor()
    cursor.execute(
        '''
        SELECT o.*, c.name as contact_name, u.username as user_name, u.username as registered_by
        FROM outters o
        LEFT JOIN contacts c ON o.contact_id = c.id
        LEFT JOIN users u ON o.user_id = u.id
        WHERE o.id = ?
        ''',
        (id,),
    )
    row = _attach_file_url(database.row_to_dict(cursor, cursor.fetchone()))
    if not row:
        return jsonify({'success': False, 'message': 'المعاملة غير موجودة'}), 404
    return jsonify({'success': True, 'data': row})


@app.route('/api/outters/<int:id>', methods=['POST'])
@login_required
def update_outter(id):
    if not session.get('is_admin') and not session.get('update_permission'):
        return jsonify({'success': False, 'message': 'ليس لديك صلاحية لتعديل المعاملات'}), 403

    db = get_db()
    cursor = db.cursor()
    cursor.execute('SELECT * FROM outters WHERE id = ?', (id,))
    outter = database.row_to_dict(cursor, cursor.fetchone())
    if not outter:
        return jsonify({'success': False, 'message': 'المعاملة غير موجودة'}), 404

    data = request.form if request.form else (request.get_json(silent=True) or {})
    subject = (data.get('subject') or '').strip()
    contact_val, contact_err = _parse_optional_int(data.get('contact_id'), 'الجهة')
    if contact_err:
        return jsonify({'success': False, 'message': contact_err}), 400
    send_date = data.get('send_date') or outter['send_date']
    notes = (data.get('notes') or '').strip()

    if not subject or contact_val is None:
        return jsonify({'success': False, 'message': 'الموضوع والجهة حقول مطلوبة'}), 400

    file_name = outter['file_name']
    file_path = outter['file_path']
    file_ext = outter['file_ext']
    file_size = outter['file_size']

    file = request.files.get('file')
    if file and file.filename:
        try:
            new_fname, new_fpath, new_fext, new_fsize = _save_uploaded_file(
                file, UPLOAD_OUTTERS, 'outters', f"outter_{outter['year']}_{outter['num']}"
            )
        except ValueError as ve:
            return jsonify({'success': False, 'message': str(ve)}), 400
        _delete_local_file(file_path)
        file_name, file_path, file_ext, file_size = new_fname, new_fpath, new_fext, new_fsize

    cursor.execute(
        '''
        UPDATE outters
        SET subject = ?, contact_id = ?, send_date = ?, notes = ?, file_name = ?, file_path = ?, file_ext = ?, file_size = ?
        WHERE id = ?
        ''',
        (subject, contact_val, send_date, notes, file_name, file_path, file_ext, file_size, id),
    )
    db.commit()
    database.log_action(session['user_id'], 'تعديل صادر', f"إشاري {outter['num']}/{outter['year']} - {subject}")
    return jsonify({'success': True, 'message': 'تم تعديل المعاملة الصادرة بنجاح'})


@app.route('/api/outters/<int:id>/delete', methods=['POST'])
@login_required
def delete_outter(id):
    if not session.get('is_admin') and not session.get('update_permission'):
        return jsonify({'success': False, 'message': 'ليس لديك صلاحية لحذف المعاملات'}), 403

    db = get_db()
    cursor = db.cursor()
    cursor.execute('SELECT * FROM outters WHERE id = ?', (id,))
    outter = database.row_to_dict(cursor, cursor.fetchone())
    if not outter:
        return jsonify({'success': False, 'message': 'المعاملة غير موجودة'}), 404

    _delete_local_file(outter.get('file_path'))
    cursor.execute('DELETE FROM outters WHERE id = ?', (id,))
    db.commit()
    database.log_action(session['user_id'], 'حذف صادر', f"إشاري {outter['num']}/{outter['year']} - {outter['subject']}")
    return jsonify({'success': True, 'message': 'تم حذف المعاملة بنجاح'})


# ----------------- Incoming Archive (الوارد الداخلي) -----------------
@app.route('/inners')
@app.route('/inners.html')
@login_required
def inners_page():
    return render_template('inners.html')


@app.route('/api/inners', methods=['GET'])
@login_required
def get_inners():
    year_val, year_err = _parse_optional_int(request.args.get('year'), 'السنة')
    if year_err:
        return jsonify({'success': False, 'message': year_err}), 400
    contact_val, contact_err = _parse_optional_int(request.args.get('contact_id'), 'الجهة')
    if contact_err:
        return jsonify({'success': False, 'message': contact_err}), 400
    search = request.args.get('search', '').strip()

    num_cast = 'CAST(i.num AS TEXT)' if database.is_sqlite() else 'CAST(i.num AS NVARCHAR(50))'
    query = '''
        SELECT i.*, c.name as contact_name, u.username as user_name, u.username as registered_by
        FROM inners i
        LEFT JOIN contacts c ON i.contact_id = c.id
        LEFT JOIN users u ON i.user_id = u.id
        WHERE 1=1
    '''
    params = []

    if year_val is not None:
        query += ' AND i.year = ?'
        params.append(year_val)
    if contact_val is not None:
        query += ' AND i.contact_id = ?'
        params.append(contact_val)
    if search:
        query += f' AND (i.subject LIKE ? OR i.recived_num LIKE ? OR {num_cast} LIKE ? OR i.notes LIKE ? OR c.name LIKE ?)'
        term = f'%{search}%'
        params.extend([term, term, term, term, term])

    query += ' ORDER BY i.year DESC, i.num DESC'

    db = get_db()
    cursor = db.cursor()
    cursor.execute(query, params)
    rows = [_attach_file_url(r) for r in database.fetchall_dicts(cursor)]
    return jsonify({'success': True, 'data': rows})


@app.route('/api/inners/next_num')
@login_required
def inners_next_num():
    year_val, year_err = _parse_optional_int(request.args.get('year'), 'السنة')
    if year_err:
        return jsonify({'success': False, 'message': year_err}), 400
    year = year_val if year_val is not None else datetime.now().year
    next_num = database.get_next_num('inners', year)
    return jsonify({'success': True, 'next_num': next_num, 'year': year})


@app.route('/api/inners', methods=['POST'])
@login_required
def create_inner():
    if not session.get('is_admin') and not session.get('insert_permission'):
        return jsonify({'success': False, 'message': 'ليس لديك صلاحية لإضافة وارد جديد'}), 403

    data = request.form if request.form else (request.get_json(silent=True) or {})
    year_val, year_err = _parse_optional_int(data.get('year'), 'السنة')
    if year_err:
        return jsonify({'success': False, 'message': year_err}), 400
    year = year_val if year_val is not None else datetime.now().year

    contact_val, contact_err = _parse_optional_int(data.get('contact_id'), 'الجهة')
    if contact_err:
        return jsonify({'success': False, 'message': contact_err}), 400

    recived_num = (data.get('recived_num') or '').strip()
    subject = (data.get('subject') or '').strip()
    msg_date = data.get('msg_date') or datetime.now().strftime('%Y-%m-%d')
    reg_date = data.get('reg_date') or datetime.now().strftime('%Y-%m-%d')
    notes = (data.get('notes') or '').strip()

    if not subject or contact_val is None or not recived_num:
        return jsonify({'success': False, 'message': 'رقم الوارد، الموضوع، والجهة حقول مطلوبة'}), 400

    num = database.get_next_num('inners', year)
    try:
        file_name, file_path, file_ext, file_size = _save_uploaded_file(
            request.files.get('file'), UPLOAD_INNERS, 'inners', f'inner_{year}_{num}'
        )
    except ValueError as ve:
        return jsonify({'success': False, 'message': str(ve)}), 400

    db = get_db()
    cursor = db.cursor()
    try:
        new_id = database.execute_insert_returning_id(
            cursor,
            '''
            INSERT INTO inners (num, year, recived_num, subject, contact_id, msg_date, reg_date, file_name, file_path, file_ext, file_size, user_id, notes)
            {OUTPUT_ID}
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''',
            (num, year, recived_num, subject, contact_val, msg_date, reg_date, file_name, file_path, file_ext, file_size, session['user_id'], notes),
        )
        db.commit()
        database.log_action(session['user_id'], 'إضافة وارد', f'إشاري {num}/{year} (وارد {recived_num}) - {subject}')
        return jsonify({'success': True, 'message': 'تم تسجيل المعاملة الواردة بنجاح', 'id': new_id, 'num': num, 'ref': f'{num}/{year}'})
    except Exception as e:
        db.rollback()
        _delete_local_file(file_path)
        return jsonify({'success': False, 'message': f'خطأ أثناء الحفظ: {str(e)}'}), 500


@app.route('/api/inners/<int:id>', methods=['GET'])
@login_required
def get_inner_single(id):
    db = get_db()
    cursor = db.cursor()
    cursor.execute(
        '''
        SELECT i.*, c.name as contact_name, u.username as user_name, u.username as registered_by
        FROM inners i
        LEFT JOIN contacts c ON i.contact_id = c.id
        LEFT JOIN users u ON i.user_id = u.id
        WHERE i.id = ?
        ''',
        (id,),
    )
    row = _attach_file_url(database.row_to_dict(cursor, cursor.fetchone()))
    if not row:
        return jsonify({'success': False, 'message': 'المعاملة غير موجودة'}), 404
    return jsonify({'success': True, 'data': row})


@app.route('/api/inners/<int:id>', methods=['POST'])
@login_required
def update_inner(id):
    if not session.get('is_admin') and not session.get('update_permission'):
        return jsonify({'success': False, 'message': 'ليس لديك صلاحية لتعديل المعاملات'}), 403

    db = get_db()
    cursor = db.cursor()
    cursor.execute('SELECT * FROM inners WHERE id = ?', (id,))
    inner = database.row_to_dict(cursor, cursor.fetchone())
    if not inner:
        return jsonify({'success': False, 'message': 'المعاملة غير موجودة'}), 404

    data = request.form if request.form else (request.get_json(silent=True) or {})
    recived_num = (data.get('recived_num') or '').strip()
    subject = (data.get('subject') or '').strip()
    contact_val, contact_err = _parse_optional_int(data.get('contact_id'), 'الجهة')
    if contact_err:
        return jsonify({'success': False, 'message': contact_err}), 400
    msg_date = data.get('msg_date') or inner['msg_date']
    notes = (data.get('notes') or '').strip()

    if not subject or contact_val is None or not recived_num:
        return jsonify({'success': False, 'message': 'رقم الوارد، الموضوع، والجهة حقول مطلوبة'}), 400

    file_name = inner['file_name']
    file_path = inner['file_path']
    file_ext = inner['file_ext']
    file_size = inner['file_size']

    file = request.files.get('file')
    if file and file.filename:
        try:
            new_fname, new_fpath, new_fext, new_fsize = _save_uploaded_file(
                file, UPLOAD_INNERS, 'inners', f"inner_{inner['year']}_{inner['num']}"
            )
        except ValueError as ve:
            return jsonify({'success': False, 'message': str(ve)}), 400
        _delete_local_file(file_path)
        file_name, file_path, file_ext, file_size = new_fname, new_fpath, new_fext, new_fsize

    cursor.execute(
        '''
        UPDATE inners
        SET recived_num = ?, subject = ?, contact_id = ?, msg_date = ?, notes = ?, file_name = ?, file_path = ?, file_ext = ?, file_size = ?
        WHERE id = ?
        ''',
        (recived_num, subject, contact_val, msg_date, notes, file_name, file_path, file_ext, file_size, id),
    )
    db.commit()
    database.log_action(session['user_id'], 'تعديل وارد', f"إشاري {inner['num']}/{inner['year']} - {subject}")
    return jsonify({'success': True, 'message': 'تم تعديل المعاملة الواردة بنجاح'})


@app.route('/api/inners/<int:id>/delete', methods=['POST'])
@login_required
def delete_inner(id):
    if not session.get('is_admin') and not session.get('update_permission'):
        return jsonify({'success': False, 'message': 'ليس لديك صلاحية لحذف المعاملات'}), 403

    db = get_db()
    cursor = db.cursor()
    cursor.execute('SELECT * FROM inners WHERE id = ?', (id,))
    inner = database.row_to_dict(cursor, cursor.fetchone())
    if not inner:
        return jsonify({'success': False, 'message': 'المعاملة غير موجودة'}), 404

    _delete_local_file(inner.get('file_path'))
    cursor.execute('DELETE FROM inners WHERE id = ?', (id,))
    db.commit()
    database.log_action(session['user_id'], 'حذف وارد', f"إشاري {inner['num']}/{inner['year']} - {inner['subject']}")
    return jsonify({'success': True, 'message': 'تم حذف المعاملة بنجاح'})


# ----------------- Contacts Management (إدارة الجهات) -----------------
@app.route('/contacts')
@app.route('/contacts.html')
@login_required
def contacts_page():
    return render_template('contacts.html')


@app.route('/api/contacts', methods=['GET'])
@login_required
def get_contacts():
    search = request.args.get('search', '').strip()
    db = get_db()
    cursor = db.cursor()

    query = '''
        SELECT c.*,
            (SELECT COUNT(*) FROM outters WHERE contact_id = c.id) as outters_count,
            (SELECT COUNT(*) FROM inners WHERE contact_id = c.id) as inners_count
        FROM contacts c
        WHERE 1=1
    '''
    params = []
    if search:
        query += ' AND c.name LIKE ?'
        params.append(f'%{search}%')
    query += ' ORDER BY c.name ASC'

    cursor.execute(query, params)
    rows = database.fetchall_dicts(cursor)
    return jsonify({'success': True, 'data': rows})


@app.route('/api/contacts', methods=['POST'])
@login_required
def create_contact():
    if not session.get('is_admin') and not session.get('insert_permission'):
        return jsonify({'success': False, 'message': 'ليس لديك صلاحية لإضافة جهات جديدة'}), 403

    data = request.get_json(silent=True) or request.form or {}
    name = (data.get('name') or '').strip()
    if not name:
        return jsonify({'success': False, 'message': 'الرجاء إدخال اسم الجهة'}), 400

    db = get_db()
    cursor = db.cursor()
    cursor.execute('SELECT id FROM contacts WHERE name = ?', (name,))
    if cursor.fetchone():
        return jsonify({'success': False, 'message': 'اسم الجهة مسجل مسبقاً في المنظومة'}), 400

    new_id = database.execute_insert_returning_id(
        cursor,
        'INSERT INTO contacts (name) {OUTPUT_ID} VALUES (?)',
        (name,),
    )
    db.commit()
    database.log_action(session['user_id'], 'إضافة جهة', name)
    return jsonify({'success': True, 'message': 'تمت إضافة الجهة بنجاح', 'id': new_id, 'name': name})


@app.route('/api/contacts/<int:id>', methods=['PUT', 'POST'])
@login_required
def update_contact(id):
    if not session.get('is_admin') and not session.get('update_permission'):
        return jsonify({'success': False, 'message': 'ليس لديك صلاحية لتعديل الجهات'}), 403

    data = request.get_json(silent=True) or request.form or {}
    name = (data.get('name') or '').strip()
    if not name:
        return jsonify({'success': False, 'message': 'الرجاء إدخال اسم الجهة'}), 400

    db = get_db()
    cursor = db.cursor()
    cursor.execute('SELECT id FROM contacts WHERE name = ? AND id != ?', (name, id))
    if cursor.fetchone():
        return jsonify({'success': False, 'message': 'اسم الجهة الجديد مسجل مسبقاً لجهة أخرى'}), 400

    cursor.execute('UPDATE contacts SET name = ? WHERE id = ?', (name, id))
    db.commit()
    database.log_action(session['user_id'], 'تعديل جهة', f'ID={id} -> {name}')
    return jsonify({'success': True, 'message': 'تم تعديل اسم الجهة بنجاح'})


@app.route('/api/contacts/<int:id>/delete', methods=['POST'])
@login_required
def delete_contact(id):
    if not session.get('is_admin') and not session.get('update_permission'):
        return jsonify({'success': False, 'message': 'ليس لديك صلاحية لحذف الجهات'}), 403

    db = get_db()
    cursor = db.cursor()
    cursor.execute('SELECT name FROM contacts WHERE id = ?', (id,))
    contact = cursor.fetchone()
    if not contact:
        return jsonify({'success': False, 'message': 'الجهة غير موجودة'}), 404

    cursor.execute('SELECT COUNT(*) FROM outters WHERE contact_id = ?', (id,))
    out_cnt = cursor.fetchone()[0]
    cursor.execute('SELECT COUNT(*) FROM inners WHERE contact_id = ?', (id,))
    in_cnt = cursor.fetchone()[0]

    if out_cnt > 0 or in_cnt > 0:
        return jsonify({'success': False, 'message': f'لا يمكن حذف الجهة، يوجد معاملات مؤرشفة مرتبطة بها ({out_cnt} صادر، {in_cnt} وارد)'}), 400

    cursor.execute('DELETE FROM contacts WHERE id = ?', (id,))
    db.commit()
    database.log_action(session['user_id'], 'حذف جهة', contact[0])
    return jsonify({'success': True, 'message': 'تم حذف الجهة بنجاح'})


# ----------------- Users Management (المستخدمين والصلاحيات) -----------------
@app.route('/users')
@app.route('/users.html')
@login_required
@permission_required('users_permission')
def users_page():
    return render_template('users.html')


def _parse_bool_flag(val):
    if isinstance(val, bool):
        return 1 if val else 0
    if isinstance(val, (int, float)):
        return 1 if val else 0
    return 1 if str(val).lower() in ('true', '1', 'yes', 'on') else 0


@app.route('/api/users', methods=['GET'])
@login_required
@permission_required('users_permission')
def get_users():
    db = get_db()
    cursor = db.cursor()
    cursor.execute('''
        SELECT id, username, job, avatar, update_permission, insert_permission,
               print_permission, users_permission, settings_permission, created_at,
               (SELECT COUNT(*) FROM outters WHERE user_id = users.id) as outters_count,
               (SELECT COUNT(*) FROM inners WHERE user_id = users.id) as inners_count
        FROM users ORDER BY id ASC
    ''')
    rows = database.fetchall_dicts(cursor)
    for r in rows:
        r['is_admin'] = _compute_is_admin(r)
        _attach_avatar_url(r)
    return jsonify({'success': True, 'data': rows})


@app.route('/api/users', methods=['POST'])
@login_required
@permission_required('users_permission')
def create_user():
    data = request.form if request.form else (request.get_json(silent=True) or {})
    username = (data.get('username') or '').strip()
    password = (data.get('password') or '').strip()
    job = (data.get('job') or '').strip()
    update_perm = _parse_bool_flag(data.get('update_permission'))
    insert_perm = _parse_bool_flag(data.get('insert_permission'))
    print_perm = _parse_bool_flag(data.get('print_permission'))
    users_perm = _parse_bool_flag(data.get('users_permission'))
    settings_perm = _parse_bool_flag(data.get('settings_permission'))

    if not username or not password or not job:
        return jsonify({'success': False, 'message': 'اسم المستخدم وكلمة المرور والصفة الوظيفية حقول مطلوبة'}), 400

    db = get_db()
    cursor = db.cursor()
    cursor.execute('SELECT id FROM users WHERE username = ?', (username,))
    if cursor.fetchone():
        return jsonify({'success': False, 'message': 'اسم المستخدم مسجل مسبقاً في النظام'}), 400

    avatar_path = None
    avatar_file = request.files.get('avatar')
    if avatar_file and avatar_file.filename:
        try:
            _, avatar_path, _, _ = _save_uploaded_file(
                avatar_file, UPLOAD_AVATARS, 'avatars', 'avatar', allowed_exts=ALLOWED_AVATAR_EXTENSIONS
            )
        except ValueError as ve:
            return jsonify({'success': False, 'message': str(ve)}), 400

    new_id = database.execute_insert_returning_id(
        cursor,
        '''
        INSERT INTO users (username, password, job, avatar, update_permission, insert_permission, print_permission, users_permission, settings_permission)
        {OUTPUT_ID}
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''',
        (username, database.hash_password(password), job, avatar_path, update_perm, insert_perm, print_perm, users_perm, settings_perm),
    )
    db.commit()
    database.log_action(session['user_id'], 'إنشاء مستخدم', f'{username} ({job})')
    return jsonify({'success': True, 'message': 'تم إنشاء المستخدم بنجاح', 'id': new_id})


@app.route('/api/users/<int:id>', methods=['POST'])
@login_required
@permission_required('users_permission')
def update_user(id):
    data = request.form if request.form else (request.get_json(silent=True) or {})
    username = (data.get('username') or '').strip()
    job = (data.get('job') or '').strip()
    update_perm = _parse_bool_flag(data.get('update_permission'))
    insert_perm = _parse_bool_flag(data.get('insert_permission'))
    print_perm = _parse_bool_flag(data.get('print_permission'))
    users_perm = _parse_bool_flag(data.get('users_permission'))
    settings_perm = _parse_bool_flag(data.get('settings_permission'))

    if not username or not job:
        return jsonify({'success': False, 'message': 'اسم المستخدم والصفة الوظيفية حقول مطلوبة'}), 400

    db = get_db()
    cursor = db.cursor()
    cursor.execute('SELECT * FROM users WHERE id = ?', (id,))
    user = database.row_to_dict(cursor, cursor.fetchone())
    if not user:
        return jsonify({'success': False, 'message': 'المستخدم غير موجود'}), 404

    cursor.execute('SELECT id FROM users WHERE username = ? AND id != ?', (username, id))
    if cursor.fetchone():
        return jsonify({'success': False, 'message': 'اسم المستخدم مسجل مسبقاً لحساب آخر'}), 400

    avatar_path = user['avatar']
    avatar_file = request.files.get('avatar')
    if avatar_file and avatar_file.filename:
        try:
            _, new_avatar, _, _ = _save_uploaded_file(
                avatar_file, UPLOAD_AVATARS, 'avatars', 'avatar', allowed_exts=ALLOWED_AVATAR_EXTENSIONS
            )
        except ValueError as ve:
            return jsonify({'success': False, 'message': str(ve)}), 400
        _delete_local_file(avatar_path)
        avatar_path = new_avatar

    new_pass = (data.get('password') or '').strip()
    if new_pass:
        cursor.execute(
            '''
            UPDATE users SET username = ?, password = ?, job = ?, avatar = ?,
                   update_permission = ?, insert_permission = ?, print_permission = ?,
                   users_permission = ?, settings_permission = ?
            WHERE id = ?
            ''',
            (username, database.hash_password(new_pass), job, avatar_path, update_perm, insert_perm, print_perm, users_perm, settings_perm, id),
        )
    else:
        cursor.execute(
            '''
            UPDATE users SET username = ?, job = ?, avatar = ?,
                   update_permission = ?, insert_permission = ?, print_permission = ?,
                   users_permission = ?, settings_permission = ?
            WHERE id = ?
            ''',
            (username, job, avatar_path, update_perm, insert_perm, print_perm, users_perm, settings_perm, id),
        )
    db.commit()

    if id == session.get('user_id'):
        cursor.execute('SELECT * FROM users WHERE id = ?', (id,))
        refreshed = database.row_to_dict(cursor, cursor.fetchone())
        if refreshed:
            _set_user_session(refreshed)

    database.log_action(session['user_id'], 'تحديث مستخدم', f'{username} (ID={id})')
    return jsonify({'success': True, 'message': 'تم تحديث بيانات المستخدم وصلاحياته بنجاح'})


@app.route('/api/users/<int:id>/reset_default', methods=['POST'])
@login_required
@permission_required('users_permission')
def reset_user_password(id):
    db = get_db()
    cursor = db.cursor()
    cursor.execute('SELECT username FROM users WHERE id = ?', (id,))
    row = cursor.fetchone()
    if not row:
        return jsonify({'success': False, 'message': 'المستخدم غير موجود'}), 404
    cursor.execute('UPDATE users SET password = ? WHERE id = ?', (database.hash_password('0000'), id))
    db.commit()
    database.log_action(session['user_id'], 'إعادة تعيين كلمة مرور', f'إعادة كلمة المرور إلى 0000 للمستخدم {row[0]}')
    return jsonify({'success': True, 'message': 'تمت إعادة تعيين كلمة المرور إلى 0000 بنجاح'})


@app.route('/api/users/<int:id>/delete', methods=['POST'])
@login_required
@permission_required('users_permission')
def delete_user(id):
    if id == session.get('user_id'):
        return jsonify({'success': False, 'message': 'لا يمكنك حذف حسابك الحالي أثناء تسجيل الدخول به'}), 400
    if id == 1:
        return jsonify({'success': False, 'message': 'لا يمكن حذف الحساب الإداري الرئيسي للمنظومة'}), 400

    db = get_db()
    cursor = db.cursor()
    cursor.execute('SELECT username, avatar FROM users WHERE id = ?', (id,))
    u_row = cursor.fetchone()
    if not u_row:
        return jsonify({'success': False, 'message': 'المستخدم غير موجود'}), 404

    cursor.execute('SELECT COUNT(*) FROM outters WHERE user_id = ?', (id,))
    out_cnt = cursor.fetchone()[0]
    cursor.execute('SELECT COUNT(*) FROM inners WHERE user_id = ?', (id,))
    in_cnt = cursor.fetchone()[0]

    if out_cnt > 0 or in_cnt > 0:
        return jsonify({'success': False, 'message': f'لا يمكن حذف المستخدم لوجود معاملات أرشفة مسجلة باسمه ({out_cnt} صادر، {in_cnt} وارد)'}), 400

    _delete_local_file(u_row[1])
    cursor.execute('DELETE FROM users WHERE id = ?', (id,))
    db.commit()
    database.log_action(session['user_id'], 'حذف مستخدم', u_row[0])
    return jsonify({'success': True, 'message': 'تم حذف المستخدم بنجاح'})


# ----------------- Reports & Search (التقارير والطباعة) -----------------
def _query_report_rows(doc_type, year_val, contact_val, from_date, to_date, keyword):
    sqlite_mode = database.is_sqlite()
    outter_label = "'صادر'" if sqlite_mode else "N'صادر'"
    inner_label = "'وارد'" if sqlite_mode else "N'وارد'"
    dash_literal = "'-'" if sqlite_mode else "N'-'"
    ref_expr_out = "(o.num || '/' || o.year)" if sqlite_mode else "CONCAT(o.num, '/', o.year)"
    ref_expr_in = "(i.num || '/' || i.year)" if sqlite_mode else "CONCAT(i.num, '/', i.year)"
    num_cast_out = 'CAST(o.num AS TEXT)' if sqlite_mode else 'CAST(o.num AS NVARCHAR(50))'
    num_cast_in = 'CAST(i.num AS TEXT)' if sqlite_mode else 'CAST(i.num AS NVARCHAR(50))'

    db = get_db()
    cursor = db.cursor()
    results = []

    if doc_type in ('all', 'outter'):
        q = f'''
            SELECT o.id, {outter_label} as doc_type, o.num, o.year,
                   {ref_expr_out} as ref_num,
                   {dash_literal} as recived_num, o.subject, c.name as contact_name,
                   o.send_date as doc_date, o.reg_date,
                   o.file_name, o.file_path, o.file_ext, u.username as user_name, o.notes
            FROM outters o
            LEFT JOIN contacts c ON o.contact_id = c.id
            LEFT JOIN users u ON o.user_id = u.id
            WHERE 1=1
        '''
        params = []
        if year_val is not None:
            q += ' AND o.year = ?'
            params.append(year_val)
        if contact_val is not None:
            q += ' AND o.contact_id = ?'
            params.append(contact_val)
        if from_date:
            q += ' AND o.send_date >= ?'
            params.append(from_date)
        if to_date:
            q += ' AND o.send_date <= ?'
            params.append(to_date)
        if keyword:
            q += f" AND (o.subject LIKE ? OR o.notes LIKE ? OR {ref_expr_out} LIKE ? OR {num_cast_out} LIKE ?)"
            term = f'%{keyword}%'
            params.extend([term, term, term, term])

        cursor.execute(q, params)
        results.extend([_attach_file_url(r) for r in database.fetchall_dicts(cursor)])

    if doc_type in ('all', 'inner'):
        q = f'''
            SELECT i.id, {inner_label} as doc_type, i.num, i.year,
                   {ref_expr_in} as ref_num,
                   i.recived_num, i.subject, c.name as contact_name,
                   i.msg_date as doc_date, i.reg_date,
                   i.file_name, i.file_path, i.file_ext, u.username as user_name, i.notes
            FROM inners i
            LEFT JOIN contacts c ON i.contact_id = c.id
            LEFT JOIN users u ON i.user_id = u.id
            WHERE 1=1
        '''
        params = []
        if year_val is not None:
            q += ' AND i.year = ?'
            params.append(year_val)
        if contact_val is not None:
            q += ' AND i.contact_id = ?'
            params.append(contact_val)
        if from_date:
            q += ' AND i.msg_date >= ?'
            params.append(from_date)
        if to_date:
            q += ' AND i.msg_date <= ?'
            params.append(to_date)
        if keyword:
            q += f" AND (i.subject LIKE ? OR i.notes LIKE ? OR i.recived_num LIKE ? OR {ref_expr_in} LIKE ? OR {num_cast_in} LIKE ?)"
            term = f'%{keyword}%'
            params.extend([term, term, term, term, term])

        cursor.execute(q, params)
        results.extend([_attach_file_url(r) for r in database.fetchall_dicts(cursor)])

    results.sort(key=lambda x: x.get('doc_date') or '', reverse=True)
    return results


@app.route('/reports')
@app.route('/reports.html')
@login_required
def reports_page():
    return render_template('reports.html')


@app.route('/api/reports/search')
@login_required
def reports_search():
    doc_type = request.args.get('type', 'all')
    from_date = request.args.get('from_date', '').strip()
    to_date = request.args.get('to_date', '').strip()
    year_val, year_err = _parse_optional_int(request.args.get('year'), 'السنة')
    if year_err:
        return jsonify({'success': False, 'message': year_err}), 400
    contact_val, contact_err = _parse_optional_int(request.args.get('contact_id'), 'الجهة')
    if contact_err:
        return jsonify({'success': False, 'message': contact_err}), 400
    keyword = request.args.get('keyword', '').strip()

    results = _query_report_rows(doc_type, year_val, contact_val, from_date, to_date, keyword)
    return jsonify({'success': True, 'count': len(results), 'data': results})


@app.route('/api/reports/export')
@login_required
@permission_required('print_permission')
def reports_export_csv():
    doc_type = request.args.get('type', 'all')
    from_date = request.args.get('from_date', '').strip()
    to_date = request.args.get('to_date', '').strip()
    year_val, year_err = _parse_optional_int(request.args.get('year'), 'السنة')
    if year_err:
        return jsonify({'success': False, 'message': year_err}), 400
    contact_val, contact_err = _parse_optional_int(request.args.get('contact_id'), 'الجهة')
    if contact_err:
        return jsonify({'success': False, 'message': contact_err}), 400
    keyword = request.args.get('keyword', '').strip()

    rows = _query_report_rows(doc_type, year_val, contact_val, from_date, to_date, keyword)

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(['#', 'النوع', 'رقم الإشاري', 'رقم الوارد', 'الموضوع', 'الجهة', 'تاريخ المعاملة', 'تاريخ التسجيل', 'الموظف', 'ملاحظات'])
    for idx, r in enumerate(rows, start=1):
        writer.writerow([
            idx,
            r.get('doc_type') or '',
            r.get('ref_num') or '',
            r.get('recived_num') or '',
            r.get('subject') or '',
            r.get('contact_name') or '',
            r.get('doc_date') or '',
            r.get('reg_date') or '',
            r.get('user_name') or '',
            r.get('notes') or '',
        ])

    csv_bytes = ('\ufeff' + buf.getvalue()).encode('utf-8')
    database.log_action(session['user_id'], 'تصدير تقرير CSV', f'عدد السجلات: {len(rows)}')
    filename = f"تقرير_الأرشيف_{datetime.now().strftime('%Y-%m-%d')}.csv"
    return send_file(
        io.BytesIO(csv_bytes),
        mimetype='text/csv; charset=utf-8',
        as_attachment=True,
        download_name=filename,
    )


@app.route('/api/reports/log_print', methods=['POST'])
@login_required
@permission_required('print_permission')
def reports_log_print():
    data = request.get_json(silent=True) or {}
    count = data.get('count', 0)
    database.log_action(session['user_id'], 'طباعة تقرير', f'عدد المعاملات المطبوعة: {count}')
    return jsonify({'success': True})


# ----------------- Settings, Logs & Backups (الإعدادات والسجلات والنسخ الاحتياطي) -----------------
@app.route('/settings')
@app.route('/settings.html')
@login_required
@permission_required('settings_permission')
def settings_page():
    return render_template('settings.html')


@app.route('/api/settings', methods=['GET'])
@login_required
def get_settings():
    db = get_db()
    cursor = db.cursor()
    settings_dict = _get_settings_dict(cursor)
    return jsonify({
        'success': True,
        'settings': settings_dict,
        'engine': database.get_engine_info(),
        'current_year': datetime.now().year,
    })


@app.route('/api/settings', methods=['POST'])
@login_required
@permission_required('settings_permission')
def update_settings():
    data = request.get_json(silent=True) or {}
    company_name = (data.get('company_name') or '').strip()
    date_format = (data.get('date_format') or 'YYYY-MM-DD').strip()
    min_year = data.get('min_year')
    auto_backup = 'true' if data.get('auto_backup') else 'false'
    backup_days = data.get('backup_days', '365')

    db = get_db()
    cursor = db.cursor()
    if company_name:
        database.upsert_setting(cursor, 'company_name', company_name)
    if date_format:
        database.upsert_setting(cursor, 'date_format', date_format)
    if min_year is not None and str(min_year).strip():
        database.upsert_setting(cursor, 'min_year', str(min_year).strip())
    database.upsert_setting(cursor, 'auto_backup', auto_backup)
    database.upsert_setting(cursor, 'backup_days', str(backup_days))
    db.commit()

    database.log_action(session['user_id'], 'تحديث الإعدادات', f'المؤسسة: {company_name or "-"}, صيغة التاريخ: {date_format}')
    if auto_backup == 'true':
        try:
            database.run_auto_backup_if_due(BACKUP_DIR)
        except Exception:
            pass

    return jsonify({'success': True, 'message': 'تم حفظ إعدادات المنظومة بنجاح'})


@app.route('/api/logs', methods=['GET'])
@login_required
@permission_required('settings_permission')
def get_activity_logs():
    limit_val, limit_err = _parse_optional_int(request.args.get('limit'), 'الحد')
    if limit_err:
        return jsonify({'success': False, 'message': limit_err}), 400
    rows = database.get_logs(limit=limit_val or 100)
    return jsonify({'success': True, 'data': rows})


@app.route('/api/backups/list', methods=['GET'])
@login_required
@permission_required('settings_permission')
def list_server_backups():
    files = []
    if os.path.isdir(BACKUP_DIR):
        for name in sorted(os.listdir(BACKUP_DIR), reverse=True):
            full = os.path.join(BACKUP_DIR, name)
            if os.path.isfile(full) and name.lower().endswith(('.json', '.zip')):
                stat = os.stat(full)
                files.append({
                    'name': name,
                    'size': stat.st_size,
                    'modified': datetime.fromtimestamp(stat.st_mtime).strftime('%Y-%m-%d %H:%M:%S'),
                })
    return jsonify({'success': True, 'data': files})


@app.route('/api/backups/run', methods=['POST'])
@login_required
@permission_required('settings_permission')
def run_server_backup_now():
    payload = database.export_json_backup()
    filename = f"manual_backup_{datetime.now().strftime('%Y-%m-%d_%H%M%S')}.json"
    full_path = os.path.join(BACKUP_DIR, filename)
    with open(full_path, 'w', encoding='utf-8') as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    database.log_action(session['user_id'], 'نسخة احتياطية على الخادم', filename)
    return jsonify({'success': True, 'message': f'تم حفظ النسخة الاحتياطية على الخادم: {filename}', 'filename': filename})


@app.route('/api/backup/download')
@login_required
@permission_required('settings_permission')
def download_backup():
    fmt = (request.args.get('format') or 'json').strip().lower()
    payload = database.export_json_backup()
    json_bytes = json.dumps(payload, ensure_ascii=False, indent=2).encode('utf-8')

    if fmt == 'zip':
        mem_zip = io.BytesIO()
        with zipfile.ZipFile(mem_zip, mode='w', compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr('backup.json', json_bytes)
            for root, _, filenames in os.walk(UPLOAD_BASE):
                for fname in filenames:
                    full_p = os.path.join(root, fname)
                    rel_p = 'uploads/' + os.path.relpath(full_p, UPLOAD_BASE).replace('\\', '/')
                    zf.write(full_p, arcname=rel_p)
        mem_zip.seek(0)
        database.log_action(session['user_id'], 'تنزيل نسخة احتياطية شاملة (ZIP)', 'البيانات + المرفقات')
        filename = f"نسخة_شاملة_الأرشيف_{datetime.now().strftime('%Y-%m-%d')}.zip"
        return send_file(
            mem_zip,
            mimetype='application/zip',
            as_attachment=True,
            download_name=filename,
        )

    database.log_action(session['user_id'], 'تنزيل نسخة احتياطية (JSON)', 'بيانات قاعدة البيانات')
    filename = f"نسخة_احتياطية_الأرشيف_{datetime.now().strftime('%Y-%m-%d')}.json"
    return send_file(
        io.BytesIO(json_bytes),
        mimetype='application/json',
        as_attachment=True,
        download_name=filename,
    )


@app.route('/api/backup/restore', methods=['POST'])
@login_required
@permission_required('settings_permission')
def restore_backup():
    file = request.files.get('backup_file')
    try:
        if file and file.filename:
            lower_name = file.filename.lower()
            if lower_name.endswith('.zip'):
                raw_bytes = io.BytesIO(file.read())
                with zipfile.ZipFile(raw_bytes, 'r') as zf:
                    if 'backup.json' not in zf.namelist():
                        return jsonify({'success': False, 'message': 'ملف ZIP لا يحتوي على backup.json'}), 400
                    data = json.loads(zf.read('backup.json').decode('utf-8'))
                    database.import_json_backup(data)
                    for member in zf.infolist():
                        if member.is_dir():
                            continue
                        norm = member.filename.replace('\\', '/').lstrip('/')
                        if norm.startswith('uploads/'):
                            sub_rel = norm[len('uploads/'):]
                            dest = os.path.abspath(os.path.join(UPLOAD_BASE, sub_rel))
                            if dest.startswith(os.path.abspath(UPLOAD_BASE) + os.sep):
                                os.makedirs(os.path.dirname(dest), exist_ok=True)
                                with zf.open(member) as src, open(dest, 'wb') as dst:
                                    dst.write(src.read())
                database.log_action(session['user_id'], 'استعادة نسخة شاملة (ZIP)', file.filename)
                return jsonify({'success': True, 'message': 'تمت استعادة البيانات والمرفقات بنجاح!'})

            if not lower_name.endswith('.json'):
                return jsonify({'success': False, 'message': 'يجب أن يكون الملف بامتداد .json أو .zip'}), 400
            raw = file.read().decode('utf-8')
            data = json.loads(raw)
        else:
            data = request.get_json(silent=True)
            if not data:
                return jsonify({'success': False, 'message': 'الرجاء اختيار ملف نسخة احتياطية صالح (.json أو .zip)'}), 400

        database.import_json_backup(data)
        database.log_action(session['user_id'], 'استعادة نسخة احتياطية (JSON)', 'تمت الاستعادة بنجاح')
        return jsonify({'success': True, 'message': 'تمت استعادة النسخة الاحتياطية بنجاح!'})
    except Exception as e:
        return jsonify({'success': False, 'message': f'فشل في استعادة النسخة: {str(e)}'}), 400


# ----------------- File Serving Route -----------------
@app.route('/uploads/<path:filename>')
@login_required
def serve_upload(filename):
    return send_from_directory(UPLOAD_BASE, filename)


if __name__ == '__main__':
    try:
        database.init_db()
        database.run_auto_backup_if_due(BACKUP_DIR)
    except Exception as exc:
        print('=====================================================')
        print('  [WARNING] تعذر تهيئة قاعدة البيانات:')
        print(' ', exc)
        print('  تحقق من ملف db_config.json.')
        print('=====================================================')
    info = database.get_engine_info()
    print('=====================================================')
    print(f"  منظومة الأرشيف الإلكتروني وإدارة المراسلات ({info['label']})")
    print('  يعمل الآن على الرابط: http://127.0.0.1:5000')
    print('=====================================================')
    app.run(host='0.0.0.0', port=5000, debug=False)
