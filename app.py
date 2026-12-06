from flask import Flask, request, jsonify, send_from_directory, redirect, session
from urllib.parse import quote_plus
from werkzeug.security import check_password_hash, generate_password_hash
import os
import re
import sqlite3

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'change-this-secret')
DB_PATH = os.path.join(os.getcwd(), 'members.db')
SUPER_ADMIN_EMAIL = 'admin@TaraRidge.com'

EMAIL_REGEX = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')
PHONE_REGEX = re.compile(r'^\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}$')
HOUSE_NUMBER_REGEX = re.compile(r'^\d{1,3}$')

def is_valid_email(email: str) -> bool:
    return bool(email) and EMAIL_REGEX.fullmatch(email)


def is_valid_phone(phone: str) -> bool:
    return bool(phone) and PHONE_REGEX.fullmatch(phone)


def is_valid_house_number(house_number: str) -> bool:
    return bool(house_number) and HOUSE_NUMBER_REGEX.fullmatch(house_number)


def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute(
            '''
            CREATE TABLE IF NOT EXISTS members (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                house_number TEXT,
                street_name TEXT,
                email TEXT,
                phone TEXT
            )
            '''
        )
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='users'")
        users_table_exists = cursor.fetchone()
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='login'")
        login_table_exists = cursor.fetchone()

        if users_table_exists and not login_table_exists:
            cursor.execute('ALTER TABLE users RENAME TO login')
        else:
            cursor.execute(
                '''
                CREATE TABLE IF NOT EXISTS login (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL
                )
                '''
            )
        conn.commit()

init_db()


def get_user_by_email(email: str):
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM login WHERE username = ?', (email,))
        return cursor.fetchone()


def create_user(username: str, password: str, role: str = 'user') -> int:
    password_hash = generate_password_hash(password)
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute('INSERT OR IGNORE INTO login (username, password_hash, role) VALUES (?, ?, ?)', (username, password_hash, role))
        conn.commit()
        return cursor.rowcount


def create_member(name: str, house_number: str, street_name: str, email: str, phone: str) -> int:
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute(
            'INSERT INTO members (name, house_number, street_name, email, phone) VALUES (?, ?, ?, ?, ?)',
            (name, house_number, street_name, email, phone)
        )
        conn.commit()
        return cursor.lastrowid


def ensure_default_admin():
    admin = get_user_by_email('admin@TaraRidge.com')
    if not admin:
        create_user('admin@TaraRidge.com', 'admin123', 'admin')

ensure_default_admin()

@app.route('/api/session')
def api_session():
    username = session.get('username')
    member_name = None

    if username:
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT name FROM members WHERE email = ?', (username,))
            member = cursor.fetchone()
            if member:
                member_name = member[0]

    if username == SUPER_ADMIN_EMAIL:
        member_name = member_name or 'Super Admin'

    return jsonify({
        'logged_in': bool(session.get('user_id')),
        'username': username,
        'role': session.get('role'),
        'member_name': member_name,
        'is_super_admin': username == SUPER_ADMIN_EMAIL
    })

@app.route('/')
def home():
    return send_from_directory(os.getcwd(), 'base-website.html')

@app.route('/add-member')
def add_member():
    if not session.get('user_id'):
        return redirect('/login')
    return send_from_directory(os.getcwd(), 'add-member.html')

@app.route('/signup')
def signup_page():
    return send_from_directory(os.getcwd(), 'signup.html')

@app.route('/signup', methods=['POST'])
def signup_submit():
    name = request.form.get('name', '').strip()
    house_number = request.form.get('house-number', '').strip()
    street_name = request.form.get('street-name', '').strip()
    email = request.form.get('email', '').strip()
    phone = request.form.get('phone', '').strip()
    password = request.form.get('password', '').strip()
    confirm_password = request.form.get('confirm-password', '').strip()

    if not name:
        error = 'Name is required.'
    elif not is_valid_house_number(house_number):
        error = 'Invalid house number. Please use only up to 3 numerical digits.'
    elif not street_name:
        error = 'Street name is required.'
    elif not is_valid_email(email):
        error = 'Invalid email format. Please enter a valid email address.'
    elif not is_valid_phone(phone):
        error = 'Invalid phone number format. Please use a valid 10-digit format like 555-123-4567.'
    elif not password:
        error = 'Password is required.'
    elif len(password) < 8:
        error = 'Password must be at least 8 characters long.'
    elif password != confirm_password:
        error = 'Passwords do not match.'
    elif get_user_by_email(email):
        error = 'An account already exists with that email address.'
    else:
        error = None

    if error:
        query = '&'.join([
            f'error={quote_plus(error)}',
            f'name={quote_plus(name)}',
            f'house-number={quote_plus(house_number)}',
            f'street-name={quote_plus(street_name)}',
            f'email={quote_plus(email)}',
            f'phone={quote_plus(phone)}'
        ])
        return redirect(f'/signup?{query}')

    user_created = create_user(email, password)
    if user_created == 0:
        return redirect(f'/signup?error={quote_plus("An account already exists with that email address.")}&email={quote_plus(email)}')

    create_member(name, house_number, street_name, email, phone)
    session['user_id'] = get_user_by_email(email)['id']
    session['username'] = email
    session['role'] = 'user'
    return redirect('/')

@app.route('/login')
def login_page():
    return send_from_directory(os.getcwd(), 'login.html')

@app.route('/login', methods=['POST'])
def login_submit():
    email = request.form.get('email', '').strip()
    password = request.form.get('password', '').strip()
    user = get_user_by_email(email)
    if not user or not check_password_hash(user['password_hash'], password):
        return redirect(f'/login?error=Account%20not%20Found&email={quote_plus(email)}')
    session['user_id'] = user['id']
    session['username'] = user['username']
    session['role'] = user['role']
    return redirect('/')

@app.route('/logout')
def logout():
    session.clear()
    return redirect('/')

@app.route('/<path:filename>')
def serve_file(filename):
    protected_files = ['members_list.html', 'add-member.html']
    if filename in protected_files and not session.get('user_id'):
        return redirect('/login')
    return send_from_directory(os.getcwd(), filename)

@app.route('/members')
def members_page():
    if not session.get('user_id'):
        return redirect('/login')
    return send_from_directory(os.getcwd(), 'members_list.html')

@app.route('/submit-member', methods=['POST'])
def submit_member():
    name = request.form.get('name', '').strip()
    house_number = request.form.get('house-number', '').strip()
    street_name = request.form.get('street-name', '').strip()
    email = request.form.get('email', '').strip()
    phone = request.form.get('phone', '').strip()

    if not name:
        error = 'Name is required.'
    elif not is_valid_house_number(house_number):
        error = 'Invalid house number. Please use only up to 3 numerical digits.'
    elif not street_name:
        error = 'Street name is required.'
    elif not is_valid_email(email):
        error = 'Invalid email format. Please enter a valid email address.'
    elif not is_valid_phone(phone):
        error = 'Invalid phone number format. Please use a valid 10-digit format like 555-123-4567.'
    else:
        error = None

    if error:
        query = '&'.join([
            f'error={quote_plus(error)}',
            f'name={quote_plus(name)}',
            f'house-number={quote_plus(house_number)}',
            f'street-name={quote_plus(street_name)}',
            f'email={quote_plus(email)}',
            f'phone={quote_plus(phone)}'
        ])
        return redirect(f'/add-member?{query}')

    create_member(name, house_number, street_name, email, phone)
    return redirect('/members')

@app.route('/api/members')
def api_members():
    sort_by = request.args.get('sort_by', 'name')
    sort_order = request.args.get('sort_order', 'asc').lower()
    try:
        page = int(request.args.get('page', 1))
        page_size = int(request.args.get('page_size', 10))
    except ValueError:
        page = 1
        page_size = 10

    valid_columns = ['name', 'house_number', 'street_name', 'email', 'phone']
    if sort_by not in valid_columns:
        sort_by = 'name'
    if sort_order not in ['asc', 'desc']:
        sort_order = 'asc'

    search_house_number = request.args.get('search_house_number', '').strip()
    where_clause = ''
    params = []
    if search_house_number:
        where_clause = 'WHERE house_number = ?'
        params.append(search_house_number)

    offset = (page - 1) * page_size
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute(f'SELECT COUNT(*) FROM members {where_clause}', params)
        total_members = cursor.fetchone()[0]

        cursor.execute(
            f'''
            SELECT m.id,
                   m.name,
                   m.house_number,
                   m.street_name,
                   m.email,
                   m.phone,
                   u.id AS user_id,
                   u.role AS user_role
            FROM members m
            LEFT JOIN login u ON u.username = m.email
            {where_clause}
            ORDER BY {sort_by} {sort_order}
            LIMIT ? OFFSET ?
            ''',
            params + [page_size, offset]
        )
        rows = cursor.fetchall()
        members = [dict(row) for row in rows]

    total_pages = max(1, (total_members + page_size - 1) // page_size)
    return jsonify({
        "members": members,
        "page": page,
        "page_size": page_size,
        "total_pages": total_pages,
        "total_members": total_members,
        "sort_by": sort_by,
        "sort_order": sort_order
    })

@app.route('/api/users/<int:user_id>/toggle-role', methods=['POST'])
def api_toggle_user_role(user_id):
    if session.get('username') != SUPER_ADMIN_EMAIL:
        return jsonify({'message': 'Forbidden'}), 403

    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM login WHERE id = ?', (user_id,))
        user = cursor.fetchone()
        if not user:
            return jsonify({'message': 'User not found.'}), 404
        if user['username'] == SUPER_ADMIN_EMAIL:
            return jsonify({'message': 'Cannot change super admin role.'}), 400

        new_role = 'user' if user['role'] == 'admin' else 'admin'
        cursor.execute('UPDATE login SET role = ? WHERE id = ?', (new_role, user_id))
        conn.commit()

    return jsonify({'message': 'Role updated.', 'new_role': new_role}), 200

@app.route('/api/members/<int:member_id>', methods=['PUT'])
def api_update_member(member_id):
    data = request.get_json(silent=True)
    if not data:
        return 'Invalid request data', 400

    name = data.get('name', '').strip()
    house_number = data.get('house_number', '').strip()
    street_name = data.get('street_name', '').strip()
    email = data.get('email', '').strip()
    phone = data.get('phone', '').strip()

    if not name:
        return 'Name is required.', 400
    if not is_valid_house_number(house_number):
        return 'Invalid house number. Please use only up to 3 numerical digits.', 400
    if not is_valid_email(email):
        return 'Invalid email format. Please enter a valid email address.', 400
    if not is_valid_phone(phone):
        return 'Invalid phone number format. Please use a valid 10-digit format like 555-123-4567.', 400

    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute(
            '''
            UPDATE members
            SET name = ?, house_number = ?, street_name = ?, email = ?, phone = ?
            WHERE id = ?
            ''',
            (name, house_number, street_name, email, phone, member_id)
        )
        conn.commit()

    return jsonify({"message": "Member updated"}), 200

@app.route('/api/delete-member/<int:member_id>', methods=['DELETE'])
def api_delete_member(member_id):
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute('DELETE FROM members WHERE id = ?', (member_id,))
        conn.commit()
        if cursor.rowcount == 0:
            return jsonify({"message": "Member not found."}), 404
    return jsonify({"message": "Member deleted"}), 200

if __name__ == '__main__':
    app.run(debug=True)
