from flask import Flask, request, session, redirect, url_for, render_template_string
import config
import database
from auth import register_user, login_step1, login_step2, verify_session, logout
from posts import create_post, get_all_posts, get_post, edit_post, get_profile, update_profile
import pyotp
import sqlite3

app = Flask(__name__)
app.secret_key = config.SECRET_KEY

with app.app_context():
    database.init_db()

# --- Base layout ---

def base(content, current_user=None):
    nav_links = ''
    if current_user:
        nav_links = f'''
            <a href="/posts">Posts</a>
            <a href="/profile">Profile</a>
            {"<a href='/admin'>Admin</a>" if current_user['role'] == 'admin' else ''}
            <a href="/logout">Logout</a>
        '''
    else:
        nav_links = '<a href="/login">Login</a><a href="/register">Register</a>'

    return f'''
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Anti-Corruption Platform</title>
        <link rel="stylesheet" href="/static/style.css">
        
    </head>
    <body>
        <div class="navbar">
            <a class="brand" href="/">🛡 AntiCorruption</a>
            <div class="nav-links">{nav_links}</div>
        </div>
        <div class="container">
            {content}
        </div>
    </body>
    </html>
    '''

# --- Decorators ---

def login_required(f):
    from functools import wraps
    @wraps(f)
    def decorated(*args, **kwargs):
        token = session.get('token')
        if not token:
            return redirect(url_for('login'))
        user = verify_session(token)
        if not user:
            session.clear()
            return redirect(url_for('login'))
        return f(*args, **kwargs, current_user=user)
    return decorated

def admin_required(f):
    from functools import wraps
    @wraps(f)
    def decorated(*args, **kwargs):
        token = session.get('token')
        if not token:
            return redirect(url_for('login'))
        user = verify_session(token)
        if not user or user['role'] != config.ROLE_ADMIN:
            return base('<div class="alert alert-error">Access Denied: Admins only.</div>')
        return f(*args, **kwargs, current_user=user)
    return decorated

# --- Home ---

@app.route('/')
def index():
    return base('''
        <h2>Welcome</h2>
        <p style="margin:15px 0;color:#555;">
            A secure platform for reporting corruption anonymously.
            All data is encrypted end-to-end.
        </p>
        <div style="display:flex;gap:10px;margin-top:20px;">
            <a class="btn btn-primary" href="/register">Register</a>
            <a class="btn btn-secondary" href="/login">Login</a>
        </div>
    ''')

# --- Register ---

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        email    = request.form['email']
        contact  = request.form['contact']
        password = request.form['password']
        role     = request.form.get('role', 'user')

        result = register_user(username, email, contact, password, role)

        if not result['success']:
            return base(f'''
                <h2>Register</h2>
                <div class="alert alert-error">{result['error']}</div>
                <a href="/register">Try again</a>
            ''')

        totp_uri    = result['totp_uri']
        totp_secret = result['totp_secret']
        return base(f'''
            <h2>Registration Successful!</h2>
            <div class="alert alert-success">Account created. Set up your 2FA below.</div>
            <p style="margin:15px 0;">Scan this QR code with <b>Google Authenticator</b>:</p>
            <img src="https://api.qrserver.com/v1/create-qr-code/?data={totp_uri}&size=200x200"
                 style="border:1px solid #ccc;border-radius:8px;padding:8px;">
            <p style="margin:15px 0;">Or enter manually: <b>{totp_secret}</b></p>
            <a class="btn btn-primary" href="/login">Proceed to Login</a>
        ''')

    return base('''
        <h2>Register</h2>
        <form method="POST">
            <div>
                <label>Username</label>
                <input name="username" required>
            </div>
            <div>
                <label>Email</label>
                <input name="email" type="email" required>
            </div>
            <div>
                <label>Contact</label>
                <input name="contact" required>
            </div>
            <div>
                <label>Password</label>
                <input name="password" type="password" required>
            </div>
            <div>
                <label>Role</label>
                <select name="role">
                    <option value="user">User</option>
                    <option value="admin">Admin</option>
                </select>
            </div>
            <input type="submit" value="Register">
        </form>
        <p class="mt"><a href="/login">Already have an account? Login</a></p>
    ''')

# --- Login ---

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        result   = login_step1(username, password)

        if not result['success']:
            return base(f'''
                <h2>Login</h2>
                <div class="alert alert-error">{result['error']}</div>
                <a href="/login">Try again</a>
            ''')

        session['pending_user_id'] = result['user_id']
        return redirect(url_for('verify_2fa'))

    return base('''
        <h2>Login</h2>
        <form method="POST">
            <div>
                <label>Username</label>
                <input name="username" required>
            </div>
            <div>
                <label>Password</label>
                <input name="password" type="password" required>
            </div>
            <input type="submit" value="Login">
        </form>
        <p class="mt"><a href="/register">No account? Register</a></p>
    ''')

# --- 2FA ---

@app.route('/verify-2fa', methods=['GET', 'POST'])
def verify_2fa():
    user_id = session.get('pending_user_id')
    if not user_id:
        return redirect(url_for('login'))

    if request.method == 'POST':
        code   = request.form['code']
        result = login_step2(user_id, code)

        if not result['success']:
            return base(f'''
                <h2>Two-Factor Authentication</h2>
                <div class="alert alert-error">{result['error']}</div>
                <a href="/verify-2fa">Try again</a>
            ''')

        session.pop('pending_user_id', None)
        session['token'] = result['token']
        return redirect(url_for('dashboard'))

    return base('''
        <h2>Two-Factor Authentication</h2>
        <p style="margin-bottom:20px;color:#555;">
            Enter the 6-digit code from your authenticator app.
        </p>
        <form method="POST">
            <div>
                <label>Authentication Code</label>
                <input name="code" maxlength="6" required placeholder="000000">
            </div>
            <input type="submit" value="Verify">
        </form>
    ''')

# --- Dashboard ---

@app.route('/dashboard')
@login_required
def dashboard(current_user):
    role_badge = f'<span class="badge badge-{current_user["role"]}">{current_user["role"].upper()}</span>'
    admin_card = ''
    if current_user['role'] == 'admin':
        admin_card = '''
            <div class="card">
                <h4>⚙ Admin Panel</h4>
                <p style="margin:8px 0;color:#555;">Manage users, posts and sessions.</p>
                <a class="btn btn-danger" href="/admin">Go to Admin Panel</a>
            </div>
        '''
    return base(f'''
        <h2>Dashboard {role_badge}</h2>
        <div style="display:grid;gap:15px;margin-top:10px;">
            <div class="card">
                <h4>📋 Posts</h4>
                <p style="margin:8px 0;color:#555;">View and manage corruption reports.</p>
                <div class="actions">
                    <a class="btn btn-primary" href="/posts">View Posts</a>
                    <a class="btn btn-secondary" href="/posts/create">+ New Post</a>
                </div>
            </div>
            <div class="card">
                <h4>👤 Profile</h4>
                <p style="margin:8px 0;color:#555;">View and update your profile information.</p>
                <a class="btn btn-secondary" href="/profile">My Profile</a>
            </div>
            {admin_card}
        </div>
    ''', current_user=current_user)

# --- Posts ---

@app.route('/posts')
@login_required
def posts(current_user):
    all_posts = get_all_posts(current_user['user_id'], current_user['role'])
    rows = ''
    for p in all_posts:
        status = '<span class="badge" style="background:#e63946;color:white;">⚠ TAMPERED</span>' \
                 if p.get('tampered') else '<span style="color:green;">✓ OK</span>'
        rows += f'''
            <tr>
                <td>{p['id']}</td>
                <td>{p['title']}</td>
                <td>{p['created_at']}</td>
                <td>{status}</td>
                <td class="actions">
                    <a href="/posts/{p['id']}">View</a>
                    <a href="/posts/{p['id']}/edit">Edit</a>
                </td>
            </tr>
        '''

    return base(f'''
        <h2>Posts</h2>
        <div style="margin-bottom:15px;">
            <a class="btn btn-primary" href="/posts/create">+ New Post</a>
        </div>
        <table>
            <tr><th>ID</th><th>Title</th><th>Created</th><th>Integrity</th><th>Actions</th></tr>
            {rows if rows else '<tr><td colspan="5" style="text-align:center;color:#aaa;">No posts yet</td></tr>'}
        </table>
        <p class="mt"><a href="/dashboard">← Dashboard</a></p>
    ''', current_user=current_user)

@app.route('/posts/create', methods=['GET', 'POST'])
@login_required
def post_create(current_user):
    if request.method == 'POST':
        create_post(current_user['user_id'], request.form['title'], request.form['content'])
        return redirect(url_for('posts'))

    return base('''
        <h2>Create Post</h2>
        <form method="POST">
            <div>
                <label>Title</label>
                <input name="title" required>
            </div>
            <div>
                <label>Content</label>
                <textarea name="content" rows="6" required></textarea>
            </div>
            <input type="submit" value="Submit Report">
        </form>
        <p class="mt"><a href="/posts">← Cancel</a></p>
    ''', current_user=current_user)

@app.route('/posts/<int:post_id>')
@login_required
def post_view(current_user, post_id):
    post = get_post(post_id, current_user['user_id'], current_user['role'])
    if not post or 'error' in post:
        msg = post.get('error') if post else 'Post not found'
        return base(f'<div class="alert alert-error">{msg}</div><a href="/posts">← Back</a>',
                    current_user=current_user)

    return base(f'''
        <h2>{post['title']}</h2>
        <p style="color:#888;margin-bottom:20px;">Posted: {post['created_at']}</p>
        <div class="card">
            <p>{post['content']}</p>
        </div>
        <div class="actions mt">
            <a class="btn btn-secondary" href="/posts/{post['id']}/edit">Edit</a>
            <a href="/posts">← Back</a>
        </div>
    ''', current_user=current_user)

@app.route('/posts/<int:post_id>/edit', methods=['GET', 'POST'])
@login_required
def post_edit(current_user, post_id):
    post = get_post(post_id, current_user['user_id'], current_user['role'])
    if not post or 'error' in post:
        msg = post.get('error') if post else 'Post not found'
        return base(f'<div class="alert alert-error">{msg}</div><a href="/posts">← Back</a>',
                    current_user=current_user)

    if request.method == 'POST':
        result = edit_post(post_id, current_user['user_id'],
                           request.form['title'], request.form['content'],
                           current_user['role'])
        if result['success']:
            return redirect(url_for('post_view', post_id=post_id))
        return base(f'<div class="alert alert-error">{result["error"]}</div>',
                    current_user=current_user)

    return base(f'''
        <h2>Edit Post</h2>
        <form method="POST">
            <div>
                <label>Title</label>
                <input name="title" value="{post['title']}" required>
            </div>
            <div>
                <label>Content</label>
                <textarea name="content" rows="6" required>{post['content']}</textarea>
            </div>
            <input type="submit" value="Save Changes">
        </form>
        <p class="mt"><a href="/posts/{post['id']}">← Cancel</a></p>
    ''', current_user=current_user)

# --- Profile ---

@app.route('/profile')
@login_required
def profile(current_user):
    p = get_profile(current_user['user_id'])
    role_badge = f'<span class="badge badge-{p["role"]}">{p["role"].upper()}</span>'
    return base(f'''
        <h2>My Profile</h2>
        <div class="profile-info card">
            <p><span>Username</span> {p['username']}</p>
            <p><span>Email</span> {p['email']}</p>
            <p><span>Contact</span> {p['contact']}</p>
            <p><span>Role</span> {role_badge}</p>
            <p><span>Joined</span> {p['created_at']}</p>
        </div>
        <div class="actions mt">
            <a class="btn btn-primary" href="/profile/edit">Edit Profile</a>
            <a href="/dashboard">← Dashboard</a>
        </div>
    ''', current_user=current_user)

@app.route('/profile/edit', methods=['GET', 'POST'])
@login_required
def profile_edit(current_user):
    p = get_profile(current_user['user_id'])

    if request.method == 'POST':
        update_profile(current_user['user_id'],
                       request.form['email'], request.form['contact'])
        return redirect(url_for('profile'))

    return base(f'''
        <h2>Edit Profile</h2>
        <form method="POST">
            <div>
                <label>Email</label>
                <input name="email" value="{p['email']}" required>
            </div>
            <div>
                <label>Contact</label>
                <input name="contact" value="{p['contact']}" required>
            </div>
            <input type="submit" value="Save Changes">
        </form>
        <p class="mt"><a href="/profile">← Cancel</a></p>
    ''', current_user=current_user)

# --- Logout ---

@app.route('/logout')
def logout_route():
    token = session.get('token')
    if token:
        logout(token)
    session.clear()
    return redirect(url_for('login'))

# --- Admin ---

@app.route('/admin')
@admin_required
def admin_panel(current_user):
    conn = sqlite3.connect(config.DATABASE)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    users    = cursor.execute("SELECT id, role, created_at FROM users").fetchall()
    posts    = cursor.execute("SELECT id, user_id, created_at FROM posts").fetchall()
    sessions = cursor.execute("SELECT id, user_id, expires_at FROM sessions").fetchall()
    conn.close()

    user_rows = ''.join(f'''
        <tr>
            <td>{u['id']}</td>
            <td><span class="badge badge-{u['role']}">{u['role'].upper()}</span></td>
            <td>{u['created_at']}</td>
            <td class="actions">
                <a href="/admin/user/{u['id']}">View</a>
                <a href="/admin/user/{u['id']}/delete"
                   onclick="return confirm('Delete this user?')"
                   style="color:#e63946;">Delete</a>
            </td>
        </tr>
    ''' for u in users)

    post_rows = ''.join(f'''
        <tr>
            <td>{p['id']}</td>
            <td>{p['user_id']}</td>
            <td>{p['created_at']}</td>
            <td><a href="/posts/{p['id']}">View</a></td>
        </tr>
    ''' for p in posts)

    session_rows = ''.join(f'''
        <tr>
            <td>{s['id']}</td>
            <td>{s['user_id']}</td>
            <td>{s['expires_at']}</td>
        </tr>
    ''' for s in sessions)

    return base(f'''
        <h2>Admin Panel</h2>

        <h3>👥 Users ({len(users)})</h3>
        <table>
            <tr><th>ID</th><th>Role</th><th>Joined</th><th>Actions</th></tr>
            {user_rows}
        </table>

        <h3 style="margin-top:30px;">📋 Posts ({len(posts)})</h3>
        <table>
            <tr><th>ID</th><th>User ID</th><th>Created</th><th>Actions</th></tr>
            {post_rows}
        </table>

        <h3 style="margin-top:30px;">🔐 Active Sessions ({len(sessions)})</h3>
        <table>
            <tr><th>ID</th><th>User ID</th><th>Expires</th></tr>
            {session_rows}
        </table>

        <p class="mt"><a href="/dashboard">← Dashboard</a></p>
    ''', current_user=current_user)

@app.route('/admin/user/<int:user_id>')
@admin_required
def admin_view_user(current_user, user_id):
    p = get_profile(user_id)
    if not p:
        return base('<div class="alert alert-error">User not found</div>', current_user=current_user)

    role_badge = f'<span class="badge badge-{p["role"]}">{p["role"].upper()}</span>'
    return base(f'''
        <h2>User Profile (Admin View)</h2>
        <div class="profile-info card">
            <p><span>ID</span> {p['id']}</p>
            <p><span>Username</span> {p['username']}</p>
            <p><span>Email</span> {p['email']}</p>
            <p><span>Contact</span> {p['contact']}</p>
            <p><span>Role</span> {role_badge}</p>
            <p><span>Joined</span> {p['created_at']}</p>
        </div>
        <div class="actions mt">
            <a class="btn btn-secondary" href="/admin/user/{p['id']}/promote">Promote to Admin</a>
            <a class="btn btn-secondary" href="/admin/user/{p['id']}/demote">Demote to User</a>
            <a class="btn btn-danger"
               href="/admin/user/{p['id']}/delete"
               onclick="return confirm('Are you sure?')">Delete User</a>
        </div>
        <p class="mt"><a href="/admin">← Admin Panel</a></p>
    ''', current_user=current_user)

@app.route('/admin/user/<int:user_id>/promote')
@admin_required
def admin_promote_user(current_user, user_id):
    _update_user_role(user_id, 'admin')
    return redirect(url_for('admin_view_user', user_id=user_id))

@app.route('/admin/user/<int:user_id>/demote')
@admin_required
def admin_demote_user(current_user, user_id):
    if user_id == current_user['user_id']:
        return base('<div class="alert alert-error">Cannot demote yourself.</div>',
                    current_user=current_user)
    _update_user_role(user_id, 'user')
    return redirect(url_for('admin_view_user', user_id=user_id))

@app.route('/admin/user/<int:user_id>/delete')
@admin_required
def admin_delete_user(current_user, user_id):
    if user_id == current_user['user_id']:
        return base('<div class="alert alert-error">Cannot delete yourself.</div>',
                    current_user=current_user)
    conn = sqlite3.connect(config.DATABASE)
    cursor = conn.cursor()
    cursor.execute("DELETE FROM posts     WHERE user_id = ?", (user_id,))
    cursor.execute("DELETE FROM sessions  WHERE user_id = ?", (user_id,))
    cursor.execute("DELETE FROM user_keys WHERE user_id = ?", (user_id,))
    cursor.execute("DELETE FROM users     WHERE id = ?",      (user_id,))
    conn.commit()
    conn.close()
    return redirect(url_for('admin_panel'))

def _update_user_role(user_id, new_role):
    from crypto.hashing import hmac_hex
    from crypto.key_manager import get_hmac_key
    conn = sqlite3.connect(config.DATABASE)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    row = cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        conn.close()
        return
    hmac_key = get_hmac_key()
    new_mac = hmac_hex(
        hmac_key,
        f"{row['username_enc']}|{row['email_enc']}|{row['contact_enc']}|{row['password_hash']}|{new_role}".encode()
    )
    cursor.execute("UPDATE users SET role = ?, mac = ? WHERE id = ?", (new_role, new_mac, user_id))
    conn.commit()
    conn.close()

if __name__ == '__main__':
    app.run(debug=True)