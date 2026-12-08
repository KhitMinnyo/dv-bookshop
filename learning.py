"""Learning workspace: guidance and self-reported progress, not exploit grading."""
import sqlite3
from flask import Blueprint, abort, current_app, redirect, render_template, request, session, url_for

learning = Blueprint('learning', __name__)

EXERCISES = (
    {'id': 'A5_sqli_login', 'title': 'Login query handling', 'path': '/login',
     'goal': 'Explain how login input reaches a database query and compare the two control settings.',
     'hint': 'Read the login handler and compare query construction with bound parameters.'},
    {'id': 'A7_sqli_search', 'title': 'Book search queries', 'path': '/books',
     'goal': 'Trace a search term into a query and explain how parameter binding changes its interpretation.',
     'hint': 'Compare the two branches of the books handler and review parameterized queries.'},
    {'id': 'B1_xss_search', 'title': 'Search output encoding', 'path': '/search',
     'goal': 'Identify the output context of search text and explain the role of HTML escaping.',
     'hint': 'Follow the search value into its template and inspect escaping in both control settings.'},
    {'id': 'D1_idor_profile', 'title': 'Profile ownership', 'path': '/profile',
     'goal': 'Describe which identity should authorize access to a profile and compare the ownership checks.',
     'hint': 'Compare the requested user identifier with the authenticated session identity.'},
    {'id': 'E2_rate_limit', 'title': 'Login attempt limits', 'path': '/login',
     'goal': 'Explain when login attempts are counted, rejected and cleared in the protected branch.',
     'hint': 'Read record_login_attempt and is_locked_out, including their time-window behavior.'},
    {'id': 'JWT_verify', 'title': 'Token verification', 'path': '/api/jwt/me',
     'goal': 'Explain the algorithm and signature checks required before trusting token claims.',
     'hint': 'Compare jwt_decode branches and identify the checks performed before claims are returned.'},
)


def progress_db():
    conn = sqlite3.connect(current_app.config['LEARNING_DB'])
    conn.row_factory = sqlite3.Row
    conn.execute('''CREATE TABLE IF NOT EXISTS progress (
        user_id INTEGER NOT NULL, exercise TEXT NOT NULL,
        status TEXT NOT NULL, notes TEXT NOT NULL DEFAULT '',
        PRIMARY KEY (user_id, exercise))''')
    return conn


@learning.route('/learn', methods=['GET', 'POST'])
def workspace():
    if not session.get('user_id'):
        return redirect(url_for('login'))
    if request.method == 'POST':
        if request.form.get('action') == 'mode':
            mode = request.form.get('mode')
            if mode not in ('guided', 'challenge'):
                abort(400)
            session['learning_mode'] = mode
        else:
            exercise = request.form.get('exercise')
            status = request.form.get('status')
            notes = request.form.get('notes', '')
            if exercise not in {item['id'] for item in EXERCISES} or status not in ('not_started', 'in_progress', 'completed') or len(notes) > 4000:
                abort(400)
            conn = progress_db()
            try:
                with conn:
                    conn.execute('INSERT OR REPLACE INTO progress (user_id, exercise, status, notes) VALUES (?, ?, ?, ?)',
                                 (session['user_id'], exercise, status, notes))
            finally:
                conn.close()
        return redirect(url_for('learning.workspace'))
    conn = progress_db()
    try:
        rows = conn.execute('SELECT * FROM progress WHERE user_id = ?', (session['user_id'],)).fetchall()
    finally:
        conn.close()
    progress = {row['exercise']: dict(row) for row in rows}
    return render_template('learn.html', exercises=EXERCISES, progress=progress,
                           mode=session.get('learning_mode', 'guided'),
                           completed=sum(row['status'] == 'completed' for row in rows))
