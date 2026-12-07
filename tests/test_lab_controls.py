def test_health_routes_and_lab_inventory(isolated_app):
    client = isolated_app.app.test_client()
    assert client.get('/').status_code == 200
    response = client.get('/lab')
    assert response.status_code == 200
    for vuln_id in isolated_app.DEFAULT_LAB_CONFIG:
        assert vuln_id.encode() in response.data


def test_reset_restores_insecure_defaults_and_clears_session(isolated_app):
    lab = isolated_app
    client = lab.app.test_client()
    with client.session_transaction() as state:
        state['username'] = 'alice_hacker'
        state['user_id'] = 2

    response = client.post('/lab/reset', follow_redirects=True)

    assert response.status_code == 200
    assert lab.load_lab_config() == lab.DEFAULT_LAB_CONFIG
    with client.session_transaction() as state:
        assert 'user_id' not in state
        assert 'username' not in state

    conn = lab.get_user_db()
    assert conn.execute('SELECT COUNT(*) FROM users').fetchone()[0] >= 3
    conn.close()


def test_reset_removes_uploaded_artifacts_and_rebuilds_databases(isolated_app):
    from pathlib import Path

    lab = isolated_app
    uploads = Path(lab.UPLOAD_FOLDER)
    (uploads / 'default.png').write_bytes(b'default')
    (uploads / 'student-upload.txt').write_text('temporary')
    conn = lab.get_user_db()
    conn.execute('DROP TABLE users')
    conn.commit()
    conn.close()

    summary = lab.full_lab_reset()

    assert summary['uploads_removed'] == 1
    assert (uploads / 'default.png').exists()
    assert not (uploads / 'student-upload.txt').exists()
    conn = lab.get_user_db()
    assert conn.execute('SELECT COUNT(*) FROM users').fetchone()[0] >= 3
    conn.close()
