def login_as(client, user_id):
    with client.session_transaction() as state:
        state['user_id'] = user_id
        state['username'] = 'learner'


def test_workspace_requires_login(isolated_app):
    client = isolated_app.app.test_client()
    assert client.get('/learn').status_code == 302
    assert client.post('/learn', data={}).status_code == 302


def test_progress_is_persistent_and_account_scoped(isolated_app):
    client = isolated_app.app.test_client()
    login_as(client, 2)
    assert client.post('/learn', data={'exercise': 'A5_sqli_login', 'status': 'completed', 'notes': '<script>note</script>'}).status_code == 302
    response = client.get('/learn')
    assert b'1 / 6' in response.data
    assert b'&lt;script&gt;note&lt;/script&gt;' in response.data
    assert b'<script>note</script>' not in response.data
    other = isolated_app.app.test_client()
    login_as(other, 3)
    assert b'0 / 6' in other.get('/learn').data
    assert b'note&lt;' not in other.get('/learn').data
    login_as(other, 2)
    assert b'1 / 6' in other.get('/learn').data


def test_modes_validation_and_reset(isolated_app):
    client = isolated_app.app.test_client()
    login_as(client, 2)
    assert b'Show hint' in client.get('/learn').data
    client.post('/learn', data={'action': 'mode', 'mode': 'challenge'})
    assert b'Show hint' not in client.get('/learn').data
    assert client.post('/learn', data={'action': 'mode', 'mode': 'invalid'}).status_code == 400
    for data in [
        {'exercise': 'unknown', 'status': 'completed'},
        {'exercise': 'A5_sqli_login', 'status': 'invalid'},
        {'exercise': 'A5_sqli_login', 'status': 'completed', 'notes': 'x' * 4001},
    ]:
        assert client.post('/learn', data=data).status_code == 400
    client.post('/learn', data={'exercise': 'A5_sqli_login', 'status': 'completed'})
    client.post('/lab/reset')
    login_as(client, 2)
    assert b'0 / 6' in client.get('/learn').data
    assert b'Show hint' in client.get('/learn').data
